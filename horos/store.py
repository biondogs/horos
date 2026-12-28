"""Horos inventory store: one YAML file, atomic writes, stdlib + PyYAML only.

Every mutation touches the inventory file only; nothing here contacts a machine.
"""

from __future__ import annotations

import contextlib
import fcntl
import functools
import os
import re
import shlex
import tempfile
import time
from pathlib import Path

import yaml

from . import host
from .console import ID_RE, validate_console
from .host import PLUGIN_ID

TYPES = ("restricted", "production", "staging", "test", "dev", "prototype")
RESTRICTED = "restricted"
# Level -> policy defaults (R2 item 2), applied ONLY where a record carries no explicit value. Contact stays
# never at every level (it is only ever granted by the operator); console: disabled | confirm (every Console
# session is nonce-confirmed and audited); agent_actions: none | observe (read) | propose (may act on the machine),
# a ceiling whatever policy is installed. The type sets it, so retyping is operator-only at every level, and entering
# restricted always resets contact to never (watched False); the operator may raise it afterwards.
LEVEL_DEFAULTS = {
    "restricted": {"contact": "never", "console": "disabled", "agent_actions": "none"},
    "production": {"contact": "never", "console": "confirm", "agent_actions": "observe"},
    "staging": {"contact": "never", "console": "confirm", "agent_actions": "observe"},
    "test": {"contact": "never", "console": "confirm", "agent_actions": "propose"},
    "dev": {"contact": "never", "console": "confirm", "agent_actions": "propose"},
    "prototype": {"contact": "never", "console": "confirm", "agent_actions": "propose"},
}
ACCESS = ("ssh", "tailscale", "none")
LOCKS = ("none", "frozen")
AGENT_SSH = ("blocked", "allowed")  # may an agent ssh to the machine itself (ssh_guard)? operator-set; absent = blocked
CONTACTS = ("never", "on-request", "watched", "connected")  # least to most contact (R2-01 5.1)
CONNECTED = "connected"
SCHEDULED = ("watched", "connected")  # the `watched` mirror is true for both; it never grants contact (5.1 erratum)
AGENT_STATES = ("none", "installing", "installed", "failed", "removing", "update-available")
AGENT_LIVE = ("installed", "update-available")  # states in which the daemon is usable (5.2)
AGENT_FIELDS = ("state", "version", "sha256", "target", "bin", "unit", "run_as", "installed_at", "last_error", "policy")
BIN_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")  # 5.2: the only form of `bin` that may reach a remote shell
UNTAGGED_CAP = "L0"
FILE_MODE = 0o600
NOTES_MAX = 4096  # R2-04 T1: machine notes, plain text for agents and the page
NOTES_BAD = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")  # control chars other than newline and tab


class _Loader(yaml.SafeLoader):
    """PyYAML keeps the last of two equal keys; in a team file that would silently drop the limits of the first."""

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key, _value in node.value if isinstance(node, yaml.MappingNode) else ():
            if isinstance(key, yaml.ScalarNode):
                value = "<<" if key.tag == "tag:yaml.org,2002:merge" else self.construct_object(key)
                if value in seen:
                    raise HorosError(f"line {key.start_mark.line + 1}: {key.value!r} is given twice")
                seen.add(value)
        return super().construct_mapping(node, deep)


def _load(text):
    return yaml.load(text, _Loader)  # noqa: S506 - a SafeLoader


def _dump(data) -> str:
    return yaml.safe_dump(data, allow_unicode=True)  # sorted keys and readable text, as Hermes' own helper wrote them


def _shared(root: Path, name: str) -> bool:
    """Only a complete list in the root config grants access. Reject duplicate YAML keys too."""
    try:
        cfg = _load((root / "config.yaml").read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError, RecursionError):
        return False
    names = host._dig(cfg, "plugins", "entries", PLUGIN_ID, "settings", "shared_with")
    return (isinstance(names, list) and name in names
            and all(isinstance(n, str) and re.fullmatch(r"[\w-][\w.-]*", n) for n in names))


def data_dir(*, home: Path | None = None, root: Path | None = None) -> Path:
    """Use the serving home unless its root shares Horos with that profile."""
    home, root = home or host.profile_home(), root or host.hermes_root()
    if home.parent.name == "profiles" and home.parent.parent.resolve() == root.resolve() and _shared(root, home.name):
        home = root
    return home / "plugin-data" / PLUGIN_ID


def default_path() -> Path:
    return data_dir() / "inventory.yaml"


def sharing_hint(profile: str, path: Path | None = None) -> str:
    inventory = f"the root inventory at {path}" if path else "the root inventory"
    return (f"Inventories are per profile since 2.5.0. To share {inventory}, add {profile!r} to "
            f"plugins.entries.{PLUGIN_ID}.settings.shared_with in the root config.yaml.")


class HorosError(ValueError):
    """Operator-facing error: bad input or a refused mutation."""


class OperatorOnly(HorosError):
    """A change no agent makes. The text names the ``hermes hw`` command that does it."""

    def __init__(self, why, *command):
        super().__init__(f"{why}. Ask the operator to run: {shlex.join(['hermes', 'hw', *command])}")


def contact_command(machine, contact) -> tuple:
    """The operator's way to raise a machine to ``contact``: connected comes with the agent's install only."""
    return ("agent", "install", machine) if contact == CONNECTED else ("contact", machine, contact)


def _check(value, allowed, what):
    if value not in allowed:
        raise HorosError(f"{what} must be one of {', '.join(allowed)} (got {value!r})")


def check_notes(notes) -> str:
    """R2-04 T1: notes are a string of at most NOTES_MAX chars with no control chars but newline and tab."""
    if not isinstance(notes, str):
        raise HorosError("notes must be a string")
    if len(notes) > NOTES_MAX:
        raise HorosError(f"notes are limited to {NOTES_MAX} characters (got {len(notes)})")
    if NOTES_BAD.search(notes):
        raise HorosError("notes may not contain control characters (newline and tab are fine)")
    return notes


def _is_vault_value(ref) -> bool:
    """R1 rule, hardened by R2-03 spec 3.2: True when ref is not a plain reference name."""
    from . import credentials
    try:
        credentials.check_ref(ref)
    except HorosError:
        return True
    return False


def level_of(rec: dict) -> str:
    """The record's level: untagged => production; a type outside the table fails closed to restricted."""
    t = rec.get("type") or "production"
    return t if t in LEVEL_DEFAULTS else RESTRICTED


def effective_contact(rec: dict) -> str:
    """Single source of truth for reachability (spec 3.1/3.2: the loader never guesses).

    1. an explicit ``contact`` field wins; an invalid value means ``never``;
    2. otherwise the level's default (``never`` at every level). A leftover ``watched`` flag never grants
       contact on its own (run ``hw migrate-contact`` to convert it).
    """
    if rec.get("contact") is not None:
        return rec["contact"] if rec["contact"] in CONTACTS else "never"
    return LEVEL_DEFAULTS[level_of(rec)]["contact"]


def agent_ssh_of(rec: dict) -> str:
    """``allowed`` only for that exact value on a valid, unrestricted record: a typo never opens access."""
    if rec.get("agent_ssh") != "allowed" or level_of(rec) == RESTRICTED or not rec.get("valid", True) or record_problems(rec):
        return "blocked"
    return "allowed"


def _refuse_restricted_agent_ssh(type, agent_ssh):
    if type == RESTRICTED and agent_ssh == "allowed":
        raise HorosError("restricted machine: agent ssh stays blocked")


def _refuse_restricted_raise(type, contact, operator):
    """A restricted machine's contact stays never unless the operator path (CLI, dashboard click) sets it."""
    if type == RESTRICTED and contact != "never" and not operator:
        raise HorosError(f"restricted machine: contact above never is operator-only (got {contact!r})")


def _refuse_agent_contact(machine, cur, new):
    """The hw_contact / hw_watch tools only lower contact, and never leave connected (5.1: that removes the agent)."""
    if CONTACTS.index(new) > CONTACTS.index(cur):
        raise OperatorOnly(f"raising the contact of {machine!r} from {cur} to {new} is operator-only",
                           *contact_command(machine, new))
    if cur == CONNECTED != new:
        raise OperatorOnly(f"{machine!r} is connected, and leaving connected is operator-only", "agent", "uninstall", machine)


def _refuse_uninstalled_connect(rec, contact):
    """5.1: a record reads connected only once its install succeeded (a live agent block is on the record)."""
    if contact == CONNECTED and (rec.get("agent") or {}).get("state") not in AGENT_LIVE:
        raise HorosError("connected needs an installed agent (the install writes the agent block first)")


def _refuse_live_agent(rec, force_forget):
    """5.1: leaving connected or retiring is a decommission: uninstall first; only --force-forget drops the block."""
    if (rec.get("agent") or {}).get("state", "none") != "none" and not force_forget:
        raise HorosError(f"{rec.get('machine')!r} has an agent (state {rec['agent']['state']}): uninstall it first "
                            "(--force-forget drops the record's agent block and leaves the daemon on the box)")
    rec.pop("agent", None)


def record_problems(rec: dict) -> list:
    """Spec 1 validation. A non-empty result means the record is invalid (shown without buttons, contact never).

    ``watched`` is only a derived write mirror of ``contact == watched`` (HNIC erratum to 3.1/3.2):
    it is never a problem and never grants contact.
    """
    problems = []
    rid = rec.get("id", rec.get("machine"))
    if not isinstance(rid, str) or not ID_RE.match(rid):
        problems.append("id must match ^[a-z0-9][a-z0-9-]{0,62}$ (set 'id' explicitly)")
    if rec.get("oob") is not None:
        from . import oob  # lazy: it imports this module
        problems += oob.problems(rec)
    creds = rec.get("credentials")  # R2-03 spec 3.1: validated like the rest of the record
    if creds is not None:
        from . import credentials
        if not isinstance(creds, list):
            problems.append("credentials must be a list")
        else:
            seen = set()
            for c in creds:
                if not isinstance(c, dict):
                    problems.append("each credential must be a mapping")
                    continue
                if c.get("id") in seen:
                    problems.append(f"duplicate credential id {c.get('id')!r}")
                seen.add(c.get("id"))
                problems += [f"credential {c.get('id')!r}: {p}"
                             for p in credentials.credential_problems(c, owner_id=rid)]
    return problems


def record_id(rec: dict):
    rid = rec.get("id", rec.get("machine"))
    return rid if isinstance(rid, str) and ID_RE.match(rid) else None


def new_record(machine, board, access="none", type=None, lock="none", contact="never", vault=None,
               id=None, console=None, operator=False, credentials=None, notes="", agent_ssh="blocked"):
    from . import credentials as _credentials_mod  # lazy: credentials imports this module
    credential_problems = _credentials_mod.credential_problems
    if not machine or not isinstance(machine, str):
        raise HorosError("machine is required")
    if not board or not isinstance(board, str):
        raise HorosError("board is required")
    _check(access, ACCESS, "access")
    _check(lock, LOCKS, "lock")
    _check(contact, CONTACTS, "contact")
    _check(agent_ssh, AGENT_SSH, "agent_ssh")
    check_notes(notes)
    if type is not None:
        _check(type, TYPES, "type")
    _refuse_restricted_agent_ssh(type, agent_ssh)
    _refuse_restricted_raise(type, contact, operator)
    if contact == CONNECTED:  # a brand-new record has no agent block to connect
        raise HorosError("connected needs an installed agent: add the machine, then install")
    for ref in vault or []:
        if _is_vault_value(ref):
            raise HorosError("vault entries must be reference names, not values")
    creds = list(credentials or [])
    seen_cids = set()
    for c in creds:
        if not isinstance(c, dict):
            raise HorosError("each credential must be a mapping")
        probs = credential_problems(c, owner_id=id or machine)
        if probs:
            raise HorosError(f"credential {c.get('id')!r}: {probs[0]}")
        if c["id"] in seen_cids:
            raise HorosError(f"duplicate credential id {c['id']!r}")
        seen_cids.add(c["id"])
    rid = id if id is not None else machine
    if not isinstance(rid, str) or not ID_RE.match(rid):
        raise HorosError(f"id must match {ID_RE.pattern} (got {rid!r})")
    rec = {
        "id": rid,
        "machine": machine,
        "board": board,
        "access": access,
        "lock": lock,
        "contact": contact,
        "watched": contact in SCHEDULED,
        "vault": list(vault or []),
    }
    if creds:
        rec["credentials"] = creds
    if notes:
        rec["notes"] = notes
    if agent_ssh != "blocked":
        rec["agent_ssh"] = agent_ssh
    if type is not None:
        rec["type"] = type
    if console not in (None, {}):
        kinds, alias, url, _w = validate_console(console)
        rec["console"] = {"kinds": kinds, **({"ssh_alias": alias} if alias else {}), **({"url": url} if url else {})}
    return rec


def _check_also_on(cred, owner, records):
    """Spec 3.1: also_on ids must exist in the inventory and differ from the owner."""
    ids = {record_id(r) for r in records} | {r.get("machine") for r in records}
    for a in cred.get("also_on") or []:
        if a in (owner.get("id"), owner.get("machine")):
            raise HorosError("also_on must differ from the owner")
        if a not in ids:
            raise HorosError(f"also_on {a!r} is not a known machine")


def duplicate_ids(records) -> frozenset:
    """Ids carried by more than one record: ambiguous, so every such record is invalid (fails closed)."""
    seen, dups = set(), set()
    for r in records:
        rid = record_id(r)
        if rid is None:
            continue
        (dups if rid in seen else seen).add(rid)
    return frozenset(dups)


def notes_of(rec: dict) -> str:
    """R2-04 T1: a hand-edited bad notes value reads as empty rather than reaching an agent."""
    try:
        return check_notes(rec.get("notes") or "")
    except HorosError:
        return ""


def effective(rec: dict, dup_ids=frozenset()) -> dict:
    """Record plus derived fields: untagged => production, capped at L0; contact resolved."""
    out = dict(rec)
    tagged = bool(rec.get("type"))
    out["type"] = rec.get("type") or "production"
    out["tagged"] = tagged
    out["cap"] = None if tagged else UNTAGGED_CAP
    out.setdefault("lock", "none")
    problems = record_problems(rec)
    if record_id(rec) in dup_ids:
        problems.append("duplicate id: more than one record carries this id")
    out["id"] = record_id(rec)
    out["valid"] = not problems
    out["problems"] = problems
    out["contact"] = effective_contact(rec) if not problems else "never"
    out["watched"] = out["contact"] in SCHEDULED
    out["level"] = level_of(rec)
    out["console_mode"] = LEVEL_DEFAULTS[out["level"]]["console"]
    out["agent_actions"] = LEVEL_DEFAULTS[out["level"]]["agent_actions"]
    out["console_warnings"] = validate_console(rec.get("console"))[3]
    out.setdefault("vault", [])
    out.setdefault("credentials", [])  # R2-03 spec 3.1: a v1 record simply has none
    out["notes"] = notes_of(rec)
    out["agent_ssh"] = agent_ssh_of(out)
    return out


def _mutator(fn):
    """Hold an exclusive flock on <inventory>.lock across the whole load->modify->save."""

    @functools.wraps(fn)
    def wrapper(self, *a, **k):
        with self._locked():
            return fn(self, *a, **k)

    return wrapper


class YamlFile:
    """One operator-owned YAML file: changes hold <file>.lock, and every write is atomic and 0600."""

    def __init__(self, path):
        self.path = Path(path)

    @contextlib.contextmanager
    def _locked(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.with_name(self.path.name + ".lock"), "a") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _write(self, data, prefix) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = _dump(data)
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=prefix, suffix=".tmp")
        try:
            os.fchmod(fd, FILE_MODE)
            with os.fdopen(fd, "w") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


class Inventory(YamlFile):
    def __init__(self, path=None):
        super().__init__(path or default_path())

    def upgrade_hint(self) -> str | None:
        """2.4 used the process home, even for calls served for another profile. Check paths only."""
        if self.path.exists() or self.path != default_path():
            return None
        root = host.hermes_root() / "plugin-data" / PLUGIN_ID / "inventory.yaml"
        if root.is_file():
            return sharing_hint(host.profile_home().name, root)
        process = host.process_home()
        old = process / "plugin-data" / PLUGIN_ID / "inventory.yaml"
        if process.parent.name == "profiles" and old.is_file():
            return (f"Inventories are per profile since 2.5.0. The old gateway inventory is at {old}. "
                    f"The operator can copy it to {root} or set plugins.entries.{PLUGIN_ID}.settings.inventory_path "
                    "to the old file in this profile's config.yaml.")
        return None

    # -- file io -----------------------------------------------------
    def load(self) -> list:
        if not self.path.exists():
            return []
        data = _load(self.path.read_text()) or {}
        records = data.get("records", []) if isinstance(data, dict) else []
        if not isinstance(records, list):
            raise HorosError(f"{self.path}: 'records' must be a list")
        return records

    def save(self, records: list) -> None:
        self._write({"records": records}, ".inv-")

    def _find(self, records, machine):
        for rec in records:
            if rec.get("machine") == machine:
                return rec
        hint = self.upgrade_hint()
        raise HorosError(f"unknown machine {machine!r}" + (f". {hint}" if hint else ""))

    # -- queries -----------------------------------------------------
    def list(self, board=None, type=None, watched=None, contact=None) -> list:
        out = []
        records = self.load()
        dups = duplicate_ids(records)
        for rec in records:
            e = effective(rec, dups)
            if board is not None and e["board"] != board:
                continue
            if type is not None and e["type"] != type:
                continue
            if watched is not None and e["watched"] != bool(watched):
                continue
            if contact is not None and e["contact"] != contact:
                continue
            out.append(e)
        return out

    def get(self, machine) -> dict:
        return effective(self._find(self.load(), machine))

    # -- mutations (file only) --------------------------------------
    @_mutator
    def add(self, machine, board, access="none", type=None, vault=None, contact="never", id=None, console=None,
            operator=False, notes="", proposed_type=None):
        records = self.load()
        rec = new_record(machine, board, access, type, contact=contact, vault=vault, id=id, console=console,
                         operator=operator, notes=notes)
        if proposed_type is not None:
            _check(proposed_type, TYPES, "type")
            rec["proposed_type"] = proposed_type
        if any(r.get("machine") == machine or record_id(r) == rec["id"] for r in records):
            raise HorosError(f"{machine!r} (id {rec['id']!r}) already exists")
        records.append(rec)
        self.save(records)
        return effective(rec)

    @_mutator
    def retire(self, machine, force_forget=False):
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; unlock it first")
        _refuse_live_agent(rec, force_forget)
        records.remove(rec)
        self.save(records)
        return {"retired": machine}

    @_mutator
    def set_type(self, machine, type, operator=False, changed=None):
        """``changed(old, new)``: called as in set_agent_ssh when the new type takes agent ssh away."""
        _check(type, TYPES, "type")
        records = self.load()
        rec = self._find(records, machine)
        if not operator:
            raise OperatorOnly(f"changing the type of {machine!r} is operator-only", "type", machine, type)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; type change refused")
        if type == RESTRICTED:  # entering restricted never keeps a raised contact
            if effective_contact(rec) == CONNECTED:  # ...and must not silently leave connected (5.1)
                raise HorosError("connected machine: decommission the agent before making it restricted")
            if (rec.get("agent") or {}).get("state") in ("installing", *AGENT_LIVE):  # it will be connected in a moment
                raise HorosError("the machine has an agent or is getting one: uninstall it before making it restricted")
            rec["contact"], rec["watched"] = "never", False
        old = agent_ssh_of(rec)
        if type == RESTRICTED:
            rec.pop("agent_ssh", None)
        rec["type"] = type
        rec.pop("proposed_type", None)
        self._save_agent_ssh(records, old, agent_ssh_of(rec), changed)
        return effective(rec)

    @_mutator
    def set_board(self, machine, board, operator=False):
        """Move a machine to another board, on the operator path only: the board decides which teams reach it."""
        board = board.strip() if isinstance(board, str) else board
        if not board or not isinstance(board, str):
            raise HorosError("board is required")
        records = self.load()
        rec = self._find(records, machine)
        if not operator:
            raise OperatorOnly(f"moving {machine!r} to another board is operator-only", "board", machine, board)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; board change refused")
        rec["board"] = board
        self.save(records)
        return effective(rec)

    @_mutator
    def set_notes(self, machine, notes):
        """R2-04 T1: replace the machine's notes ("" clears). Frozen refuses, like every other mutation."""
        check_notes(notes)
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; notes change refused")
        if notes:
            rec["notes"] = notes
        else:
            rec.pop("notes", None)
        self.save(records)
        return effective(rec)

    @_mutator
    def set_oob(self, machine, slot, entry):
        """Operator path only: record the machine's BMC or IP-KVM (``slot``), or drop it with None."""
        from . import oob  # lazy: it imports this module
        _check(slot, oob.SLOTS, "slot")
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; BMC and IP-KVM changes refused")
        block = dict(rec.get("oob") or {})
        if entry is not None:
            block[slot] = oob.check_entry(slot, entry)
        elif block.pop(slot, None) is None:
            raise HorosError(f"{machine!r} has no {slot} recorded")
        if block:
            rec["oob"] = block
        else:
            rec.pop("oob", None)
        self.save(records)
        return effective(rec)

    @_mutator
    def set_agent_ssh(self, machine, value, changed=None):
        """Operator path only (CLI, page), never a tool: may agents ssh to this machine themselves?

        ``changed(old, new)`` runs under the lock just before a real change is saved, so audit lines keep the order of the
        changes, and one that cannot be written (it raises) leaves the machine as it was."""
        _check(value, AGENT_SSH, "agent ssh")
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; agent ssh change refused")
        _refuse_restricted_agent_ssh(level_of(rec), value)
        old = agent_ssh_of(rec)
        if value == "blocked":
            rec.pop("agent_ssh", None)
        else:
            rec["agent_ssh"] = value
        self._save_agent_ssh(records, old, agent_ssh_of(rec), changed)
        return effective(rec)

    def _save_agent_ssh(self, records, old, new, changed):
        """save(), with ``changed`` told first. When the save then fails it is told the way back, so the audit trail always
        ends on the stored value."""
        tell = changed if changed and new != old else None
        if tell:
            tell(old, new)
        try:
            self.save(records)
        except BaseException:
            if tell:
                tell(new, old)
            raise

    @_mutator
    def set_lock(self, machine, lock, operator=False):
        """Anyone may freeze; only the operator path unfreezes."""
        _check(lock, LOCKS, "lock")
        records = self.load()
        rec = self._find(records, machine)
        if lock == "none" and rec.get("lock") == "frozen" and not operator:
            raise OperatorOnly(f"{machine!r} is frozen, and unfreezing is operator-only", "lock", machine, lock)
        rec["lock"] = lock
        self.save(records)
        return effective(rec)

    @_mutator
    def set_contact(self, machine, contact, operator=False, force_forget=False):
        """``contact``: the new one, or a function that names it from the one the machine has now."""
        records = self.load()
        rec = self._find(records, machine)
        cur = effective_contact(rec)
        if callable(contact):
            contact = contact(cur)
        _check(contact, CONTACTS, "contact")
        if not operator:
            _refuse_agent_contact(machine, cur, contact)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; contact change refused")
        if cur != contact:
            _refuse_uninstalled_connect(rec, contact)
            if cur == CONNECTED:
                _refuse_live_agent(rec, force_forget)
        rec["contact"] = contact
        rec["watched"] = contact in SCHEDULED
        self.save(records)
        return effective(rec)

    @_mutator
    def set_agent(self, machine, fields, keep=(), expect=None):
        """Horos-written agent block (5.2): merge ``fields`` (lifecycle, handshake failures, policy edits), but leave those
        named in ``keep`` as they are when the block has them; ``None`` removes the block. With ``expect``, nothing changes
        unless the block still holds those values. Frozen does not stop this bookkeeping; it stops the lifecycle that calls
        it."""
        records = self.load()
        rec = self._find(records, machine)
        old = rec.get("agent") or {}
        if expect and any(old.get(k) != v for k, v in expect.items()):
            return effective(rec)
        if fields is None:
            rec.pop("agent", None)
        else:
            unknown = sorted(set(fields) - set(AGENT_FIELDS))
            if unknown:
                raise HorosError(f"unknown agent fields: {', '.join(unknown)}")
            if "state" in fields:
                _check(fields["state"], AGENT_STATES, "agent.state")
            if fields.get("bin") is not None and not (isinstance(fields["bin"], str) and BIN_RE.fullmatch(fields["bin"])):
                raise HorosError(f"agent.bin must match {BIN_RE.pattern}")
            rec["agent"] = {**{"state": "none"}, **old, **fields, **{k: old[k] for k in keep if old.get(k)}}
        self.save(records)
        return effective(rec)

    # -- credentials (R2-03 C1): file only, frozen refuses every state-changing edit (spec 6.3) --
    def _cred_rec(self, records, machine):
        rec = self._find(records, machine)
        for c in rec.get("credentials") or []:
            if c.get("id") == self._cred_id:
                return rec, c
        raise HorosError(f"unknown credential {self._cred_id!r} on {machine!r}")

    @_mutator
    def cred_add(self, machine, fields):
        from . import credentials
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; credential add refused")
        cred, warnings = credentials.build(fields)
        if any(c.get("id") == cred["id"] for c in rec.get("credentials") or []):
            raise HorosError(f"credential {cred['id']!r} already exists on {machine!r}")
        _check_also_on(cred, rec, records)
        rec.setdefault("credentials", []).append(cred)
        self.save(records)
        return {"credential": cred, "warnings": warnings}

    @_mutator
    def cred_adopt(self, machine, name, kind, id=None):
        """Promote an R1 vault name to a credential (spec 3.1); the name stays in the vault list."""
        from . import credentials
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; credential adopt refused")
        if name not in (rec.get("vault") or []):
            raise HorosError(f"{name!r} is not one of {machine!r}'s vault refs")
        cid = id if id is not None else re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
        cred, warnings = credentials.build({"id": cid, "kind": kind, "vault_ref": name})
        if any(c.get("id") == cred["id"] for c in rec.get("credentials") or []):
            raise HorosError(f"credential {cred['id']!r} already exists on {machine!r}")
        rec.setdefault("credentials", []).append(cred)
        self.save(records)
        return {"credential": cred, "warnings": warnings}

    @_mutator
    def cred_edit(self, machine, cid, fields, ca=None):
        """``ca``: certificate fields to merge into the ones stored now, or a function that names them from those;
        ``fields["ca"]`` replaces them all."""
        from . import credentials
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; credential edit refused")
        self._cred_id = cid
        rec, cred = self._cred_rec(records, machine)
        # R2-04 P1: both editors send only the rotation fields the operator changed.
        if isinstance(fields.get("rotation"), dict) and isinstance(cred.get("rotation"), dict):
            fields = {**fields, "rotation": {**cred["rotation"], **fields["rotation"]}}
        if ca:
            stored = cred.get("ca") or {}
            fields = {**fields, "ca": {**stored, **(ca(stored) if callable(ca) else ca)}}
        if fields.get("expires") == "":
            fields = {**fields, "expires": None}
        cred, warnings = credentials.normalize({**cred, **fields})
        probs = credentials.credential_problems(cred, owner_id=record_id(rec))
        if probs:
            raise HorosError("; ".join(probs))
        _check_also_on(cred, rec, records)
        rec["credentials"] = [cred if c.get("id") == cid else c for c in rec.get("credentials") or []]
        self.save(records)
        return {"credential": cred, "warnings": warnings}

    @_mutator
    def cred_retire(self, machine, cid):
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; credential retire refused")
        self._cred_id = cid
        rec, cred = self._cred_rec(records, machine)
        cred["state"] = "retired"
        self.save(records)
        return {"credential": cred}

    @_mutator
    def cred_set_runtime(self, machine, cid, *, expect_state=None, **fields):
        """Spec 6.3/6.4: the apply's own bookkeeping (state mutex, fingerprint, last_rotated). Not refused when
        frozen: the gates refused frozen before the first change, and an apply must always clear its mutex.
        ``expect_state`` makes the write a check-and-set (another apply holds the mutex -> apply_running)."""
        from . import credentials
        unknown = set(fields) - {"state", "fingerprint", "last_rotated"}
        if unknown:
            raise HorosError(f"unknown runtime fields: {', '.join(sorted(unknown))}")
        records = self.load()
        self._cred_id = cid
        rec, cred = self._cred_rec(records, machine)
        if expect_state is not None and cred.get("state", "active") not in expect_state:
            raise HorosError("apply_running")
        if cred.get("state") == "retired":  # retired while the apply ran: that stands
            fields.pop("state", None)
        new = {**cred, **fields}
        probs = credentials.credential_problems(new, owner_id=record_id(rec))
        if probs:
            raise HorosError("; ".join(probs))
        rec["credentials"] = [new if c.get("id") == cid else c for c in rec.get("credentials") or []]
        self.save(records)
        return {"credential": new}

    @_mutator
    def cred_mark_rotated(self, machine, cid, date=None):
        """Spec 8.5: password/token only; the operator rotated it elsewhere, Horos reads no value."""
        import datetime
        from . import credentials
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; credential mark-rotated refused")
        self._cred_id = cid
        rec, cred = self._cred_rec(records, machine)
        if cred.get("kind") not in ("password", "token"):
            raise HorosError(f"mark-rotated is password/token only (kind {cred.get('kind')!r})")
        cred["last_rotated"] = (credentials._date(date, "--date") if date else
                                datetime.date.today()).isoformat()
        self.save(records)
        return {"credential": cred}

    @_mutator
    def set_console(self, machine, kinds=None, ssh_alias=None, url=None):
        """Operator CLI only (not a tool): record console options. Syntax-checked; opens nothing."""
        records = self.load()
        rec = self._find(records, machine)
        if rec.get("lock") == "frozen":
            raise HorosError(f"{machine!r} is frozen; console change refused")
        con = {"kinds": list(kinds or [])}
        if ssh_alias is not None:
            con["ssh_alias"] = ssh_alias
        if url is not None:
            con["url"] = url
        k, alias, u, warnings = validate_console(con)
        if warnings or k != con["kinds"] or (ssh_alias is not None and alias is None) or (url is not None and u is None):
            raise HorosError("invalid console options: " + "; ".join(warnings or ["bad field"]))
        rec["console"] = con
        self.save(records)
        return effective(rec)

    def set_watch(self, machine, on, operator=False):
        """watch on -> contact watched. off -> never (an on-request machine stays on-request).

        A connected record is already scheduled: watch refuses it in both directions (5.1)."""
        def wanted(cur):
            if cur == CONNECTED:
                raise HorosError(f"{machine!r} is connected: watch cannot change it (the operator manages the agent)")
            if on:
                return "watched"
            return "on-request" if cur == "on-request" else "never"
        return self.set_contact(machine, wanted, operator=on and operator)

    @_mutator
    def propose_type(self, machine, proposed):
        """Discovery only: records a suggestion, never sets type."""
        _check(proposed, TYPES, "proposed_type")
        records = self.load()
        rec = self._find(records, machine)
        rec["proposed_type"] = proposed
        self.save(records)
        return effective(rec)

    # -- optional seed import ---------------------------------------
    @staticmethod
    def read_seed(path) -> list:
        """Parse and validate a whole seed file; raises before anything is written."""
        try:
            data = _load(Path(path).read_text()) or {}
        except OSError as exc:
            raise HorosError(f"cannot read seed file: {exc}") from exc
        items = data.get("records") if isinstance(data, dict) else None
        if not isinstance(items, list):
            raise HorosError("seed file must hold a 'records' list")
        out, seen = [], set()
        for i, raw in enumerate(items):
            if not isinstance(raw, dict):
                raise HorosError(f"seed record {i}: must be a mapping")
            # validated by new_record; no explicit contact means never (a bare `watched` grants nothing)
            contact = raw["contact"] if raw.get("contact") is not None else "never"
            if contact == CONNECTED:
                raise HorosError(f"seed record {i}: contact connected is refused (install needs the operator)")
            try:
                rec = new_record(raw.get("machine"), raw.get("board"), raw.get("access", "none"),
                                 raw.get("type"), raw.get("lock", "none"), contact, raw.get("vault"),
                                 id=raw.get("id"), console=raw.get("console"), credentials=raw.get("credentials"),
                                 agent_ssh=raw["agent_ssh"] if raw.get("agent_ssh") is not None else "blocked")
            except HorosError as exc:
                raise HorosError(f"seed record {i}: {exc}") from exc
            if rec["machine"] in seen or rec["id"] in seen:
                raise HorosError(f"seed record {i}: duplicate id {rec['id']!r}")
            seen.add(rec["machine"])
            seen.add(rec["id"])
            out.append(rec)
        return out

    @_mutator
    def import_seed(self, path) -> dict:
        """All-or-nothing, idempotent by id: an existing id is skipped unchanged (spec 7)."""
        new = self.read_seed(path)
        records = self.load()
        have = {record_id(r) for r in records} | {r.get("machine") for r in records}
        added = [r["id"] for r in new if r["id"] not in have and r["machine"] not in have]
        skipped = [r["id"] for r in new if r["id"] in have or r["machine"] in have]
        if added:
            records.extend(r for r in new if r["id"] in added)
            self.save(records)
        return {"added": added, "skipped": skipped}

    # -- migration from the legacy watched flag ---------------------
    def plan_migrate_contact(self, records=None) -> dict:
        """Pure plan: records with no explicit contact get watched:true -> watched, else never.

        Frozen records are skipped (the same lock rule as set_contact); unlock, then migrate.
        """
        changes, frozen = [], []
        for rec in self.load() if records is None else records:
            if rec.get("contact") is not None:
                continue
            if rec.get("lock") == "frozen":
                frozen.append(rec.get("machine"))
                continue
            changes.append({"machine": rec.get("machine"),
                            "contact": "watched" if rec.get("watched") is True else "never"})
        return {"changes": changes, "skipped_frozen": frozen}

    def migrate_contact(self, write=False) -> dict:
        """Dry run by default. With write: backup (mode 0600) first, then atomic save, under the flock."""
        if not write:
            return {**self.plan_migrate_contact(), "written": False, "backup": None}
        with self._locked():
            records = self.load()
            plan = self.plan_migrate_contact(records)
            if not plan["changes"]:
                return {**plan, "written": False, "backup": None}
            backup = self.path.with_name(f"{self.path.name}.bak-{time.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}")
            fd = os.open(str(backup), os.O_WRONLY | os.O_CREAT | os.O_EXCL, FILE_MODE)
            with os.fdopen(fd, "wb") as fh:
                fh.write(self.path.read_bytes())
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(str(backup), FILE_MODE)
            target = {c["machine"]: c["contact"] for c in plan["changes"]}
            for rec in records:
                if rec.get("contact") is None and rec.get("machine") in target:
                    rec["contact"] = target[rec["machine"]]
                    rec["watched"] = rec["contact"] == "watched"
            self.save(records)
            return {**plan, "written": True, "backup": str(backup)}
