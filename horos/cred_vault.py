"""Horos vault resolver and redaction core (R2-03 spec 4, 14).

``SecretBytes`` holds a resolved value in memory only; ``Resolver`` is the interface a backend implements;
the redaction core (``Redactor`` + log filter) masks every secret a resolver has handled, in plain, base64
and hex form, and any PEM block, from log lines and exception text. Errors carry a code and fixed text,
never a value. ``BwResolver`` is the real backend (the Bitwarden ``bw`` CLI, plan Q1); ``BackendNotConfigured``
is the default and fails closed on every operation. The fake backend lives in ``tests/fake_vault.py``.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import re
import subprocess

from .credentials import check_ref
from .store import HorosError

MASK = "<redacted>"
MIN_MASKED_LEN = 4  # a shorter value would shred ordinary log text; callers keep such values out of logs
META_FIELDS = ("id", "name", "revisionDate")  # spec 14.2: the only vault JSON fields selected before logging
CHILD_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TZ", "USER", "LOGNAME")  # spec 14.1
_PEM_BLOCK = re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.DOTALL)
_PEM_MARKER = re.compile(r"-----(?:BEGIN|END)[A-Z0-9 ]*-----")


# -- typed errors ------------------------------------------------------------
class VaultError(HorosError):
    """Base of the vault errors; ``code`` is the stable token, the text is fixed (never a value)."""
    code = "vault_error"

    def __init__(self, text=None):
        super().__init__(text or self.code.replace("_", " "))


class VaultLocked(VaultError):
    code = "vault_locked"


class VaultUnreachable(VaultError):
    code = "vault_unreachable"


class ItemMissing(VaultError):
    code = "item_missing"


class VaultServerMismatch(VaultError):
    code = "vault_server_mismatch"

    def __init__(self):
        super().__init__("vault server does not match the configured profile")  # never the server's own text


class VaultNotConfigured(VaultError):
    code = "vault_not_configured"

    def __init__(self):
        super().__init__("vault backend not configured")


# -- SecretBytes -------------------------------------------------------------
class SecretBytes:
    """A secret value in memory: never printed, formatted, serialised or pickled; ``close()`` zeroes it."""
    __slots__ = ("_buf",)

    def __init__(self, value=b""):
        if isinstance(value, str):
            value = value.encode()
        elif not isinstance(value, (bytes, bytearray, memoryview)):
            raise TypeError("SecretBytes takes bytes or str")
        object.__setattr__(self, "_buf", bytearray(value))

    def __setattr__(self, name, value):
        raise AttributeError("SecretBytes is immutable")

    def reveal(self) -> bytes:
        """The value, as a copy, for stdin or a private agent socket only (spec 4)."""
        if self._buf is None:
            raise ValueError("SecretBytes is closed")
        return bytes(self._buf)

    def close(self):
        buf = self._buf
        if buf is not None:
            buf[:] = bytes(len(buf))
            object.__setattr__(self, "_buf", None)

    @property
    def closed(self):
        return self._buf is None

    def __len__(self):
        return 0 if self._buf is None else len(self._buf)

    def __bool__(self):
        return bool(len(self))

    def __repr__(self):
        return MASK

    __str__ = __repr__

    def __format__(self, spec):
        return MASK

    def __reduce_ex__(self, protocol):
        raise TypeError("SecretBytes cannot be pickled")

    __reduce__ = __getstate__ = __copy__ = __deepcopy__ = lambda self, *a: (_ for _ in ()).throw(
        TypeError("SecretBytes cannot be copied or serialised"))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# -- redaction ---------------------------------------------------------------
class Redactor:
    """Masks registered secret values (plain, base64, hex) and PEM material in text."""

    def __init__(self):
        self._forms: set[str] = set()

    def register(self, value):
        raw = value.reveal() if isinstance(value, SecretBytes) else value.encode() if isinstance(value, str) else bytes(value)
        if len(raw) < MIN_MASKED_LEN:
            return
        forms = {raw, base64.b64encode(raw), base64.urlsafe_b64encode(raw), raw.hex().encode(), raw.hex().upper().encode()}
        for form in forms:
            self._forms.add(form.decode("latin-1"))
            self._forms.add(form.rstrip(b"=").decode("latin-1"))

    def clear(self):
        self._forms.clear()

    def scrub(self, text) -> str:
        text = str(text)
        text = _PEM_BLOCK.sub(MASK, text)
        for form in sorted(self._forms, key=len, reverse=True):
            if form and form in text:
                text = text.replace(form, MASK)
        return _PEM_MARKER.sub(MASK, text)


REDACTOR = Redactor()


class RedactionFilter(logging.Filter):
    """Masks the message, its arguments and the exception chain of a log record (spec 14.1)."""

    def __init__(self, redactor=REDACTOR):
        super().__init__()
        self.redactor = redactor

    def filter(self, record):
        record.msg = self.redactor.scrub(record.getMessage())
        record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = self.redactor.scrub(record.exc_text)
        if record.stack_info:
            record.stack_info = self.redactor.scrub(record.stack_info)
        return True


_prior_factory = None


def install(redactor=REDACTOR):
    """Mask every log record process-wide, at creation (a filter on one logger would miss children)."""
    global _prior_factory
    if _prior_factory is not None:
        return
    _prior_factory = logging.getLogRecordFactory()
    prior, flt = _prior_factory, RedactionFilter(redactor)

    def factory(*args, **kwargs):
        record = prior(*args, **kwargs)
        flt.filter(record)
        return record

    logging.setLogRecordFactory(factory)


def uninstall():
    global _prior_factory
    if _prior_factory is not None:
        logging.setLogRecordFactory(_prior_factory)
        _prior_factory = None


def select_meta(stdout) -> dict:
    """Spec 14.2: pick the non-secret fields (id, name, revisionDate) out of vault JSON before anything is logged."""
    try:
        data = json.loads(stdout)
    except (TypeError, ValueError):
        raise VaultError("vault returned unreadable output") from None
    if not isinstance(data, dict):
        raise VaultError("vault returned unreadable output")
    return {k: data[k] for k in META_FIELDS if isinstance(data.get(k), str)}


def _bw_session():
    """The vault session through Hermes' secret route (catalog rule 11: the active profile's value, never another's);
    outside Hermes (the MCP server, tests) the process environment."""
    try:
        from agent.secret_scope import get_secret  # public plugin API; lazy: plain modules never import Hermes
    except ImportError:
        return os.environ.get("BW_SESSION")
    return get_secret("BW_SESSION")


def child_env(environ=None, extra=None) -> dict:
    """Spec 14.1: an allow-listed environment for children; vault session variables pass only via ``extra``."""
    environ = os.environ if environ is None else environ
    env = {k: environ[k] for k in CHILD_ENV if k in environ}
    env.update(extra or {})
    return env


# -- resolver ----------------------------------------------------------------
class Resolver:
    """Spec 4 interface. Backends implement ``_get``, ``_put``, ``_exists`` and ``check``; every value passing
    through is registered with the redactor, refs are validated, and unexpected backend failures become a
    fixed-text ``vault_unreachable`` (the backend's own text could carry a value)."""

    def __init__(self, redactor=REDACTOR):
        self.redactor = redactor

    def get(self, ref) -> SecretBytes:
        value = self._call(self._get, check_ref(ref))
        self.redactor.register(value)
        return value

    def put_new_version(self, ref, value: SecretBytes) -> dict:
        self.redactor.register(value)
        return self._call(self._put, check_ref(ref), value)

    def exists(self, ref) -> bool:
        return self._call(self._exists, check_ref(ref))

    def status(self) -> str:
        return vault_status(self)["vault"]

    @staticmethod
    def _call(fn, *args):
        try:
            return fn(*args)
        except VaultError:
            raise
        except Exception:
            raise VaultUnreachable("vault backend failed") from None

    def check(self):
        """Return None when ready; raise ``VaultLocked`` / ``VaultUnreachable`` / ``VaultNotConfigured``."""
        raise NotImplementedError

    def _get(self, ref):
        raise NotImplementedError

    def _put(self, ref, value):
        raise NotImplementedError

    def _exists(self, ref):
        raise NotImplementedError


class BackendNotConfigured(Resolver):
    """The real-backend boundary (plan Q1 open: how the gateway reaches Vaultwarden). Fails closed."""

    def check(self):
        raise VaultNotConfigured()

    def _get(self, ref):
        raise VaultNotConfigured()

    def _put(self, ref, value):
        raise VaultNotConfigured()

    _exists = _get


# -- bw CLI backend (spec 4, 14; plan C2) --------------------------------------
BW_TIMEOUT = 60  # seconds per bw call
BW_SERVERS = {"com": ("https://vault.bitwarden.com", "https://bitwarden.com"),
              "eu": ("https://vault.bitwarden.eu", "https://bitwarden.eu")}
BW_FIELDS = ("notes", "password")  # the item field a ref's ``#field`` may name; default ``notes`` (a secure note)


def _norm_url(url):
    return str(url).strip().rstrip("/").lower()


class BwResolver(Resolver):
    """Spec 4: the ``bw`` CLI, fixed argv (no shell). ``BW_SESSION`` reaches only the child env (allow-list); item
    JSON for writes goes on stdin as base64 (what ``bw create/edit item`` reads), never argv. Profiles:
    ``vaultwarden`` (self-hosted, ``server`` required) or ``bitwarden`` (``region`` com|eu). ``bw status`` runs
    first and its serverUrl must match the profile. bw's own text is classified, never kept or echoed."""

    def __init__(self, profile, server=None, region="com", bw="bw", environ=None, **kw):
        super().__init__(**kw)
        if profile == "vaultwarden":
            if not isinstance(server, str) or not re.match(r"https?://[^\s/@]+(/\S*)?$", server.strip()):
                raise VaultNotConfigured()
            self.servers = (_norm_url(server),)
        elif profile == "bitwarden":
            if region not in BW_SERVERS:
                raise VaultNotConfigured()
            self.servers = BW_SERVERS[region]
        else:
            raise VaultNotConfigured()
        self.profile, self.bw, self.environ = profile, bw, environ

    def _run(self, args, stdin=None):
        """Run ``bw <args>`` with an allow-listed env plus the session; return (rc, stdout bytes, stderr bytes)."""
        environ = os.environ if self.environ is None else self.environ
        session = environ.get("BW_SESSION") if self.environ is not None else _bw_session()
        extra = {"BW_SESSION": session} if session else {}
        try:
            p = subprocess.run([self.bw, *args, "--nointeraction"], input=stdin, capture_output=True,
                               env=child_env(environ, extra), timeout=BW_TIMEOUT, check=False)
        except (OSError, subprocess.SubprocessError):
            raise VaultUnreachable("bw could not be run") from None
        return p.returncode, p.stdout, p.stderr

    def check(self):
        rc, out, _err = self._run(["status"])
        try:
            st = json.loads(out)
            state, url = st["status"], st.get("serverUrl")
        except (TypeError, ValueError, KeyError, AttributeError):
            raise VaultUnreachable("bw status unreadable") from None
        if rc != 0:
            raise VaultUnreachable()
        if (_norm_url(url) if url else "") not in (self.servers + (("",) if self.profile == "bitwarden" else ())):
            raise VaultServerMismatch()  # bw reports no serverUrl for the default bitwarden.com
        if state == "locked":
            raise VaultLocked()
        if state != "unlocked":
            raise VaultUnreachable()

    @staticmethod
    def _split(ref):
        name, _, field = ref.partition("#")
        if field and field not in BW_FIELDS or not name:
            raise VaultError("vault ref names an unsupported item field")
        return name, field or "notes"

    def _item(self, name):
        """The item whose name (or id) is exactly ``name``, as (meta, parsed JSON); ``bw get item`` searches, so
        a different name or several matches never pass."""
        self.check()
        rc, out, err = self._run(["get", "item", name])
        if rc != 0:
            low = err.lower()
            if b"more than one" in low:
                raise VaultError("vault ref matches several items")
            if b"not found" in low:
                raise ItemMissing()
            raise VaultLocked() if b"locked" in low else VaultUnreachable()
        meta = select_meta(out)
        if name not in (meta.get("name"), meta.get("id")):
            raise ItemMissing()
        return meta, json.loads(out)

    @staticmethod
    def _read(item, field):
        value = item.get("notes") if field == "notes" else (item.get("login") or {}).get("password")
        if not isinstance(value, str) or not value:
            raise ItemMissing()
        return value

    def _get(self, ref):
        name, field = self._split(ref)
        return SecretBytes(self._read(self._item(name)[1], field))

    def _exists(self, ref):
        name, field = self._split(ref)
        try:
            self._read(self._item(name)[1], field)
        except ItemMissing:
            return False
        return True

    def _put(self, ref, value):
        """Spec 6.4 step 3: a new version of the item (``bw edit item``), or the item itself (``bw create item``)."""
        name, field = self._split(ref)
        secret = value.reveal().decode()
        try:
            meta, item = self._item(name)
            verb, args = "edit", [meta["id"]]
        except ItemMissing:
            item = {"type": 2, "name": name, "favorite": False, "secureNote": {"type": 0}} if field == "notes" else \
                {"type": 1, "name": name, "favorite": False, "login": {}}
            verb, args = "create", []
        if field == "notes":
            item["notes"] = secret
        else:
            item.setdefault("login", {})["password"] = secret
        body = base64.b64encode(json.dumps(item).encode())
        rc, out, _err = self._run([verb, "item", *args], stdin=body)
        if rc != 0:
            raise VaultUnreachable("vault write failed")
        return select_meta(out)


def from_settings(settings) -> Resolver:
    """Build the resolver the operator configured under ``plugins.entries.horos.settings.vault``
    (``backend`` vaultwarden|bitwarden, ``server``, ``region``; flat ``vault.<key>`` also read). Anything absent or
    malformed is ``BackendNotConfigured`` (fails closed)."""
    nested = settings.get("vault") if isinstance(settings.get("vault"), dict) else {}
    cfg = {**nested, **{k[len("vault."):]: v for k, v in settings.items() if k.startswith("vault.")}}
    if cfg.get("backend") not in ("vaultwarden", "bitwarden"):
        return BackendNotConfigured()
    try:
        return BwResolver(cfg["backend"], server=cfg.get("server"), region=cfg.get("region") or "com")
    except VaultNotConfigured:
        return BackendNotConfigured()


def vault_status(resolver) -> dict:
    """Logic behind ``GET /vault/status`` (spec 4): one state token, no secret text.

    The typed errors are matched by their stable ``code`` attribute, not by class: plugin_api loads this
    module under a second package name, so a resolver from the primary import raises a look-alike class.
    """
    try:
        resolver.check()
    except Exception as exc:  # noqa: BLE001 - a backend failure is unreachable, never its text
        code = getattr(exc, "code", None)
        # only the typed codes above become a state; any other code could carry backend text
        known = ("vault_error", "vault_locked", "vault_unreachable", "item_missing", "vault_not_configured",
                 "vault_server_mismatch")
        return {"vault": code.removeprefix("vault_") if code in known else "unreachable"}
    return {"vault": "ready"}
