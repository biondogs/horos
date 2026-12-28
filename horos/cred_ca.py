"""Horos SSH CA: short-lived certificates, scheduled renewal and the operator checklist (R2-03 spec 7, 9, 14).

Two signers. ``vault``: the CA private key comes from the Resolver and goes to a PRIVATE ssh-agent (fresh 0700
dir, socket inside) through ``ssh-add -`` on stdin; ``ssh-keygen -U`` signs with the agent-held key; the agent is
killed and the dir removed in ``finally``. The key is never a file and never argv (spec 7.1, 14.2). ``command``:
a fixed argv from the record, the request as JSON on stdin, the certificate on stdout. Either way the result is
checked with ``ssh-keygen -L`` against what was asked for before it is stored. Issue is additive (spec 7.3): no
revoke step, so the production/restricted gates of 6.3 do not apply; frozen, contact and vault gates do.
Subprocess access goes through the ``proc`` argument (default: the ``subprocess`` module) so tests can observe it.
"""

from __future__ import annotations

import contextlib
import datetime
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from . import credentials
from .cred_vault import child_env
from .store import HorosError

SIGNERS = credentials.CA_SIGNERS
BACKDATE = "-5m"  # spec 7.2: clock-skew allowance
BACKDATE_S = 300
UNITS = {"m": 60, "h": 3600, "d": 86400}
VALIDITY_RE = re.compile(r"^([1-9][0-9]{0,3})([mhd])$")
USER_DEFAULT, USER_MAX = "8h", "24h"  # spec 7.2
HOST_DEFAULT, HOST_MAX = "90d", "365d"
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$")
MAX_PRINCIPALS = 16
AGENT_WAIT_S = 5.0
RUN_TIMEOUT_S = 30
CERT_LINE_RE = re.compile(r"^([a-z0-9.@-]+-cert-v01@openssh\.com) ([A-Za-z0-9+/=]+)(?: .*)?$")
PUB_LINE_RE = re.compile(r"^((?:ssh|ecdsa|sk)-[a-z0-9@.-]+) ([A-Za-z0-9+/=]+)(?: .*)?$")
FORCE_CMD_RE = re.compile(r"^[ -~]{1,256}$")
SOURCE_ADDR_RE = re.compile(r"^[0-9A-Fa-f:./,]{1,200}$")
FP_RE = re.compile(r"SHA256:[A-Za-z0-9+/=]+")
CA_PUB_PATH = "/etc/ssh/horos_ca.pub"
PRINCIPALS_PATH = "/etc/ssh/principals/%u"
PROBE_ARGV = ("sshd", "-T")  # spec 7.5: fixed argv, run by the agent/ssh transport; parsed here, no pipe


class Refused(HorosError):
    """A spec 6.3 gate refusal; ``reason`` is the token the audit and the routes carry."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _seconds(text):
    m = VALIDITY_RE.match(text) if isinstance(text, str) else None
    if not m:
        raise HorosError("validity must look like 8h or 90d")
    return int(m.group(1)) * UNITS[m.group(2)]


def _validity(text, maximum):
    seconds = _seconds(text)
    if seconds > _seconds(maximum):
        raise HorosError(f"validity {text} exceeds the maximum {maximum}")
    return seconds


def ca_config(rec, cred, host=False):
    """Spec 7.2 limits applied to the record's ``ca`` mapping -> the validated issue request."""
    ca = cred.get("ca")
    if cred.get("kind") != "ssh-cert" or not isinstance(ca, dict):
        raise HorosError("credential has no ca configuration")
    signer = ca.get("signer")
    if signer not in SIGNERS:
        raise HorosError(f"ca.signer must be one of {', '.join(SIGNERS)}")
    if host and ca.get("host_certs") is not True:
        raise HorosError("host certificates are not enabled (ca.host_certs)")
    if host:
        principals = ca.get("host_principals") or [rec["machine"]]
        bad = [p for p in principals if not isinstance(p, str) or "*" in p or not HOST_RE.match(p)]
        validity = ca.get("host_validity", HOST_DEFAULT)
        seconds = _validity(validity, HOST_MAX)
    else:
        principals = ca.get("principals") or ([cred["login_user"]] if cred.get("login_user") else [])
        bad = [p for p in principals if not isinstance(p, str) or "*" in p or not credentials.LOGIN_RE.match(p)]
        validity = ca.get("validity", USER_DEFAULT)
        seconds = _validity(validity, USER_MAX)
    if not isinstance(principals, list) or not principals or len(principals) > MAX_PRINCIPALS or bad \
            or len(set(principals)) != len(principals):
        raise HorosError("principals must be a non-empty list of valid, distinct names (never *)")
    cfg = {"signer": signer, "principals": list(principals), "validity": validity, "seconds": seconds,
           "host": host, "options": []}
    if not host:
        for key, rx in (("force_command", FORCE_CMD_RE), ("source_address", SOURCE_ADDR_RE)):
            if ca.get(key) is not None:
                if not isinstance(ca[key], str) or not rx.match(ca[key]):
                    raise HorosError(f"ca.{key} is malformed")
                cfg["options"] += ["-O", f"{key.replace('_', '-')}={ca[key]}"]
    if signer == "command":
        argv = ca.get("command")
        if (not isinstance(argv, list) or not argv or any(not isinstance(a, str) or not a or "\0" in a for a in argv)):
            raise HorosError("ca.command must be a non-empty argv list")
        cfg["command"] = list(argv)
    if not isinstance(ca.get("pubkey"), str) or not ca["pubkey"]:
        raise HorosError("ca.pubkey (the public key file to certify) is required")
    cfg["pubkey"] = ca["pubkey"]
    return cfg


def key_id(rec, cred, serial):
    """Spec 7.2: ``horos:<machine-id>:<cred-id>:<serial>``."""
    return f"horos:{rec['id']}:{cred['id']}:{serial}"


def gate(rec, cred, actor, *, vault, plan=None, now=None, others=(), ssh_cfg=None):
    """Spec 7.3/7.4 refusal tokens, in spec 6.3 order, minus the production/restricted rows (issue is additive).
    -> None when allowed, else the token. The scheduler is an allowed actor here (7.4); agents and webhooks are not."""
    if actor.get("kind") not in ("operator", "scheduler"):
        return "not_operator"
    if plan is not None and not plan.get("bindable"):
        return "not_bindable"
    if rec.get("lock") == "frozen":
        return "frozen"
    if rec.get("contact") == "never":
        return "contact_never"
    if vault != "ready":
        return f"vault_{vault}"
    if plan is not None and ((time.time() if now is None else now) >= plan["expires_at"]
                             or plan["revision"] != credentials.revision(rec, cred, others=others, ssh_cfg=ssh_cfg)):
        return "plan_stale"
    if cred.get("state") == "retired":
        return "retired"
    if cred.get("state") == "rotating":
        return "apply_running"
    return None


def _env(**extra):
    return child_env(extra=extra)


def read_subject(path, what="ca.pubkey"):
    """The public key to certify: one line, a plain public key (never a private key)."""
    try:
        line = Path(path).expanduser().read_text().strip()
    except OSError:
        raise HorosError(f"{what} is not readable") from None
    if "\n" in line or not PUB_LINE_RE.match(line):
        raise HorosError(f"{what} is not a single public key line")
    return " ".join(line.split()[:2])


@contextlib.contextmanager
def private_agent(proc=subprocess):
    """Spec 7.1: ``ssh-agent -D -a <sock>`` in a fresh 0700 dir; yields (dir, env with SSH_AUTH_SOCK)."""
    work = Path(tempfile.mkdtemp(prefix="horos-ca-"))
    sock = work / "a.sock"
    agent = proc.Popen(["ssh-agent", "-D", "-a", str(sock)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, env=_env())
    try:
        deadline = time.monotonic() + AGENT_WAIT_S
        while not sock.exists():
            if agent.poll() is not None or time.monotonic() > deadline:
                raise HorosError("ca signer unavailable (ssh-agent did not start)")
            time.sleep(0.01)  # bounded condition loop: the socket appears when the agent is listening
        yield work, _env(SSH_AUTH_SOCK=str(sock))
    finally:
        agent.terminate()
        try:
            agent.wait(timeout=5)
        except subprocess.TimeoutExpired:
            agent.kill()
            agent.wait()
        shutil.rmtree(work, ignore_errors=True)


def _run(proc, argv, env, **kw):
    try:
        return proc.run(argv, capture_output=True, env=env, timeout=RUN_TIMEOUT_S, **kw)
    except (OSError, subprocess.TimeoutExpired):
        raise HorosError(f"{argv[0]} could not run") from None


def _load_ca(resolver, ref, work, env, proc):
    """CA key -> the private agent over stdin; returns the CA public line from the agent. Never a file."""
    with resolver.get(ref) as secret:
        key = secret.reveal()
        added = _run(proc, ["ssh-add", "-"], env, input=key if key.endswith(b"\n") else key + b"\n")  # a pasted note may lose it
        del key
    if added.returncode != 0:
        raise HorosError("ca key was refused by the private agent")
    listed = _run(proc, ["ssh-add", "-L"], env)
    line = listed.stdout.decode("utf-8", "replace").splitlines()[0] if listed.returncode == 0 and listed.stdout else ""
    if not PUB_LINE_RE.match(line):
        raise HorosError("ca public key unavailable from the private agent")
    return " ".join(line.split()[:2])


def ca_public_line(cred, resolver, proc=subprocess):
    """The CA public line: ``ca.public_key`` when the record carries it, else read from the private agent."""
    ca = cred.get("ca") or {}
    if isinstance(ca.get("public_key"), str) and PUB_LINE_RE.match(ca["public_key"]):
        return " ".join(ca["public_key"].split()[:2])
    if ca.get("signer") != "vault":
        raise HorosError("ca.public_key is not set")
    with resolver.redactor.scope(), private_agent(proc) as (work, env):
        return _load_ca(resolver, cred["vault_ref"], work, env, proc)


def _sign_vault(cfg, cred, resolver, subject, kid, serial, proc):
    with private_agent(proc) as (work, env):
        ca_pub = work / "ca.pub"
        ca_pub.write_text(_load_ca(resolver, cred["vault_ref"], work, env, proc) + "\n")
        sub = work / "subject.pub"
        sub.write_text(subject + "\n")
        argv = ["ssh-keygen", "-q", "-s", str(ca_pub), "-U", "-I", kid, "-n", ",".join(cfg["principals"]),
                "-V", f"{BACKDATE}:+{cfg['validity']}", "-z", str(serial)]
        argv += ["-h"] if cfg["host"] else ["-O", "clear", "-O", "permit-pty", *cfg["options"]]
        done = _run(proc, [*argv, str(sub)], env)
        if done.returncode != 0:
            raise HorosError("ssh-keygen could not sign")
        return (work / "subject-cert.pub").read_text()


def _sign_command(cfg, subject, kid, serial, proc):
    request = json.dumps({"type": "host" if cfg["host"] else "user", "public_key": subject,
                          "principals": cfg["principals"], "key_id": kid, "serial": serial,
                          "validity": cfg["validity"], "start": BACKDATE})
    done = _run(proc, cfg["command"], _env(), input=request.encode())
    if done.returncode != 0:
        raise HorosError(f"ca signer command failed (exit {done.returncode})")
    return done.stdout.decode("utf-8", "replace")


def inspect_cert(text, proc=subprocess):
    """``ssh-keygen -L`` on a certificate (public data) -> its fields; refuses anything that is not one cert."""
    line = text.strip()
    m = CERT_LINE_RE.match(line) if "\n" not in line else None
    if not m:
        raise HorosError("signer did not return one certificate line")
    work = Path(tempfile.mkdtemp(prefix="horos-cert-"))
    try:
        f = work / "c.pub"
        f.write_text(f"{m.group(1)} {m.group(2)}\n")
        done = _run(proc, ["ssh-keygen", "-L", "-f", str(f)], _env(TZ="UTC"))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    out = done.stdout.decode("utf-8", "replace")
    if done.returncode != 0:
        raise HorosError("certificate did not validate")

    def one(rx):
        found = re.search(rx, out)
        if not found:
            raise HorosError("certificate did not validate")
        return found

    lines = out.splitlines()
    principals = []
    for i, ln in enumerate(lines):
        if ln.strip().startswith("Principals:"):
            for nxt in lines[i + 1:]:
                if ":" in nxt:
                    break
                principals.append(nxt.strip())
            break
    valid = one(r"Valid: from (\S+) to (\S+)")
    stamp = lambda s: datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)  # noqa: E731
    return {"type": one(r"Type: \S+ (user|host) certificate").group(1), "fingerprint": one(r"Public key: \S+ (SHA256:\S+)").group(1),
            "key_id": one(r'Key ID: "(.*)"').group(1), "serial": int(one(r"Serial: (\d+)").group(1)),
            "principals": [p for p in principals if p and p != "(none)"], "not_before": stamp(valid.group(1)),
            "not_after": stamp(valid.group(2)), "line": f"{m.group(1)} {m.group(2)}"}


def _fingerprint(subject, proc):
    work = Path(tempfile.mkdtemp(prefix="horos-fp-"))
    try:
        (work / "s.pub").write_text(subject + "\n")
        done = _run(proc, ["ssh-keygen", "-l", "-f", str(work / "s.pub")], _env())
    finally:
        shutil.rmtree(work, ignore_errors=True)
    found = FP_RE.search(done.stdout.decode("utf-8", "replace"))
    if done.returncode != 0 or not found:
        raise HorosError("ca.pubkey is not a usable public key")
    return found.group(0)


def cert_path(certs_dir, rec, cred, host=False) -> Path:
    """Named after the machine too: two machines may use one credential id."""
    return Path(certs_dir) / f"{rec['id']}.{cred['id']}{'.host' if host else ''}.cert"  # no id has a dot


def configured(rec, cred, new) -> dict:
    """``new`` ca settings on top of the stored ones, refused when a certificate could not be issued with them."""
    ca = {**(cred.get("ca") or {}), **new}
    read_subject(ca_config(rec, {**cred, "ca": ca})["pubkey"])
    if ca.get("host_certs") is True:
        ca_config(rec, {**cred, "ca": ca}, host=True)
    return ca


def issue(rec, cred, actor, *, resolver, inv, audit, certs_dir, host=False, plan=None, clock=time.time, proc=subprocess,
          ssh_cfg=None):
    """Spec 7.3: gates, sign with the configured signer, verify the certificate, store it (0644), persist the serial
    and ``expires``, write ``cred_issue``. -> the public result. Raises ``Refused`` (gate) or ``HorosError``."""
    if plan is not None:
        rec = inv.get(rec["machine"])
    reason = gate(rec, cred, actor, vault=resolver.status(), plan=plan, now=clock(), ssh_cfg=ssh_cfg,
                  others=credentials.also_on(inv, cred) if plan is not None else ())
    if reason:
        raise Refused(reason)
    cfg = ca_config(rec, cred, host)
    subject = read_subject(cfg["pubkey"])
    subject_fp = _fingerprint(subject, proc)
    # spec 7.2: monotonic; persisted before signing, so a failure burns one
    counted = inv.cred_edit(rec["machine"], cred["id"], {}, ca=lambda ca: {"serial": int(ca.get("serial") or 0) + 1})
    serial = counted["credential"]["ca"]["serial"]
    kid = key_id(rec, cred, serial)
    with resolver.redactor.scope():  # a resolved CA key stays masked until the issue ends, however it ends
        text = (_sign_vault(cfg, cred, resolver, subject, kid, serial, proc) if cfg["signer"] == "vault"
                else _sign_command(cfg, subject, kid, serial, proc))
        info = inspect_cert(text, proc)
        limit = cfg["seconds"] + BACKDATE_S + 60
        if (info["type"] != ("host" if host else "user") or info["key_id"] != kid or info["serial"] != serial
                or info["fingerprint"] != subject_fp or sorted(info["principals"]) != sorted(cfg["principals"])
                or not 0 < (info["not_after"] - info["not_before"]).total_seconds() <= limit):
            raise HorosError("signer returned a certificate that does not match the request")
        rec_now = inv.get(rec["machine"])
        now = next((c for c in rec_now.get("credentials") or [] if c.get("id") == cred["id"]), {})
        if rec_now.get("lock") == "frozen":
            raise HorosError(f"{rec['machine']!r} was frozen while its certificate was signed")
        if now.get("state") != cred.get("state") or ca_config(rec_now, now, host) != cfg:
            raise HorosError("the credential was changed while its certificate was signed: issue it again")
        path = cert_path(certs_dir, rec, cred, host)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(info["line"] + "\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
        after = {}
        if host:
            ca = {"host_not_after": info["not_after"].isoformat()}
        else:
            ca = {"not_after": info["not_after"].isoformat()}
            after = {"expires": info["not_after"].date().isoformat(), "fingerprint": subject_fp,
                     "last_rotated": datetime.datetime.fromtimestamp(clock(), datetime.timezone.utc).date().isoformat()}
        inv.cred_edit(rec["machine"], cred["id"], after, ca=ca)
        audit.write("cred_issue", machine=rec["machine"], cred=cred["id"], serial=serial, principals=cfg["principals"],
                    not_after=info["not_after"].isoformat(), signer=cfg["signer"], actor=credentials.actor_view(actor),
                    type="host" if host else "user")
        return {"machine": rec["machine"], "cred": cred["id"], "serial": serial, "principals": cfg["principals"],
                "not_after": info["not_after"].isoformat(), "type": "host" if host else "user", "signer": cfg["signer"]}


def describe(rec, cred, host=False):
    """What an issue would do (spec 7.3 plan view): principals, validity, signer; no vault or signer contact."""
    cfg = ca_config(rec, cred, host)
    return {"principals": cfg["principals"], "validity": cfg["validity"], "signer": cfg["signer"],
            "type": "host" if host else "user"}


def renewal_due(cred, now, today):
    """Spec 7.4: re-issue when within ``warn_days`` of expiry; for a cert shorter than that, within half its validity."""
    ca = cred.get("ca") or {}
    rot = cred.get("rotation") or {}
    warn_s = rot.get("warn_days", credentials.DEFAULT_WARN_DAYS) * 86400
    stamp = ca.get("not_after")
    if stamp:
        try:
            end = datetime.datetime.fromisoformat(stamp).timestamp()
        except ValueError:
            return True
        try:
            half = ca_seconds(ca) // 2
        except HorosError:
            half = warn_s
        return now >= end - min(warn_s, half)
    exp = credentials._date(cred.get("expires"), "expires")
    return exp is None or (exp - today).days <= warn_s // 86400


def ca_seconds(ca):
    return _validity(ca.get("validity", USER_DEFAULT), USER_MAX)


def renew_due(inv, *, resolver, audit, certs_dir, clock=time.time, proc=subprocess):
    """Spec 7.4 pass: only ``rotation.auto: true`` ssh-certs, never production/restricted, never frozen, never a
    vault that is not ready; actor ``scheduler``. -> [(machine, cred, outcome)] for what it tried."""
    actor = {"kind": "scheduler"}
    now = clock()
    today = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).date()
    results = []
    vault = resolver.status()
    for rec in inv.list():
        if rec.get("lock") == "frozen" or rec.get("level") in credentials.GATED_LEVELS or vault != "ready":
            continue
        for cred in rec.get("credentials") or []:
            if (cred.get("kind") != "ssh-cert" or cred.get("state", "active") != "active"
                    or (cred.get("rotation") or {}).get("auto") is not True or not renewal_due(cred, now, today)):
                continue
            try:
                issue(rec, cred, actor, resolver=resolver, inv=inv, audit=audit, certs_dir=certs_dir, clock=clock, proc=proc)
                results.append((rec["machine"], cred["id"], "issued"))
            except Refused:
                continue
            except HorosError:  # fixed text only: the signer's own output never reaches the audit
                credentials.audit_denied(audit, rec, cred, "issue_failed", actor)
                results.append((rec["machine"], cred["id"], "failed"))
    return results


def trusts_ca(sshd_t_output):
    """True when ``sshd -T`` output names a TrustedUserCAKeys file; None when the line is absent."""
    for line in str(sshd_t_output).splitlines():
        parts = line.split(None, 1)
        if parts and parts[0].lower() == "trustedusercakeys":
            return len(parts) == 2 and parts[1].strip().lower() != "none"
    return None


def ca_check(rec, cred, *, resolver, certs_dir, probe=None, proc=subprocess):
    """Spec 7.5: the printed checklist; read-only. ``probe(rec, PROBE_ARGV) -> stdout`` is the agent/ssh transport."""
    cfg = ca_config(rec, cred)
    try:
        pub = ca_public_line(cred, resolver, proc)
    except HorosError as exc:
        pub = f"(unavailable: {exc})"
    path = cert_path(certs_dir, rec, cred)
    if probe is None:
        trust = "not run (no agent or ssh transport)"
    else:
        try:
            seen = trusts_ca(probe(rec, PROBE_ARGV))
        except Exception:  # noqa: BLE001 - the injected transport is a boundary; its text never reaches the output
            seen = None
        trust = "unknown (probe failed or sshd reports no TrustedUserCAKeys line)" if seen is None else (
            "trusted" if seen else "not trusted")
    return [f"CA public key line (the machine's TrustedUserCAKeys file, {CA_PUB_PATH}):", pub,
            f"sshd_config: TrustedUserCAKeys {CA_PUB_PATH}",
            f"principals example: AuthorizedPrincipalsFile {PRINCIPALS_PATH} holding: {', '.join(cfg['principals'])}",
            f"ssh config line for the gateway identity: CertificateFile {path}",
            f"trust probe ({' '.join(PROBE_ARGV)}): {trust}"]
