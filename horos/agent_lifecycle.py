"""Horos agent lifecycle (R2-01 M3): install 7.1, upgrade 7.2, uninstall / decommission 7.3.

Operator path only (CLI, dashboard click). Every remote step is a fixed ssh argv: the only variable tokens are
Horos-built paths matching TOKEN_RE, the daemon does the rest, and file bytes travel over stdin.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from . import agent_pins
from .agent import (GATEWAY, AgentError, BridgeEnv, DestinationRefused, Pool, RpcFailure, access_refusal, alias_refusal,
                    bridge_argv, destination, handshake, resolve_destination, spawn_bridge, ssh_argv)
from .agent_policy import preset_for
from .console import Audit, AuditError, spawn_env, ssh_config_aliases
from .health import SshRunner
from .store import AGENT_LIVE, BIN_RE, CONNECTED, HorosError, Inventory, data_dir

log = logging.getLogger("horos.agent")
TOKEN_RE = re.compile(r"^[A-Za-z0-9._/~-]+$")
AGENTD_REL = ".horos/agentd"  # relative to the home dir, where every ssh command starts
HOME_AGENTD = "~/" + AGENTD_REL
UPLOAD_S, STEP_S = 300, 60
INSTALL_S = 180  # `auto` may wait 30 s for the socket in each of three ways, plus the service commands
LEFT_CONNECTED = "on-request"  # 7.3: the record leaves connected; the least contact that keeps Check now working


class LifecycleError(AgentError):
    """An install / upgrade / uninstall step failed or was refused; the message is what the operator sees."""


class NoAnswer(LifecycleError):
    """The connection or the reply was lost: the step may have run."""


def run_ssh(argv, data=None, timeout=STEP_S):
    return subprocess.run(argv, input=data, capture_output=True, env=spawn_env(), timeout=timeout)


@dataclass(frozen=True)
class LifecycleEnv:
    cfg: str
    aliases: frozenset
    pins_dir: Path
    audit: Audit
    who: dict
    ssh: Callable = run_ssh
    spawn: Callable = spawn_bridge
    heartbeat_s: float = 30.0
    system_service: bool = False  # may unit "auto" become a system-wide service?


def make_env(who: dict, data=None, home=None, **over) -> LifecycleEnv:
    """The operator's ssh config (the one the health runner checks), the plugin data dir, the console audit."""
    from . import settings
    data = Path(data) if data else data_dir()
    over.setdefault("system_service", settings.system_service())
    cfg = SshRunner(home).config_file()
    aliases = frozenset(ssh_config_aliases(cfg.parent.parent))
    return LifecycleEnv(str(cfg), aliases, data / "agentd", Audit(data / "console-audit.jsonl"), who, **over)


def _tok(value: str) -> str:
    if not TOKEN_RE.fullmatch(value):
        raise LifecycleError(f"refusing remote token {value!r}")
    return value


def _tail(raw: bytes) -> str:
    return raw.decode(errors="replace").strip()[-300:]


class Lifecycle:
    def __init__(self, inv: Inventory, env: LifecycleEnv, *, confirmed=None):
        self.inv, self.env, self.confirmed = inv, env, confirmed

    def preview(self, machine, force_forget=False):
        """What to show before asking the operator, from one inventory read. ``unreachable``: why a forced uninstall will
        contact nothing."""
        rec = self.inv.get(machine)
        alias = (rec.get("console") or {}).get("ssh_alias")
        if force_forget and (lost := self._no_way(rec)):
            return {"ssh_alias": alias, "address": None, "destination": "", "unreachable": lost}
        why = alias_refusal(alias, self.env.aliases)
        if why:
            raise LifecycleError(why)
        resolved = resolve_destination(self.env.cfg, alias)
        return {"ssh_alias": alias, "address": resolved.address, "destination": resolved.digest}

    def _no_way(self, rec):
        """Why no ssh command to this machine can be made at all, or None."""
        alias = (rec.get("console") or {}).get("ssh_alias")
        if why := alias_refusal(alias, self.env.aliases):
            return why
        try:
            destination(self.env.cfg, alias)
        except DestinationRefused as exc:
            return str(exc)
        return None

    def _target(self, alias):
        target = destination(self.env.cfg, alias)
        if self.confirmed is not None and target != self.confirmed:
            raise DestinationRefused("destination_changed")
        return target

    # -- audit and gating -------------------------------------------------------
    def _audit(self, event, rec, **fields):
        base = {"entity_id": rec.get("id"), "machine": rec.get("machine"), "who": self.env.who,
                "alias": (rec.get("console") or {}).get("ssh_alias")}
        try:
            self.env.audit.write(event, durable=event != "refused", **base, **fields)
        except AuditError:
            log.error("horos agent: %s audit write failed", event)

    def _refuse(self, rec, op, reason):
        self._audit("refused", rec, operation=op, refusal_reason=reason)
        raise LifecycleError(reason)

    def _checked(self, machine, op, states=None, lost=None):
        """7.1 step 1: valid record, access ssh, a literal alias, not frozen; plus the states this operation needs. ``lost``:
        the operation contacts nothing, for this reason, so neither the alias nor its destination counts."""
        rec = self.inv.get(machine)
        why = access_refusal(rec, self.env.aliases, op)
        if why and why != lost:
            self._refuse(rec, op, why)
        if self.confirmed is not None and not lost:
            if not self.confirmed:
                self._refuse(rec, op, "destination_changed")
            try:
                self._target(rec["console"]["ssh_alias"])
            except DestinationRefused as exc:
                self._audit("refused", rec, operation=op, refusal_reason=exc.code)
                raise
        state = (rec.get("agent") or {}).get("state", "none")
        if states is not None and state not in states:
            self._refuse(rec, op, f"agent state is {state}; {op} needs {' or '.join(states)}")
        return rec

    # -- remote steps -------------------------------------------------------------
    def _remote(self, alias, argv, data=None, timeout=STEP_S):
        try:
            return self.env.ssh(ssh_argv(self.env.cfg, alias, *argv, target=self._target(alias)), data, timeout)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise NoAnswer(f"ssh {argv[0]}: {exc}") from exc

    def _json_step(self, alias, tokens, timeout=STEP_S) -> dict:
        proc = self._remote(alias, [_tok(t) for t in tokens], timeout=timeout)
        try:
            out = json.loads(proc.stdout)
        except ValueError:
            raise NoAnswer(f"{tokens[1]} printed no JSON (exit {proc.returncode}): {_tail(proc.stderr)}") from None
        if proc.returncode != 0 or not out.get("ok"):
            reasons = out.get("failures") or [out.get("error") or f"exit {proc.returncode}"]
            raise LifecycleError(f"{tokens[1]} failed: {'; '.join(map(str, reasons))}")
        return out

    def _quiet(self, alias, script):
        """Best-effort cleanup: failures are logged, never raised over the original error."""
        try:
            self._remote(alias, ["sh", "-c", f"'{script}'"])
        except AgentError as exc:
            log.warning("horos agent: cleanup on %s failed: %s", alias, exc)

    def _heartbeat(self, bin_path, alias, sha, policy):
        """7.1 step 6: policy push (the handshake does it), then stats.current until a sample or the deadline."""
        conn = self.env.spawn(bridge_argv(self.env.cfg, alias, bin_path, target=self._target(alias)))
        box: dict = {}
        stop = threading.Event()

        def go():
            try:
                handshake(conn, sha, policy)
                while not stop.is_set():
                    try:
                        conn.call("stats.current", caller=GATEWAY)
                        box["ok"] = True
                        return
                    except RpcFailure as exc:
                        box["err"] = exc
                        stop.wait(0.25)
            except Exception as exc:  # noqa: BLE001 - reported to the operator below
                box["err"] = exc

        worker = threading.Thread(target=go, daemon=True)
        worker.start()
        worker.join(self.env.heartbeat_s)
        stop.set()
        conn.close()
        worker.join(5)
        if not box.get("ok"):
            raise LifecycleError(f"no heartbeat within {self.env.heartbeat_s:g} s: {box.get('err') or 'no reply'}")

    # -- install / upgrade ------------------------------------------------------
    def install(self, machine, unit="auto"):
        rec = self._checked(machine, "install", ("none", "failed", "installing"))
        return self._deploy("agent_install", rec, unit)

    def upgrade(self, machine, unit="auto"):
        rec = self._checked(machine, "upgrade", AGENT_LIVE)
        if unit == "auto":  # the way it runs now; a 0.1.0 installer would choose again and could leave two daemons
            unit = rec["agent"].get("unit") or unit
        return self._deploy("agent_upgrade", rec, unit)

    def _deploy(self, event, rec, unit):
        machine, alias = rec["machine"], rec["console"]["ssh_alias"]
        prior = rec.get("agent") or {}
        self.inv.set_agent(machine, {"state": "installing", "last_error": ""})
        stage = {"dir": None, "installed": None, "linger_enabled": False, "unit": None, "kept": None,
                 "could_be_system": False, "not_as": ""}
        try:
            fields = self._steps(rec, alias, unit, stage)
        except (AgentError, HorosError, OSError, KeyError) as exc:
            reason = f"daemon report lacks field {exc}" if isinstance(exc, KeyError) else str(exc)
            if stage["linger_enabled"]:
                reason += "; linger was turned on for the login and is still on"
            raise LifecycleError(self._failed(event, rec, prior, stage, reason)) from exc
        if prior.get("bin"):
            self._quiet(alias, f"rm -rf {self._keep_dir(rec)}")
        self.inv.set_agent(machine, fields, keep=("policy",))
        if rec["contact"] != CONNECTED:
            self.inv.set_contact(machine, CONNECTED, operator=True)
        self._audit(event, rec, ok=True, version=fields["version"], unit=fields["unit"], run_as=fields["run_as"],
                    linger_enabled=stage["linger_enabled"])
        self._settle(machine)
        return {**(self.inv.get(machine).get("agent") or fields), "linger_enabled": stage["linger_enabled"],
                "could_be_system": stage["could_be_system"], "not_as": stage["not_as"].rstrip("; ")}

    def _steps(self, rec, alias, unit, stage) -> dict:
        uname = self._remote(alias, ["uname", "-sm"])  # 7.1 step 2
        if uname.returncode != 0:
            why = _tail(uname.stderr)
            hint = f" (as the gateway's user, run once: ssh {alias}, and accept its key)" if "Host key verification failed" in why else ""
            raise LifecycleError(f"uname -sm over ssh failed: {why}{hint}")
        art = agent_pins.load_artifact(self.env.pins_dir, agent_pins.target_for(uname.stdout.decode(errors="replace")))
        place = f"{HOME_AGENTD}/{_tok(art.dirname)}"
        stage["dir"] = f"{AGENTD_REL}/{art.dirname}"
        self._upload(alias, place, art)  # step 3
        part = f"{place}/horos-agentd.part"
        report = self._json_step(alias, [part, "self-test", "--expect-sha256", art.sha256])  # step 4
        prior = rec.get("agent") or {}
        if prior.get("state") in AGENT_LIVE:  # 7.2: the installer deletes the old version, step 6 may still need it
            keep = self._keep_dir(rec)
            script = f"umask 077; mkdir -p {keep} && cp {_tok(prior['bin'])} {keep}/horos-agentd"
            if self._remote(alias, ["sh", "-c", f"'{script}'"]).returncode == 0:
                stage["kept"] = keep
        ways = [unit] if unit != "auto" or self.env.system_service else self._ways(alias, report, prior, stage)
        try:
            for way in ways:  # step 5
                unit = way
                try:
                    done = self._json_step(alias, [part, "install", "--json", "--unit", way], INSTALL_S)
                    break
                except NoAnswer:
                    raise
                except LifecycleError as exc:
                    stage["not_as"] += f"{way}: {exc}; "
                    if way == ways[-1]:
                        raise LifecycleError(stage["not_as"].rstrip("; ") if len(ways) > 1 else str(exc)) from exc
                    self._upload(alias, place, art)  # the failed one may have used it up
        except NoAnswer:
            if not self._never_ran(alias, part):  # the new helper may be in place, and the old one gone
                home = prior["bin"].rpartition(f"/{AGENTD_REL}/")[0] if prior.get("bin") else "~"
                stage["installed"], stage["unit"] = f"{home}/{AGENTD_REL}/{art.dirname}/horos-agentd", unit
            raise
        if not BIN_RE.fullmatch(done["bin"]):
            raise LifecycleError(f"install reported a bin outside {BIN_RE.pattern}")
        stage["installed"], stage["unit"] = done["bin"], done["unit_kind"]
        stage["linger_enabled"] |= bool(done.get("linger_enabled"))  # a 0.1.0 daemon does not say
        stage["could_be_system"] = done["unit_kind"] == "background" and bool(report.get("sudo_n"))
        if done.get("sha256") != art.sha256:
            raise LifecycleError("install reported a different binary than the pinned one")
        policy = self._policy(rec["machine"])
        self._heartbeat(done["bin"], alias, art.sha256, policy)
        return {"state": "installed", "version": done["version"], "sha256": art.sha256, "target": art.target,
                "bin": done["bin"], "unit": done["unit_kind"], "run_as": report["user"], "last_error": "",
                "installed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "policy": policy}

    def _upload(self, alias, place, art):
        """The binary's bytes go over stdin only."""
        script = f"umask 077; mkdir -p {place} && cat > {place}/horos-agentd.part && chmod 700 {place}/horos-agentd.part"
        try:
            up = self._remote(alias, ["sh", "-c", f"'{script}'"], art.data, UPLOAD_S)
        except NoAnswer as exc:  # nothing was installed from it
            raise LifecycleError(str(exc)) from exc
        if up.returncode != 0:
            raise LifecycleError(f"upload failed: {_tail(up.stderr)}")

    def _ways(self, alias, report, prior, stage) -> list:
        """What "auto" means while a system-wide service is not allowed: each way by its name, because the installer's own auto
        asks sudo by itself. A machine that has a helper keeps the way it runs in."""
        now = self._runs_as(alias, report) or prior.get("unit")
        if now in ("system", "background"):
            return [now]
        linger = (report.get("systemd") or {}).get("linger")
        if not linger:
            try:
                linger = stage["linger_enabled"] = self._remote(alias, ["loginctl", "enable-linger"]).returncode == 0
            except NoAnswer as exc:
                log.warning("horos agent: %s did not say whether it turned linger on: %s", alias, exc)
        return ["user", "background"] if linger else ["background"]

    def _runs_as(self, alias, report):
        """The machine's own note of the way its helper runs, or None: the record here may be missing or older."""
        state = report.get("state_dir")
        if not isinstance(state, str) or not TOKEN_RE.fullmatch(state):
            return None
        said = self._remote(alias, ["cat", f"{state}/mode"])
        way = said.stdout.decode(errors="replace").strip()
        return way if said.returncode == 0 and way in ("user", "system", "background") else None

    def _never_ran(self, alias, part) -> bool:
        """An installer renames its own file before it changes anything: if that can still be removed, it did not run and no
        longer can. False when the machine cannot be asked."""
        try:
            return self._remote(alias, ["rm", part]).returncode == 0
        except NoAnswer:
            return False

    def _policy(self, machine) -> dict:
        """The machine's policy as it is now: the operator may save another one at any time."""
        rec = self.inv.get(machine)
        return (rec.get("agent") or {}).get("policy") or preset_for(rec)

    def _settle(self, machine):
        """A policy saved while the helper was being replaced was only stored: opening a bridge puts it in force."""
        env = BridgeEnv(self.env.cfg, self.env.aliases, spawn=self.env.spawn, confirmed=self.confirmed)
        try:
            Pool(env, self.inv.get).open(self.inv.get(machine), "upgrade").close()
        except (AgentError, HorosError, OSError, KeyError) as exc:  # KeyError: uninstalled meanwhile
            log.warning("horos agent: %s gets the policy saved meanwhile with its next connection: %s", machine, exc)

    def _keep_dir(self, rec):
        """Where an upgrade keeps the old binary until the new one has answered; per machine, as homes can be shared."""
        return f"{HOME_AGENTD}/previous-{hashlib.sha256(str(rec['id']).encode()).hexdigest()[:8]}"

    def _failed(self, event, rec, prior, stage, error) -> str:
        """7.1 step 7: the previous contact stays; the record says why. An upgrade that never reached the unit
        swap keeps its old daemon (and state), and one that did gets it back; a fresh install is uninstalled
        best-effort. Returns the error with what became of the old daemon."""
        alias = rec["console"]["ssh_alias"]
        live, fields = stage["installed"] is None and prior.get("state") in AGENT_LIVE, {}
        if stage["kept"] and stage["installed"]:
            try:
                self._restore(rec, alias, prior, stage)
                live, error = True, f"{error}; the previous helper is back"
            except (AgentError, OSError, KeyError) as exc:
                fields = {"bin": stage["installed"]}  # what an uninstall must run
                error += f"; putting the previous helper back failed: {exc}. Run `hw agent install` for this machine"
        elif stage["installed"]:
            self._quiet(alias, f"{stage['installed']} uninstall --json; {self._sweep(stage)}")
        elif stage["dir"]:
            script = self._sweep(stage)
            self._quiet(alias, f"rm -rf {stage['kept']}; {script}" if stage["kept"] else script)
        self.inv.set_agent(rec["machine"], {"state": prior["state"] if live else "failed", "last_error": error, **fields})
        self._audit(event, rec, ok=False, error=error)
        if live:
            self._settle(rec["machine"])
        return error

    @staticmethod
    def _sweep(stage):
        """What an upload leaves behind when nothing was installed from it."""
        return f"rm -f {stage['dir']}/horos-agentd.part; rmdir {stage['dir']} {AGENTD_REL} .horos 2>/dev/null; true"

    def _restore(self, rec, alias, prior, stage):
        """Back to the daemon an upgrade replaced: its own installer takes the machine over again, in its old way."""
        if stage["unit"] != prior["unit"]:  # an old installer does not know the new way, so that one goes first
            self._json_step(alias, [stage["installed"], "uninstall", "--json"])
        place = _tok(prior["bin"]).rpartition("/")[0]
        part = f"{place}/horos-agentd.part"
        script = f"umask 077; mkdir -p {place} && mv {stage['kept']}/horos-agentd {part} && rmdir {stage['kept']}"
        moved = self._remote(alias, ["sh", "-c", f"'{script}'"])
        if moved.returncode != 0:
            raise LifecycleError(_tail(moved.stderr))
        stage["installed"] = prior["bin"]
        self._json_step(alias, [part, "install", "--json", "--unit", prior["unit"]], INSTALL_S)
        self._heartbeat(prior["bin"], alias, prior["sha256"], self._policy(rec["machine"]))

    # -- uninstall / retire -----------------------------------------------------
    def uninstall(self, machine, force_forget=False):
        lost = self._no_way(self.inv.get(machine)) if force_forget else None
        rec = self._checked(machine, "uninstall", ("installed", "update-available", "failed", "removing", "installing"), lost)
        agent = rec["agent"]
        result = {"removed": [], "binary_removed": False, "refs_left": 0, "forgotten": False}
        if lost:
            result.update(forgotten=True, warning=f"agent block dropped, {machine} was not contacted; the daemon may still run on it")
        elif agent.get("bin"):
            self.inv.set_agent(machine, {"state": "removing"})
            try:
                out = self._json_step(rec["console"]["ssh_alias"], [agent["bin"], "uninstall", "--json"])
                result.update({k: out[k] for k in ("removed", "binary_removed", "refs_left") if k in out})
            except AgentError as exc:
                if not force_forget:
                    self.inv.set_agent(machine, {"state": "failed", "last_error": f"uninstall failed: {exc}"})
                    self._audit("agent_uninstall", rec, ok=False, error=str(exc))
                    raise LifecycleError(f"uninstall failed, the record stays connected: {exc}") from exc
                result.update(forgotten=True, warning=f"agent block dropped; the daemon may still run on the box ({exc})")
        if rec["contact"] == CONNECTED:
            self.inv.set_contact(machine, LEFT_CONNECTED, operator=True, force_forget=True)
        else:
            self.inv.set_agent(machine, None)
        self._audit("agent_uninstall", rec, ok=True, **result)
        return result

    def retire(self, machine, force_forget=False):
        """7.3: retire = uninstall (when there is an agent) + retire."""
        removed = None
        if (self.inv.get(machine).get("agent") or {}).get("state", "none") != "none":
            removed = self.uninstall(machine, force_forget)
        out = self.inv.retire(machine)
        return out if removed is None else {**out, "uninstall": removed}

    # -- status -----------------------------------------------------------------
    def status(self, machine):
        rec = self.inv.get(machine)
        agent = rec.get("agent") or {"state": "none"}
        pinned = None
        if agent.get("target"):
            try:
                pinned = agent_pins.pinned_sha256(self.env.pins_dir, agent["target"])
            except agent_pins.PinError:
                pass
        if agent["state"] == "installed" and pinned and pinned != agent.get("sha256"):
            agent = self.inv.set_agent(machine, {"state": "update-available"}, expect={
                "state": "installed", "sha256": agent.get("sha256")}).get("agent") or {"state": "none"}
        return {"machine": machine, "contact": rec["contact"], "agent": agent, "pinned_sha256": pinned}
