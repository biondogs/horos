"""Health: status, last check, latency, last error and a short history per machine.

Reuses ``probe`` and the per-entity contact policy; adds no way to reach a machine.

  never       -> not monitored; the runner is never called, by anyone.
  on-request  -> checked only by an explicit user click (trigger ``manual``).
  watched     -> checked by the scheduler (trigger ``scheduled``) and by a click.

Results live in one JSON file in the plugin data dir (``health.json``), written
atomically. The shipped transport is ``SshRunner`` (the Console's validated ssh alias, a hard
timeout); ``settings.probe_runner`` may replace it (``module:function``) or switch it off (``none``,
checks record ``unknown`` and say why). Any runner runs under a deadline.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import pwd
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from . import host
from .agent import AgentRefused, destination, mux_options
from .console import ssh_config_aliases, valid_alias_syntax
from .store import HorosError, Inventory, data_dir

STATUSES = ("up", "down", "degraded", "unknown", "not-monitored")
HISTORY_MAX = 20
DEFAULT_INTERVAL_S = 300
MIN_INTERVAL_S = 30
ERR_MAX = 200
RUNNER_TIMEOUT_S = 15.0  # hard deadline for any runner: past it the answer is down/"timeout"
SSH_CONNECT_TIMEOUT_S = 5
TRIGGERS = {"scheduled": ("watched",), "manual": ("watched", "on-request")}
# 9.1 connected-machine health: heartbeat within 3 x interval -> up; reconnect backoff 5 s -> 5 min.
HEARTBEAT_FACTOR = 3
BACKOFF_START_S = 5.0
BACKOFF_MAX_S = 300.0
DEFAULT_STATS_INTERVAL_S = 15  # stats_interval_s default (8.4) when the daemon does not report one
_KEEP = object()  # set_connected: no latency measured on this write
SERIES_MAX = 240  # 9.3 charts: CPU/memory points per connected machine, 1 h at the 15 s default
_inflight: dict[tuple[Path, str], threading.Thread] = {}  # a hung check blocks only this store's next sweep of the machine


def default_path() -> Path:
    return data_dir() / "health.json"


def clamp_interval(v) -> int:
    """Interval setting -> seconds; 0 = scheduler off; junk -> default; floor MIN_INTERVAL_S."""
    if isinstance(v, bool) or not isinstance(v, int):
        return DEFAULT_INTERVAL_S
    if v == 0:
        return 0
    return max(MIN_INTERVAL_S, v)


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def add_point(entry: dict, sample, at: float) -> None:
    """9.3: append {t, cpu, mem} to entry["series"]: oldest -> newest, t strictly rising, last SERIES_MAX kept.
    cpu = cpu.total_pct, mem = % of mem.total used; either is None when the sample lacks it."""
    if not isinstance(sample, dict):
        return
    c, m = sample.get("cpu"), sample.get("mem")
    cpu = _num(c.get("total_pct")) if isinstance(c, dict) else None
    used, total = (_num(m.get("used")), _num(m.get("total"))) if isinstance(m, dict) else (None, None)
    mem = round(100 * used / total, 1) if used is not None and total else None
    if cpu is None and mem is None:
        return
    t = _num(sample.get("ts"))
    t = at if t is None else t
    series = list(entry.get("series", []))
    if series and t <= series[-1]["t"]:
        return  # the same sample re-sent each pump, or an older one: no duplicate, no reorder
    series.append({"t": t, "cpu": cpu, "mem": mem})
    entry["series"] = series[-SERIES_MAX:]


class HealthStore:
    def __init__(self, path=None):
        self.path = Path(path) if path else default_path()

    @contextlib.contextmanager
    def _locked(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path.with_name(self.path.name + ".lock"), "a") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def load(self) -> dict:
        try:
            data = json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _save(self, data: dict) -> None:
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".health-", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as fh:
                json.dump(data, fh, sort_keys=True)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def record(self, machine: str, status: str, at: float, latency_ms, error, trigger: str) -> dict:
        entry = {"status": status, "at": at, "latency_ms": latency_ms, "error": error, "trigger": trigger}
        with self._locked():
            data = self.load()
            prev = data.get(machine, {})
            hist = list(prev.get("history", []))
            hist.append(dict(entry))  # a plain copy: entry gains "history" below, so it must not be in it
            entry["history"] = hist[-HISTORY_MAX:]
            if "stats" in prev:  # 9.1: the last stats sample survives a status check
                entry["stats"], entry["stats_at"] = prev["stats"], prev.get("stats_at")
            if "series" in prev:  # 9.3: so does the chart series
                entry["series"] = prev["series"]
            data[machine] = entry
            self._save(data)
        return data[machine]

    def set_connected(self, machine: str, status: str, at: float, error=None, sample=None, latency_ms=_KEEP,
                      trigger="connected", every=None) -> dict:
        """9.1: connected-machine status from the bridge. History (R1's 20 checks) gains a row on a status change, on
        Check now (trigger manual), and once per ``every`` seconds (the health interval, as a watched machine's
        scheduled sweep does), so a steady machine's old rows roll off.
        latency_ms: Check now's timed sys.ping; a heartbeat measures none, so a pump keeps the last connected one and
        the first connected write drops an ssh probe's (another transport's round trip, stale from then on)."""
        with self._locked():
            data = self.load()
            prev = data.get(machine, {})
            entry = {**prev, "status": status, "at": at, "error": error, "via": "connected"}
            if latency_ms is not _KEEP:
                entry["latency_ms"] = latency_ms
            elif prev.get("via") != "connected":
                entry["latency_ms"] = None
            if sample is not None:
                entry["stats"], entry["stats_at"] = sample, at
                add_point(entry, sample, at)
            hist = list(prev.get("history", []))
            due = every is not None and (not hist or at - hist[-1].get("at", 0) >= every)
            if prev.get("status") != status or trigger == "manual" or due:
                trigger = "scheduled" if prev.get("status") == status and trigger != "manual" else trigger
                hist.append({"status": status, "at": at, "latency_ms": entry.get("latency_ms") if trigger == "manual" else None,
                             "error": error, "trigger": trigger})
                entry["history"] = hist[-HISTORY_MAX:]
            data[machine] = entry
            self._save(data)
        return data[machine]

    def record_stats(self, machine: str, sample, at: float) -> None:
        """9.1: the last stats sample per machine, without touching status or history."""
        self.record_samples(machine, [sample], at)

    def record_samples(self, machine: str, samples: list, at: float) -> None:
        """RA56 gap fill: every sample joins the series, the last becomes stats/stats_at; one locked write."""
        if not samples:
            return
        with self._locked():
            data = self.load()
            entry = data.setdefault(machine, {})
            for s in samples:
                add_point(entry, s, at)
            entry["stats"], entry["stats_at"] = samples[-1], at
            self._save(data)

    def forget(self, machine: str) -> None:
        with self._locked():
            data = self.load()
            if data.pop(machine, None) is not None:
                self._save(data)

    def get(self, machine: str) -> dict:
        return self.load().get(machine, {})


def view(rec: dict, stored: dict) -> dict:
    """What the page and the report show. A never record is not monitored whatever the file says."""
    if rec["contact"] == "never":
        return {"status": "not-monitored", "at": None, "latency_ms": None, "error": None, "history": [], "stats": None}
    if not stored:
        return {"status": "unknown", "at": None, "latency_ms": None, "error": None, "history": [], "stats": None}
    return {"status": stored.get("status") if stored.get("status") in STATUSES else "unknown",
            "at": stored.get("at"), "latency_ms": stored.get("latency_ms"), "error": stored.get("error"),
            "history": stored.get("history", [])[-HISTORY_MAX:], "stats": stored.get("stats"),
            "stats_at": stored.get("stats_at")}


class NoTransport(RuntimeError):
    """No probe transport is installed (the shipped default): the answer is unknown, not down."""


def no_transport_runner(machine, access):
    raise NoTransport("no probe transport installed (set settings.probe_runner)")


def _call_with_deadline(runner, rec: dict, timeout: float, store: HealthStore):
    """Run the transport under a hard deadline; a hung transport is ``down`` (timeout), never a stalled sweep.

    A runner with ``wants_record`` gets the whole effective record (it needs the console alias);
    any other is called as ``runner(machine, access)``.
    """
    box: dict = {}

    def go():
        try:
            if getattr(runner, "wants_record", False):
                box["ok"] = runner(rec)
            else:
                box["ok"] = runner(rec["machine"], rec["access"])
        except BaseException as exc:  # noqa: BLE001 - handed back to the caller's thread
            box["err"] = exc

    t = host.worker("horos-check", go)
    _inflight[store.path, rec["machine"]] = t
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise TimeoutError("timeout")
    if "err" in box:
        raise box["err"]
    return box.get("ok")


def _passwd_home() -> str:
    """The home ssh itself uses for ``~`` (the passwd entry), whatever $HOME says."""
    try:
        return pwd.getpwuid(os.getuid()).pw_dir
    except (KeyError, OSError):
        return os.path.expanduser("~")


class SshRunner:
    """The shipped transport: one ``ssh -o BatchMode=yes -o ConnectTimeout=5 -o ConnectionAttempts=1 <mux> -- <alias> true``.

    Not a new way to reach a machine: it uses the same validated ``console.ssh_alias`` (present in the
    operator's ssh config) that the Console button uses, and is reached only through ``check()``, so the
    per-entity contact policy gates it. No alias recorded or not in ssh config -> ``unknown``, nothing run.
    ssh exit 0 -> up; anything else (255 = connect/auth failure) -> down; deadline -> down (timeout).
    """

    wants_record = True

    def __init__(self, home=None, run=None, connect_timeout=SSH_CONNECT_TIMEOUT_S):
        self.home, self._run, self.connect_timeout = home, run, connect_timeout

    def config_file(self) -> Path:
        """The ONE ssh config this runner both checks and uses: <home>/.ssh/config, with home = the explicit
        home, else $HOME, else the passwd home. ssh gets it via -F, so a gateway whose $HOME differs from its
        passwd home (ssh's own default) cannot make the check and the run read different files."""
        return Path(self.home or os.environ.get("HOME") or _passwd_home()) / ".ssh" / "config"

    def argv(self, alias: str, config=None) -> list:
        cfg = config or self.config_file()
        target = destination(cfg, alias, env=os.environ)  # as the check itself: a ProxyCommand may need the gateway's PATH
        # ConnectionAttempts=1: a gateway `Host *` ConnectionAttempts 2 would outlast the deadline and hide ssh's own error
        return ["ssh", "-F", str(cfg), "-o", "BatchMode=yes", "-o", f"ConnectTimeout={int(self.connect_timeout)}",
                "-o", "ConnectionAttempts=1", *mux_options(target), "--", alias, "true"]

    def __call__(self, rec: dict):
        alias = (rec.get("console") or {}).get("ssh_alias")
        if not valid_alias_syntax(alias):
            raise NoTransport("no console ssh alias recorded for this machine")
        cfg = self.config_file()
        # ssh resolves a relative Include against the passwd home's ~/.ssh, not $HOME: check the same files
        inc = Path(_passwd_home()) / ".ssh"
        if alias not in ssh_config_aliases(cfg.parent.parent, inc):
            raise NoTransport("console ssh alias is not in the ssh config")
        run = self._run or subprocess.run
        try:
            p = run(self.argv(alias, cfg), stdin=subprocess.DEVNULL, capture_output=True,
                    text=True, timeout=self.connect_timeout + 3)
        except AgentRefused as exc:
            raise NoTransport(str(exc)) from exc
        except subprocess.TimeoutExpired:
            raise TimeoutError("timeout") from None
        except FileNotFoundError:
            raise NoTransport("ssh client not installed") from None
        if p.returncode != 0:
            lines = [ln for ln in (p.stderr or "").strip().splitlines() if ln.strip()]
            raise ConnectionError(lines[-1] if lines else f"ssh exited {p.returncode}")
        return {}


def check(rec: dict, store: HealthStore, runner=None, trigger="manual", clock=time.time,
          timeout=RUNNER_TIMEOUT_S) -> dict:
    """Check one effective record if its policy allows this trigger; otherwise raise and contact nothing."""
    if trigger not in TRIGGERS:
        raise HorosError("trigger must be scheduled or manual")
    if rec["contact"] not in TRIGGERS[trigger]:
        raise HorosError(
            f"{rec['machine']!r} has contact {rec['contact']}: not checked by a {trigger} check")
    runner = runner or no_transport_runner
    t0 = clock()
    try:
        _call_with_deadline(runner, rec, timeout, store)
        status, error = "up", None
    except NoTransport as exc:
        status, error = "unknown", str(exc)[:ERR_MAX]
    except Exception as exc:  # noqa: BLE001 - a dead machine is a result, not a crash
        status, error = "down", (str(exc) or type(exc).__name__)[:ERR_MAX]
    t1 = clock()
    # with a live ControlMaster (agent.mux_options) this times a channel open over it, not a fresh ssh login
    latency = round(max(0.0, t1 - t0) * 1000) if status != "unknown" else None
    return view(rec, store.record(rec["machine"], status, t1, latency, error, trigger))


def due(rec: dict, stored: dict, interval: int, now: float) -> bool:
    if interval <= 0 or rec["contact"] != "watched" or not rec.get("valid", True):
        return False
    last = stored.get("at") if stored else None
    return last is None or now - last >= interval


def sweep(inv: Inventory, store: HealthStore, runner, interval: int, clock=time.time) -> list:
    """Scheduled pass: only ``watched`` records that are due. Returns the machines checked."""
    done = []
    data = store.load()
    for rec in inv.list():
        prev = _inflight.get((store.path, rec["machine"]))
        if prev is not None and prev.is_alive():
            continue  # previous check still running: skip rather than stack another thread
        if due(rec, data.get(rec["machine"], {}), interval, clock()):
            try:
                check(rec, store, runner, "scheduled", clock)
                done.append(rec["machine"])
            except HorosError:
                continue
    return done


def load_runner(spec, home=None):
    """``settings.probe_runner``: empty -> the shipped ssh check; ``none`` -> no transport (unknown);
    ``module:function`` -> an operator-supplied runner."""
    spec = (spec or "").strip()
    if not spec:
        return SshRunner(home)
    if spec.lower() == "none":
        return no_transport_runner
    import importlib

    mod, _, fn = spec.partition(":")
    if not mod or not fn:
        raise HorosError("probe_runner must look like module:function")
    return getattr(importlib.import_module(mod), fn)


# -- connected-machine health (9.1) ----------------------------------------------------------------------

class Backoff:
    """9.1 reconnect backoff: 5 s doubling to 5 min. The clock is injectable, so tests never really wait."""

    def __init__(self, clock=time.monotonic):
        self.clock, self.attempts, self.next_at = clock, 0, 0.0

    def due(self, now=None):
        return (self.clock() if now is None else now) >= self.next_at

    def fail(self):
        self.next_at = self.clock() + self.delay_s
        self.attempts += 1

    def reset(self):
        self.attempts, self.next_at = 0, 0.0

    @property
    def delay_s(self):
        return min(BACKOFF_START_S * 2 ** self.attempts, BACKOFF_MAX_S)


def connected_status(last_beat, now, interval_s):
    """9.1: heartbeat within 3 x interval -> up; otherwise degraded with the reason."""
    if last_beat is None:
        return "degraded", "no heartbeat yet"
    age = now - last_beat
    if age > HEARTBEAT_FACTOR * interval_s:
        return "degraded", f"no heartbeat for {age:.0f}s (interval {interval_s}s)"
    return "up", None


class ConnectedMonitor:
    """9.1: one bridge per connected machine, opened by ``pool`` and used by nothing else: its replies and heartbeats are
    read by a thread of its own.

    Heartbeat events drive the status; every sample lands in health.json as the machine's last sample.
    A bridge that dies reconnects with the 5 s -> 5 min backoff; on reconnect ``stats.since`` fills the
    gap the daemon's ring buffer kept through the outage (RA56). An ssh-level failure (exit 255 or "ssh:" stderr)
    is ``down`` with ssh's last error; the daemon dying or a handshake failure is ``degraded`` with the reason.
    """

    def __init__(self, store, pool, clock=time.time):
        self.store, self.pool, self.clock = store, pool, clock
        self.history_every = DEFAULT_INTERVAL_S  # the gateway sets its health interval before each pump
        self._state: dict = {}

    def _set(self, machine, status, now, *args):
        self.store.set_connected(machine, status, now, *args, every=self.history_every)

    def _fresh(self, machine):
        return {"machine": machine, "session": None, "events_idx": 0, "last_beat": None, "sample": None,
                "interval_s": None, "backoff": Backoff(self.clock), "lock": threading.Lock()}

    def _drain(self, st, now):
        conn = st["session"].conn
        while st["events_idx"] < len(conn.events):
            ev = conn.events[st["events_idx"]]
            st["events_idx"] += 1
            if ev.get("event") == "heartbeat":
                sample = (ev.get("params") or {}).get("sample")
                st["last_beat"], st["sample"] = now, sample
                if sample is not None:
                    self.store.record_stats(st["machine"], sample, now)

    def _view(self, entity):
        return view(entity, self.store.get(entity["machine"]))

    def _connect(self, entity, st, now):
        """A subscribed bridge for ``st``. Only under its lock: the pump and Check now may both want one."""
        from . import agent

        if st["session"] is not None:
            st["session"].close()
            st["session"] = None
        session = self.pool.open(entity, "stats")
        try:
            res = session.ask("stats.subscribe", caller=agent.GATEWAY).result
            session.conn.start_reader()  # heartbeats now arrive without a call (9.1)
            prev = st["sample"]
            if isinstance(prev, dict) and prev.get("ts") is not None:  # RA56: fill the outage gap from the ring
                gap = session.ask("stats.since", {"ts": prev["ts"]}, caller=agent.GATEWAY).result.get("samples", [])
                if gap:
                    st["sample"] = gap[-1]
                    self.store.record_samples(st["machine"], gap, now)
        except BaseException:
            session.close()
            raise
        st["backoff"].reset()
        st.update(session=session, events_idx=0, last_beat=now, interval_s=res.get("interval_s") or DEFAULT_STATS_INTERVAL_S)

    def _refresh(self, st, entity, now, manual=False):
        """Only drain or ping a subscription that still belongs to this record."""
        session = st["session"]
        if session is not None:
            key = None
            try:
                entity, key = self.pool.current(entity, "stats")
            finally:
                if key != session.key:
                    session.close()
                    st.update(session=None, sample=None, last_beat=None)
            if key == session.key and session.alive:
                if not manual:
                    self._drain(st, now)
                return True
        if not manual and not st["backoff"].due(now):
            return False
        self._connect(entity, st, now)
        return True

    def update(self, entity, now=None):
        """One pump for one connected record: drain heartbeats, or (re)connect under the backoff."""
        from . import agent

        now = now if now is not None else self.clock()
        m = entity["machine"]
        st = self._state.setdefault(m, self._fresh(m))
        with st["lock"]:
            try:
                if not self._refresh(st, entity, now):
                    return self._view(entity)  # still in the backoff window: keep the last stored status
            except agent.BridgeDown as exc:
                st["backoff"].fail()
                lines = [ln for ln in (exc.stderr or "").splitlines() if ln.strip()]
                # 9.1: only ssh failing, or not running at all, is down; the daemon unit stopped -> bridge exits non-255
                ssh = exc.returncode == 255 or (exc.stderr or "").startswith("ssh:") or isinstance(exc.__cause__, OSError)
                self._set(m, "down" if ssh else "degraded", now, (lines[-1] if lines else str(exc))[:ERR_MAX])
                return self._view(entity)
            except HorosError:
                return self._view(entity)  # removed from the inventory meanwhile
            except (agent.AgentError, OSError) as exc:
                st["backoff"].fail()
                self._set(m, "degraded", now, (str(exc) or type(exc).__name__)[:ERR_MAX])
                return self._view(entity)
            status, reason = connected_status(st["last_beat"], now, st["interval_s"])
            self._set(m, status, now, reason, st["sample"])
            return self._view(entity)

    def check_now(self, entity):
        """9.1: Check now on a connected machine = sys.ping + stats.current, through the live bridge."""
        from . import agent

        now = self.clock()
        m = entity["machine"]
        st = self._state.setdefault(m, self._fresh(m))
        with st["lock"]:
            self._refresh(st, entity, now, manual=True)
            session = st["session"]
        try:
            t0 = time.monotonic()
            session.ask("sys.ping", caller=agent.GATEWAY)
            latency = round((time.monotonic() - t0) * 1000)
            sample = session.ask("stats.current", caller=agent.GATEWAY).result
        except (agent.AgentError, OSError):
            with st["lock"]:
                if st["session"] is session:
                    raise
            return self._view(entity)  # a replacement closed the old bridge, not a failed check of the new one
        with st["lock"]:
            if st["session"] is session:
                st["sample"], st["last_beat"] = sample, now
                self.store.set_connected(m, "up", now, None, sample, latency_ms=latency, trigger="manual")
        return self._view(entity)
