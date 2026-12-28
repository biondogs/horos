"""One message to the session when a command that hw_exec/hw_script handed over ends.

The gateway polls the jobs it handed out, in the context of the call that started each one, so access, team and profile
are checked as that agent's own and the message goes to that call's session. The message names the machine, the result and
the handle, never text the machine chose (output, error messages): it becomes input to the agent. Watches live in memory:
after a gateway restart, or an update of Horos inside a running one, the job and its handle remain, only the message is lost.
"""

from __future__ import annotations

import contextvars
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import host
from .agent import AgentRefused, RpcFailure
from .health import Backoff
from .store import HorosError

if TYPE_CHECKING:
    from hermes_sdk.services import SessionService

log = logging.getLogger("horos.agent")
POLL_S = 10.0
GIVE_UP_S = 24 * 3600  # the daemon keeps a finished job this long


# The session of the running tool call, set around each call by the plugin; None outside Hermes (the MCP server).
current_session: contextvars.ContextVar[SessionService | None] = contextvars.ContextVar("horos_current_session",
                                                                                        default=None)


# The session of the last tool call Hermes proposed. inject() reaches the conversation of the calling context, so this one
# delivers for a job whose own session ended with a plugin reload.
latest_session: SessionService | None = None


def _conversation(session) -> str:
    """What makes two calls the same conversation: the gateway's route key, else the session id."""
    return session.key or session.session_id


def _outcome(job) -> str:
    code, signal = job.get("exit_code"), job.get("signal")
    if job.get("timed_out") is True:
        how = "was stopped at its time limit"
    elif isinstance(signal, str) and re.fullmatch(r"SIG[A-Z0-9]{1,12}", signal):
        how = f"was ended by {signal}"
    elif type(code) is int:
        how = f"ended with exit code {code}"
    else:
        how = "ended"
    took = job.get("duration_ms")
    return f"{how} after {took // 1000} s" if type(took) is int else how


@dataclass
class Watch:
    tool: str
    session: SessionService
    conversation: str
    context: contextvars.Context
    since: float = field(default_factory=time.monotonic)
    backoff: Backoff = field(default_factory=Backoff)
    news: str | None = None  # set once the end is known, until a session has been told


class JobWatch:
    """``poll(machine, handle)`` returns the job's state."""

    def __init__(self, poll, interval):
        self._poll, self._interval = poll, interval
        self._jobs, self._lock, self._thread = {}, threading.Lock(), None

    def watch(self, tool, machine, handle) -> bool:
        """False without a session: there is nobody to tell, so no message may be promised."""
        session = current_session.get()
        if session is None:
            return False
        key = machine, handle, host.profile_home()
        with self._lock:
            self._jobs[key] = Watch(tool, session, _conversation(session), host.call_context())
            if self._thread is None:
                self._thread = host.worker("horos-job-watch", self._loop)
                self._thread.start()
        return True

    def forget(self, machine, handle):
        """The session that started the job has seen its end: there is nothing left to tell it."""
        session = current_session.get()
        if session is None:
            return
        conversation = _conversation(session)
        key = machine, handle, host.profile_home()
        with self._lock:
            held = self._jobs.get(key)
            if held and held.conversation == conversation:
                del self._jobs[key]

    def _loop(self):
        while True:
            time.sleep(self._interval)
            with self._lock:
                if not self._jobs:
                    self._thread = None
                    return
                due = [(key, job) for key, job in self._jobs.items() if job.backoff.due()]
            for key, job in due:
                job.context.run(self._check, key, job)

    def _check(self, key, job):
        overdue = time.monotonic() - job.since >= GIVE_UP_S
        if job.news is None:
            try:
                job.news = self._news(key, job)
            except Exception as exc:  # noqa: BLE001 - whatever it was, the job goes on without it: ask again, less often
                log.debug("horos: %s on %s could not be checked", key[1], key[0], exc_info=True)
                job.backoff.fail()
                if not overdue:
                    return
                job.news = f"could not be checked for a day ({type(exc).__name__}). Its handle is {key[1]!r}."
            else:
                job.backoff.reset()
                if job.news is None:
                    return
        with self._lock:
            if self._jobs.get(key) is not job:
                return
            del self._jobs[key]
        if self._tell(key, job):
            return
        if overdue:
            log.warning("horos: no session could be told that %s on %s ended", key[1], key[0])
            return
        job.backoff.fail()
        with self._lock:
            self._jobs.setdefault(key, job)

    def _tell(self, key, job) -> bool:
        """Runs in job.context, which decides the conversation inject() reaches. False when no session took the question."""
        for session in (job.session, latest_session):
            if session is None:
                continue
            try:
                taken = session.inject(f"[system] The {job.tool} command on {key[0]} {job.news}")
            except Exception:  # noqa: BLE001 - this session went with a plugin reload; the next may be alive
                log.debug("horos: a session refused the end of %s on %s", key[1], key[0], exc_info=True)
                continue
            if not taken:
                log.warning("horos: Hermes did not take the message that %s on %s ended (gateway sessions need "
                            "plugins.entries.horos.allow_gateway_injection: true)", key[1], key[0])
            return True
        return False

    def _news(self, key, job):
        """What to tell the session, None while the job runs. Raises when the machine could not be asked."""
        machine, handle, _home = key
        try:
            state = self._poll(machine, handle)
        except AgentRefused as exc:
            return f"can no longer be watched ({exc}). Its handle is {handle!r}."
        except RpcFailure as exc:
            if exc.code == "policy_denied":
                return f"can no longer be watched: the machine's policy now refuses it. Its handle is {handle!r}."
            if exc.code != "not_found":
                raise
            return "is no longer known to the machine's agent daemon. A restart or upgrade of the daemon ends its jobs."
        except HorosError as exc:
            return f"can no longer be watched ({exc})."
        if state.get("running"):
            return None
        return f"{_outcome(state)}. Read its output with hw_proc_read (machine {machine!r}, handle {handle!r})."
