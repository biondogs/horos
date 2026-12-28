"""The finish message of a handed-over command goes to the SDK session of the call that started it.

Run: python3 -m unittest tests.test_job_watch_sdk (hermes_sdk on PYTHONPATH)
"""

import contextvars
import queue
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hermes_sdk.testing import FakeSession  # noqa: E402

from horos import health, host, job_watch, store  # noqa: E402

WAIT = 10
TURN = contextvars.ContextVar("turn", default="")  # stands for what Hermes binds to a call
ENDED = {"running": False, "exit_code": 0}


class Session:
    """What job_watch uses of hermes_sdk's SessionService."""

    def __init__(self, session_id, key="", takes=True):
        self.session_id, self.key, self.takes = session_id, key, takes
        self.injected = queue.Queue()

    def inject(self, text):
        self.injected.put((text, TURN.get()))
        return self.takes


class Watching(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(health, "BACKOFF_START_S", 0.01)
        patch.start()
        self.addCleanup(patch.stop)
        self.states, self.asked = {}, queue.Queue()
        self.watch = job_watch.JobWatch(self.poll, 0.01)
        self.addCleanup(self.stop)

    def stop(self):
        thread = self.watch._thread
        with self.watch._lock:
            self.watch._jobs.clear()
        if thread:
            thread.join(WAIT)

    def poll(self, machine, handle):
        self.asked.put((machine, handle, TURN.get()))
        return self.states.get(handle, {"running": True})

    def call(self, session, fn, *args, turn=""):
        """fn as one tool call of ``session``: the current session is set around it, as the plugin does."""
        def run():
            TURN.set(turn)
            token = job_watch.current_session.set(session)
            try:
                return fn(*args)
            finally:
                job_watch.current_session.reset(token)
        return contextvars.copy_context().run(run)

    def start(self, session, handle, **kw):
        return self.call(session, self.watch.watch, "hw_exec", "box-a", handle, **kw)

    def watched(self):
        with self.watch._lock:
            return [key[1] for key in self.watch._jobs]

    def test_equal_handles_poll_the_starting_profiles_inventory(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(host.bind, None)
        sessions = (Session("s1"), Session("s2"))
        ready = threading.Event()

        def poll(machine, handle):
            if not ready.is_set():
                return {"running": True}
            return {"exit_code": int(store.Inventory().get(machine)["board"])}

        self.watch = job_watch.JobWatch(poll, 0.01)
        for i, session in enumerate(sessions, 1):
            host.bind(SimpleNamespace(profile_home=Path(tmp.name) / str(i)))
            store.Inventory().add("box-a", str(i))
            self.start(session, "exec-1")
        ready.set()
        for i, session in enumerate(sessions, 1):
            self.assertIn(f"exit code {i}", session.injected.get(timeout=WAIT)[0])

    def test_a_message_that_meets_a_plugin_reload_waits_for_a_live_session(self):
        old, new = Session("s1", "chat-1"), Session("any", "chat-9")
        refused = queue.Queue()

        def gone(text):
            refused.put(text)
            raise RuntimeError("plugin activation has been disposed")
        old.inject = gone
        self.states["h1"] = ENDED
        with mock.patch.object(job_watch, "latest_session", None):
            self.assertTrue(self.start(old, "h1", turn="turn-1"))
            refused.get(timeout=WAIT)
            refused.get(timeout=WAIT)  # asked again, not dropped
            job_watch.latest_session = new
            text, turn = new.injected.get(timeout=WAIT)
        self.assertIn("ended with exit code 0", text)
        self.assertEqual(turn, "turn-1")  # still the conversation that started it
        self.watch._thread.join(WAIT)
        self.assertEqual((self.watched(), new.injected.qsize(), self.asked.qsize()), ([], 0, 1))

    def test_each_session_gets_its_own_message_from_inside_its_call_context(self):
        one, two = Session("s1", "chat-1"), Session("s2", "chat-2")
        self.assertTrue(self.start(one, "exec-1", turn="turn-1"))
        self.assertTrue(self.start(two, "exec-2", turn="turn-2"))
        self.states["exec-2"] = ENDED
        self.assertEqual(two.injected.get(timeout=WAIT), (
            "[system] The hw_exec command on box-a ended with exit code 0. Read its output with hw_proc_read "
            "(machine 'box-a', handle 'exec-2').", "turn-2"))
        self.assertTrue(one.injected.empty())
        self.states["exec-1"] = ENDED
        text, turn = one.injected.get(timeout=WAIT)
        self.assertIn("exec-1", text)
        self.assertEqual(turn, "turn-1")
        self.assertTrue(two.injected.empty())
        self.assertEqual(self.watched(), [])

    def test_the_sdk_session_object_receives_the_text(self):
        fake = FakeSession("s1", key="chat-1")
        self.assertTrue(self.start(fake.to_session_service(), "exec-1"))
        thread = self.watch._thread
        self.states["exec-1"] = ENDED
        thread.join(WAIT)
        self.assertEqual(len(fake.injected), 1)
        self.assertTrue(fake.injected[0].startswith("[system] The hw_exec command on box-a ended"))

    def test_without_a_session_nothing_is_watched_or_promised(self):
        self.assertFalse(self.watch.watch("hw_exec", "box-a", "exec-1"))
        self.assertEqual(self.watched(), [])
        self.assertIsNone(self.watch._thread)

    def test_only_the_conversation_that_started_the_job_can_forget_it(self):
        for owner, other, again in (
                (Session("s1", "chat-1"), Session("s2", "chat-2"), Session("s9", "chat-1")),  # gateway: by route key
                (Session("s1"), Session("s2"), Session("s1"))):  # no route key: by session id
            with self.subTest(owner=owner.key or owner.session_id):
                self.start(owner, "exec-1")
                self.call(other, self.watch.forget, "box-a", "exec-1")
                self.watch.forget("box-a", "exec-1")  # no session at all
                self.assertEqual(self.watched(), ["exec-1"])
                self.call(again, self.watch.forget, "box-a", "exec-1")
                self.assertEqual(self.watched(), [])

    def test_a_refused_message_is_logged_with_the_setting(self):
        session = Session("s1", takes=False)
        with self.assertLogs("horos.agent", "WARNING") as logs:
            self.start(session, "exec-1")
            thread = self.watch._thread
            self.states["exec-1"] = ENDED
            thread.join(WAIT)
        self.assertIn("allow_gateway_injection", logs.output[0])

    def test_an_inject_that_raises_leaves_the_other_watches_running(self):
        tried = queue.Queue()

        class Gone(Session):
            def inject(self, text):
                tried.put(text)
                raise RuntimeError("plugin disposed")

        one, two = Gone("s1"), Session("s2")
        self.start(one, "exec-1")
        self.start(two, "exec-2")
        self.states["exec-1"] = ENDED
        tried.get(timeout=WAIT)
        self.states["exec-2"] = ENDED
        self.assertIn("exec-2", two.injected.get(timeout=WAIT)[0])

    def test_a_message_nobody_takes_for_a_day_is_given_up_and_logged(self):
        session = Session("s1")
        session.inject = mock.Mock(side_effect=RuntimeError("plugin disposed"))
        with mock.patch.object(job_watch, "GIVE_UP_S", 0), self.assertLogs("horos.agent", "WARNING") as logs:
            self.start(session, "exec-1")
            thread = self.watch._thread
            self.states["exec-1"] = ENDED
            thread.join(WAIT)
        self.assertIn("no session could be told", logs.output[0])
        self.assertEqual(self.watched(), [])


if __name__ == "__main__":
    unittest.main()
