"""In-process fake horos-agentd (R2-01 8): the same framing as agentd/src/proto.rs, written independently of agent.py."""

import contextlib
import hashlib
import json
import socket
import struct
import threading
from collections import deque


def pack(kind, stream, payload=b""):
    return struct.pack(">IBI", len(payload) + 5, kind, stream) + payload


def canonical_sha(policy):
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class FakeDaemon(threading.Thread):
    """Answers sys.hello / sys.set_policy like the real daemon; proc.* and pty.* run in memory (M5);
    every other method echoes its name.

    Also serves the stats trio (8.3): a ring buffer shared across connections (so a test can simulate a
    gateway outage and reconnect), stats.subscribe reporting the interval, and publish() pushing
    heartbeat events like agentd/src/stats.rs does.
    """

    def __init__(self, sha, policy_sha=None, protocol=1, home="/home/u", ring=None, stats_interval=15, on_call=None,
                 machine=None):
        super().__init__(daemon=True)
        self.sha, self.protocol, self.home = sha, protocol, home
        self.machine = {"policy_sha": policy_sha, "pushed": []} if machine is None else machine  # one policy, all its bridges
        self.policy, self.requests = None, []
        self.procs, self.ptys = {}, {}
        self.frames = []
        self.stats_ring = ring if ring is not None else deque(maxlen=1000)
        self.stats_interval, self.subscribed, self._w = stats_interval, False, None
        self.client_sock, self.sock = socket.socketpair()
        self.on_call, self.gone = on_call or (lambda method: None), threading.Event()  # gone: the client hung up

    def client_files(self):
        return self.client_sock.makefile("rb"), self.client_sock.makefile("wb"), self.client_sock.close

    def publish(self, sample):
        """One sample into the ring, plus a heartbeat event to the subscriber (as the real sampler does)."""
        self.stats_ring.append(sample)
        if self.subscribed and self._w is not None:
            self._w.write(pack(0, 0, json.dumps({"event": "heartbeat", "params": {"sample": sample}}).encode()))
            self._w.flush()

    def handle(self, req):
        method, params = req["method"], req["params"]
        if method == "sys.hello" and params["protocol"] != self.protocol:
            err = {"code": "unsupported", "message": "protocol", "data": {"protocol": self.protocol}}
            return {"error": err}, True
        if method == "sys.hello":
            return {"result": {"protocol": 1, "build": "fake", "sha256": self.sha, "host": "h", "user": "u",
                               "uid": 1000, "home": self.home, "caps": [], "policy_sha256": self.machine["policy_sha"]}}, False
        if method == "sys.set_policy":
            self.policy, self.machine["policy_sha"] = params["policy"], canonical_sha(params["policy"])
            self.machine["pushed"].append(params["policy"])
            return {"result": {"sha256": self.machine["policy_sha"]}}, False
        if method.startswith(("proc.", "pty.")):
            return self.proc_pty(method, params)
        if method == "stats.current":
            if not self.stats_ring:
                return {"result": {"echo": method}}, False  # keep the echo contract when no sample exists
            return {"result": self.stats_ring[-1]}, False
        if method == "stats.since":
            ts = params.get("ts", 0)
            return {"result": {"samples": [s for s in self.stats_ring if s.get("ts", 0) > ts]}}, False
        if method == "stats.subscribe":
            self.subscribed = True
            return {"result": {"interval_s": self.stats_interval}}, False
        if method == "sys.log_tail":
            n = min(int(params.get("lines", 50)), 500)
            return {"result": {"entries": [{"ts": 1700000000 + i, "method": "exec.run"} for i in range(n)]}}, False
        return {"result": {"echo": method}}, False

    def _not_found(self, handle):
        return {"error": {"code": "not_found", "message": f"no such handle {handle!r}"}}, False

    def proc_pty(self, method, params):
        """8.3 proc/pty, minimal and in-memory: deterministic handles, spool text, no real processes."""
        if method == "proc.spawn":
            handle = f"proc-{len(self.procs) + 1}"
            self.procs[handle] = {"params": params, "exit_code": None, "killed": False, "pid": 4242}
            return {"result": {"handle": handle, "pid": 4242}}, False
        if method == "proc.poll":
            proc = self.procs.get(params.get("handle"))
            if proc is None:
                return self._not_found(params.get("handle"))
            return {"result": self._job(proc, params.get("handle"))}, False
        if method == "proc.read":
            handle = params.get("handle")
            if handle not in self.procs:
                return self._not_found(handle)
            stream = params.get("stream", "stdout")
            text = f"{handle}:{stream}\n"
            self.frames.append((1, text.encode()))
            return {"result": {"handle": handle, "stream": stream, "data": 1, "offset": params.get("offset", 0),
                               "length": len(text.encode()), "next_offset": params.get("offset", 0) + len(text.encode()),
                               "size": len(text.encode()), "running": True, "eof": False}}, False
        if method == "proc.kill":
            handle = params.get("handle")
            if handle not in self.procs:
                return self._not_found(handle)
            self.procs[handle]["killed"] = True
            return {"result": {"handle": handle, "signal": "SIGTERM", "sent": True, "running": False}}, False
        if method == "proc.list":
            return {"result": {"procs": [self._job(p, h) for h, p in self.procs.items()]}}, False
        if method == "pty.open":
            sid = f"pty-{len(self.ptys) + 1}"
            self.ptys[sid] = {"params": params, "closed": False, "seq": 0, "pid": 4343}
            integration = "none" if params.get("shell_integration") is False else "bash"
            return {"result": {"sid": sid, "pid": 4343, "shell_integration": integration}}, False
        if method == "pty.run":
            session = self.ptys.get(params.get("sid"))
            if session is None:
                return self._not_found(params.get("sid"))
            return {"result": {"sid": params["sid"], "output": params.get("command", "") + "\n",
                               "exit_code": 0, "done": True, "truncated": False}}, False
        if method == "pty.write":
            session = self.ptys.get(params.get("sid"))
            if session is None:
                return self._not_found(params.get("sid"))
            session["seq"] += 1
            return {"result": {"sid": params["sid"], "written": len(params.get("data", "").encode())}}, False
        if method == "pty.read":
            session = self.ptys.get(params.get("sid"))
            if session is None:
                return self._not_found(params.get("sid"))
            self.frames.append((1, b""))
            return {"result": {"sid": params["sid"], "data": 1, "seq": session["seq"],
                               "next_seq": session["seq"], "dropped": 0, "alive": not session["closed"]}}, False
        if method == "pty.snapshot":
            session = self.ptys.get(params.get("sid"))
            if session is None:
                return self._not_found(params.get("sid"))
            return {"result": {"sid": params["sid"], "rows": [], "cursor": {"row": 0, "col": 0}, "alt_screen": False,
                               "title": "", "last_command": None,
                               "size": {"rows": 50, "cols": 200}, "alive": not session["closed"]}}, False
        if method == "pty.resize":
            session = self.ptys.get(params.get("sid"))
            if session is None:
                return self._not_found(params.get("sid"))
            return {"result": {"sid": params["sid"], "rows": params.get("rows"), "cols": params.get("cols")}}, False
        if method == "pty.close":
            session = self.ptys.get(params.get("sid"))
            if session is None:
                return self._not_found(params.get("sid"))
            session["closed"] = True
            return {"result": {"sid": params["sid"], "closed": True, "exit_code": None}}, False
        if method == "pty.list":
            return {"result": {"sessions": [{"sid": s, "name": v["params"].get("name"), "pid": v["pid"],
                                             "alive": not v["closed"], "exit_code": None, "signal": None,
                                             "rows": 50, "cols": 200, "shell_integration": "bash",
                                             "created_at": "2026-12-20T17:00:00Z", "idle_s": 0}
                                            for s, v in self.ptys.items()]}}, False
        return {"result": {"echo": method}}, False

    def _job(self, proc, handle):
        running = proc["exit_code"] is None and not proc["killed"]
        return {"handle": handle, "name": proc["params"].get("name"), "pid": proc["pid"], "running": running,
                "exit_code": proc["exit_code"], "signal": None, "started_at": "2026-12-20T17:00:00Z",
                "ended_at": None if running else "2026-12-20T17:00:01Z", "duration_ms": 0 if running else 1000,
                "stdout_bytes": 0, "stderr_bytes": 0}

    def run(self):
        try:
            self.serve()
        except BrokenPipeError:
            pass  # the client went away before its answer
        finally:  # also when on_call failed: the client must see a hang-up, not wait
            with contextlib.suppress(OSError):
                self.sock.shutdown(socket.SHUT_RDWR)
            self.sock.close()
            self.gone.set()

    def serve(self):
        r, w = self.sock.makefile("rb"), self.sock.makefile("wb")
        self._w = w
        while len(head := r.read(4)) == 4:
            body = r.read(struct.unpack(">I", head)[0])
            if body[0] != 0:
                continue
            req = json.loads(body[5:])
            self.requests.append(req)
            self.on_call(req["method"])
            reply, close = self.handle(req)
            for stream, data in self.frames:
                w.write(pack(1, stream, data))
            self.frames.clear()
            w.write(pack(0, 0, json.dumps({"id": req["id"], **reply}).encode()))
            w.flush()
            if close:
                break
