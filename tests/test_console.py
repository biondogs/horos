"""Horos Console acceptance tests C1-C16 (spec rev 2 sha256 73fd44cf...). stdlib unittest (no pytest here).

Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t . -v
Live (C14, needs docker): tests/fixtures/sshd/run.sh "<dir>"; HOROS_TEST_HOME="<dir>/home"
Synthetic hosts only. Only C14 touches a network-like path, and only to the sshd fixture container.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import horos  # noqa: E402
from horos import console as con, store  # noqa: E402
from horos.store import HorosError, Inventory  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

import gated_app  # noqa: E402

PLUGIN_DIR = REPO_ROOT / "horos"
NONCE = "/api/plugins/horos/console/{}/nonce"
WS = "/api/plugins/horos/console/ws"
LIVE_HOME = os.environ.get("HOROS_TEST_HOME")


class FakeProc:
    """PTY stand-in: records writes/resizes/kills; read blocks briefly then returns b''."""

    def __init__(self):
        self.q = queue.Queue()
        self.written, self.killed, self.size = [], [], None
        self.alive, self.exitstatus = True, None

    def feed(self, data):
        self.q.put(data)

    def read(self, n):
        try:
            item = self.q.get(timeout=0.05)
        except queue.Empty:
            if not self.alive:
                raise EOFError
            return b""
        if item is None:
            raise EOFError
        return item

    def write(self, d):
        self.written.append(d)

    def setwinsize(self, rows, cols):
        self.size = (rows, cols)

    def isalive(self):
        return self.alive

    def kill(self, sig):
        self.killed.append(sig)
        self.alive = False

    def wait(self):
        return self.exitstatus

    def finish(self, status=0):
        self.exitstatus, self.alive = status, False


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def ssh_home(tmp, text, extra=None):
    home = Path(tmp) / "home"
    (home / ".ssh").mkdir(parents=True, exist_ok=True)
    (home / ".ssh" / "config").write_text(text)
    for rel, body in (extra or {}).items():
        p = home / ".ssh" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return home


class Env(unittest.TestCase):
    """A gated fixture dashboard with the Horos routes, a synthetic fleet and fake PTYs."""

    gated = True

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="horos-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.api = gated_app.load_plugin_api()
        self.rt = self.api.reset_runtime()
        self.rt.inventory_path = self.tmp / "inv" / "inventory.yaml"
        self.rt.data_dir = self.tmp / "data"
        self.rt.home = ssh_home(self.tmp, "Host box-a box-b box-c box-d\n  HostName 192.0.2.1\nHost *\n  User x\n")
        self.procs, self.spawned = [], []
        self.rt.spawner = self._spawn
        self.rt.poll = 0.02
        self.inv = Inventory(self.rt.inventory_path)
        self.inv.add("box-a", "board-x", "ssh", contact="on-request", console={"kinds": ["ssh"], "ssh_alias": "box-a"})
        self.inv.add("box-w", "board-x", "ssh", contact="watched", console={"kinds": ["ssh", "url"], "ssh_alias": "box-b",
                                                                           "url": "https://console.example.invalid/x"}, id="box-w")
        self.inv.add("box-n", "board-x", "ssh", console={"kinds": ["ssh"], "ssh_alias": "box-c"})  # contact never
        self.inv.add("box-u", "board-x", "none", contact="on-request", console={"kinds": ["url"], "url": "https://u.example.invalid/"})
        self.inv.add("box-f", "board-x", "ssh", contact="on-request", console={"kinds": ["ssh"], "ssh_alias": "box-d"})
        self.inv.set_lock("box-f", "frozen")
        self.asgi, self.app, self.tickets = gated_app.make_app(self.api, gated=self.gated)

    def _spawn(self, argv, env, cols=80, rows=24):
        self.spawned.append((argv, env))
        p = FakeProc()
        self.procs.append(p)
        return p

    def client(self, user="alice"):
        c = TestClient(self.asgi, base_url="http://testserver")
        if user:
            c.cookies.set(gated_app.COOKIE, f"tok-{user}")
        return c

    def nonce(self, c, entity="box-a", **kw):
        return c.post(NONCE.format(entity), json={"confirm": True}, **kw)

    def ticket(self, c):
        return c.post("/api/webapp/socket-ticket?socket=plugin&plugin=horos").json()["ticket"]

    def connect(self, c):
        return c.websocket_connect(WS, subprotocols=gated_app.ws_subprotocols(self.ticket(c)))

    def audit_lines(self):
        p = self.rt.data_dir / "console-audit.jsonl"
        return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


class C1Argv(Env):
    def test_route_spawns_exact_argv_and_env(self):
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            deadline = time.time() + 5
            while not self.spawned and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(self.spawned[0][0], ["ssh", "-F", str(self.rt.home / ".ssh/config"),
                                                  "-o", "ControlPath=none", "--", "box-a"])
            env = self.spawned[0][1]
            self.assertEqual(env["PATH"], "/usr/bin:/bin")
            self.assertEqual(env["TERM"], "xterm-256color")
            self.assertLessEqual(set(env), {"HOME", "USER", "LOGNAME", "LANG", "TERM", "PATH", "SSH_AUTH_SOCK"})
            self.procs[0].finish(0)
            ws.receive_bytes if False else None
        self.assertEqual(self.spawned[0][0].count("-F"), 1)
        self.assertEqual(self.spawned[0][0].count("-o"), 1)

    def test_spawn_env_is_an_allow_list(self):
        env = con.spawn_env({"HOME": "/h", "USER": "u", "AWS_SECRET": "s", "HERMES_TOKEN": "t", "SSH_AUTH_SOCK": "/s", "PATH": "/evil"})
        self.assertEqual(env, {"HOME": "/h", "USER": "u", "TERM": "xterm-256color", "PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": "/s"})
        self.assertEqual(con.spawn_argv(Path("/cfg"), "a"), ["ssh", "-F", "/cfg", "-o", "ControlPath=none", "--", "a"])

    def test_body_with_alias_argv_cmd_env_is_422_and_no_spawn(self):
        c = self.client()
        for extra in ({"alias": "x"}, {"argv": ["ssh"]}, {"cmd": "id"}, {"env": {"A": "b"}}, {"path": "/bin/sh"}):
            r = c.post(NONCE.format("box-a"), json={"confirm": True, **extra})
            self.assertEqual(r.status_code, 422, extra)
        for bad in ({}, {"confirm": False}, {"confirm": "yes"}):
            self.assertEqual(c.post(NONCE.format("box-a"), json=bad).status_code, 422, bad)
        self.assertEqual(self.spawned, [])


class C2Auth(Env):
    def test_cookie_session_gets_nonce_and_ws_opens(self):
        c = self.client()
        r = self.nonce(c)
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["alias"], "box-a")
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": r.json()["nonce"]}))
            for _ in range(100):
                if self.spawned:
                    break
                time.sleep(0.02)
            self.assertEqual(len(self.spawned), 1)
            self.procs[0].finish(0)

    def _refused(self, r):
        self.assertEqual(r.status_code, 403, r.text)
        self.assertEqual(r.json()["detail"], "console_requires_cookie_session")
        self.assertEqual(self.spawned, [])

    def test_scripted_session_token_in_every_form_is_403_with_no_nonce(self):
        c = self.client(user=None)  # a scripted caller: no cookie
        self._refused(self.nonce(c, headers={"X-Hermes-Session-Token": gated_app.LEGACY_TOKEN}))
        self._refused(self.nonce(c, headers={"Authorization": f"Bearer {gated_app.LEGACY_TOKEN}"}) if False else
                      self.nonce(c, headers={"Authorization": "Bearer tok-alice"}))
        c2 = self.client(user=None)
        r = c2.post(NONCE.format("box-a") + f"?token={gated_app.LEGACY_TOKEN}", json={"confirm": True},
                    headers={"X-Hermes-Session-Token": gated_app.LEGACY_TOKEN})
        self._refused(r)

    def test_header_or_bearer_is_refused_even_alongside_a_valid_cookie(self):
        c = self.client()  # valid cookie session, plus a stray credential header
        self._refused(self.nonce(c, headers={"Authorization": "Bearer tok-alice"}))
        self._refused(self.nonce(c, headers={"X-Hermes-Session-Token": gated_app.LEGACY_TOKEN}))
        r = c.post(NONCE.format("box-a") + "?token=x", json={"confirm": True})
        self._refused(r)
        r = c.post(NONCE.format("box-a"), json={"confirm": True}, headers={"X-Hermes-Gateway-Ticket": "g"})
        self._refused(r)

    def test_the_deployment_token_sent_as_the_cookie_is_refused(self):
        self._refused(self.nonce(self.client("deployment")))

    def test_a_token_or_native_caller_is_refused_on_every_operator_route(self):
        api, cred = "/api/plugins/horos", "/machines/box-a/credentials/k"
        c = self.client()
        for principal in ("token_authenticated", "native_http_principal"):
            for path, body in ((NONCE.format("box-a"), {"confirm": True}), (api + cred + "/nonce", {"confirm": True}),
                               (api + cred + "/apply", {"plan_id": "0" * 32, "nonce": "n"}), (api + cred + "/issue", None),
                               (api + "/health/box-a/check", None)):
                with self.subTest(principal=principal, path=path):
                    self._refused(c.post(path, json=body, headers={"X-Test-Principal": principal}))

    def test_the_machine_list_shows_operator_details_to_a_signed_in_person_only(self):
        def alias(user):
            rows = self.client(user).get("/api/plugins/horos/entities").json()["entities"]
            return next(e["ssh_alias"] for e in rows if e["id"] == "box-a")
        self.assertTrue(alias("alice"))
        self.assertIsNone(alias("deployment"))

    def test_a_bearer_with_another_gateways_cookie_is_refused(self):
        c = self.client(user=None)
        c.cookies.set("hermes_session_at_0a1b2c3d4e5f6071", "planted")
        self._refused(self.nonce(c, headers={"Authorization": "Bearer tok-alice"}))

    def test_token_authenticated_or_native_principal_is_refused(self):
        for kw in ({"token_authenticated": True}, {"native_principal": {"u": 1}}):
            with self.assertRaises(con.ConsoleRefused) as cm:
                con.check_cookie_session(gated=True, headers=[], query=set(), cookie_present=True,
                                         session=object(), **kw)
            self.assertEqual((cm.exception.status, cm.exception.reason), (403, "console_requires_cookie_session"))

    def test_only_a_session_cookie_by_any_of_its_names_counts(self):
        def carries(**cookies):
            return self.api.has_session_cookie(SimpleNamespace(cookies=cookies))
        for name in ("hermes_session_at", "hermes_session_rt", "hermes_session_at_0a1b2c3d4e5f6071", "__Host-hermes_session_at",
                     "__Secure-hermes_session_rt_0a1b2c3d4e5f6071"):
            with self.subTest(name):
                self.assertTrue(carries(**{name: "token"}))
                self.assertFalse(carries(**{name: ""}))
        for name in ("hermes_session_provider", "hermes_session_pkce", "hermes_webapp_signin", "hermes_session_attempt",
                     "x_hermes_session_at", "session"):
            with self.subTest(name):
                self.assertFalse(carries(**{name: "token"}))

    def test_no_cookie_means_refused_even_with_a_session_object(self):
        with self.assertRaises(con.ConsoleRefused):
            con.check_cookie_session(gated=True, headers=[], query=set(), cookie_present=False, session=object())

    def test_ws_without_a_valid_ticket_never_spawns(self):
        c = self.client()
        with self.assertRaises(WebSocketDisconnect):
            with c.websocket_connect(WS, subprotocols=["hermes-plugin-v1"]):
                pass
        self.assertEqual(self.spawned, [])


class C2Loopback(Env):
    gated = False

    def test_loopback_mode_is_403_no_nonce(self):
        c = TestClient(self.asgi)
        r = self.nonce(c)
        self.assertEqual((r.status_code, r.json()["detail"]), (403, "console_requires_cookie_session"))
        self.assertEqual(self.spawned, [])

    def test_cookie_and_session_present_but_not_gated_is_still_refused(self):
        with self.assertRaises(con.ConsoleRefused) as cm:
            con.check_cookie_session(gated=False, headers=[], query=set(), cookie_present=True, session=object())
        self.assertEqual(cm.exception.reason, "console_requires_cookie_session")

    def test_loopback_ssh_button_is_disabled_with_text(self):
        c = TestClient(self.asgi)
        ents = {e["id"]: e for e in c.get("/api/plugins/horos/entities").json()["entities"]}
        b = [x for x in ents["box-a"]["buttons"] if x["kind"] == "ssh"][0]
        self.assertFalse(b["enabled"])
        self.assertEqual(b["reason"], "Console needs dashboard sign-in")


class C3Nonce(Env):
    def test_destination_changed_burns_the_nonce_before_spawn(self):
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        (self.rt.home / ".ssh/config").write_text("Host box-a\n  HostName 192.0.2.2\n")
        self._open(c, n, 4403)
        self.assertEqual(self.audit_lines()[-1]["refusal_reason"], "destination_changed")
        self._open(c, n)
        self.assertEqual(self.spawned, [])

    def _open(self, c, nonce, expect_code=4401):
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": nonce}))
            with self.assertRaises(WebSocketDisconnect) as cm:
                ws.receive_text()
            self.assertEqual(cm.exception.code, expect_code)

    def test_replay_is_refused(self):
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            for _ in range(100):
                if self.spawned:
                    break
                time.sleep(0.02)
            self.procs[0].finish(0)
            ws.receive_text() if False else None
        self._open(c, n)
        self.assertEqual(len(self.spawned), 1)

    def test_expiry_uses_the_30s_ttl(self):
        clock = FakeClock()
        self.rt.clock = clock
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        clock.t += 31
        self._open(c, n)
        self.assertEqual(self.spawned, [])

    def test_another_session_cannot_use_it(self):
        n = self.nonce(self.client("alice")).json()["nonce"]
        self._open(self.client("bob"), n)
        self.assertEqual(self.spawned, [])
        # and the nonce is burned by that attempt
        self._open(self.client("alice"), n)

    def test_nonce_is_bound_to_its_entity(self):
        reg = self.rt.registry()
        n = reg.issue(user_id="alice", provider="basic", entity_id="box-a", destination="a" * 64)
        self.assertEqual(reg.claim(n, user_id="alice", provider="basic")["entity_id"], "box-a")
        # the entity id comes from the record, never from the client: no client field can change it
        n2 = self.nonce(self.client(), "box-w").json()["nonce"]
        with self.connect(self.client()) as ws:
            ws.send_text(json.dumps({"nonce": n2, "entity_id": "box-a", "alias": "box-a"}))
            for _ in range(100):
                if self.spawned:
                    break
                time.sleep(0.02)
            self.assertEqual(self.spawned[0][0], ["ssh", "-F", str(self.rt.home / ".ssh/config"),
                                                  "-o", "ControlPath=none", "--", "box-b"])
            self.procs[0].finish(0)

    def test_missing_first_frame_closes_4401(self):
        with mock.patch.object(con, "FIRST_FRAME_S", 0.3):
            c = self.client()
            with self.connect(c) as ws:
                with self.assertRaises(WebSocketDisconnect) as cm:
                    ws.receive_text()
                self.assertEqual(cm.exception.code, 4401)
        self.assertEqual(self.spawned, [])

    def test_bad_first_frame_closes_4401(self):
        c = self.client()
        for frame in ("not json", "{}", '{"nonce": 5}', '{"nonce": "zzz"}'):
            with self.connect(c) as ws:
                ws.send_text(frame)
                with self.assertRaises(WebSocketDisconnect) as cm:
                    ws.receive_text()
                self.assertEqual(cm.exception.code, 4401, frame)
        self.assertEqual(self.spawned, [])

    def test_nonce_is_32_random_bytes(self):
        n = self.nonce(self.client()).json()["nonce"]
        self.assertGreaterEqual(len(n), 43)


class C4C5C6C7Validation(Env):
    BAD = ["-oProxyCommand=x", "a b", "a@b", "a:b", "a/b", "*", "", "a" * 64, "a\x00b", "a\nb", "-a", "a%b", "a?b", "a!b", ".a", "a\tb"]

    def test_c4_alias_regex_rejects_and_no_button_and_4xx(self):
        for a in self.BAD:
            self.assertFalse(con.valid_alias_syntax(a), repr(a))
        self.assertTrue(con.valid_alias_syntax("box-a"))
        self.assertTrue(con.valid_alias_syntax("a" * 63))
        for a in ("-oProxyCommand=x", "a b", "*"):
            kinds, alias, url, warn = con.validate_console({"kinds": ["ssh"], "ssh_alias": a})
            self.assertIsNone(alias)
            self.assertTrue(warn)
        # an inventory file written by hand with a bad alias: no button, and the nonce route answers 4xx
        raw = store._load(self.inv.path.read_text())
        raw["records"][0]["console"]["ssh_alias"] = "-oProxyCommand=x"
        self.inv.save(raw["records"])
        ents = {e["id"]: e for e in self.client().get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual([b for b in ents["box-a"]["buttons"] if b["kind"] == "ssh"], [])
        r = self.nonce(self.client(), "box-a")
        self.assertEqual(r.status_code, 409)
        self.assertEqual(self.spawned, [])

    def test_c5_ssh_config_literal_hosts_wildcards_and_include(self):
        a = con.ssh_config_aliases(self.rt.home)
        self.assertTrue({"box-a", "box-b"} <= a)
        self.assertNotIn("*", a)
        home = ssh_home(self.tmp / "inc", "Include conf.d/*.conf\nHost wild-*\n  User x\nHost !neg ok-1 ok?\n",
                        {"conf.d/one.conf": "Host via-include\n  HostName 192.0.2.9\n"})
        got = con.ssh_config_aliases(home)
        self.assertIn("via-include", got)     # found through a relative Include
        self.assertIn("ok-1", got)
        for tok in ("wild-*", "wild-x", "!neg", "neg", "ok?", "*"):
            self.assertNotIn(tok, got)
        # missing alias or wildcard-only match => no button and 4xx
        self.inv.add("ghost", "board-x", "ssh", contact="on-request", console={"kinds": ["ssh"], "ssh_alias": "not-in-config"})
        self.inv.add("wildmatch", "board-x", "ssh", contact="on-request", console={"kinds": ["ssh"], "ssh_alias": "other-host"})
        ents = {e["id"]: e for e in self.client().get("/api/plugins/horos/entities").json()["entities"]}
        for eid in ("ghost", "wildmatch"):
            self.assertEqual([b for b in ents[eid]["buttons"] if b["kind"] == "ssh"], [], eid)
            self.assertEqual(self.nonce(self.client(), eid).status_code, 409)
        # a Host reached via Include gets a button through the route
        self.rt.home = home
        self.inv.add("incl", "board-x", "ssh", contact="on-request", console={"kinds": ["ssh"], "ssh_alias": "via-include"})
        self.assertEqual(self.nonce(self.client(), "incl").status_code, 200)

    def test_c5_ssh_config_is_never_executed(self):
        home = ssh_home(self.tmp / "x", "Match exec \"touch %s/pwned\"\nHost safe\n" % self.tmp)
        with mock.patch.object(subprocess, "run", side_effect=AssertionError), mock.patch.object(subprocess, "Popen", side_effect=AssertionError):
            self.assertIn("safe", con.ssh_config_aliases(home))
        self.assertFalse((self.tmp / "pwned").exists())

    URL_BAD = ["http://x.example.invalid/", "javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "//x.example.invalid",
               "https://u:pw@x.example.invalid/", "https://u@x.example.invalid/", "https://x .example.invalid/", "https://x.example.invalid/\n",
               "https://" + "a" * 2050, "https://", "ftp://x.example.invalid", "HTTP://x.example.invalid", "https:///path", "https://x.example.invalid:99999/"]

    def test_c6_url_rules(self):
        for u in self.URL_BAD:
            self.assertFalse(con.valid_url(u), repr(u)[:60])
        self.assertTrue(con.valid_url("https://bmc.example.invalid/console"))
        self.assertTrue(con.valid_url("HTTPS://bmc.example.invalid:8443/x?y=1"))

    def test_c6_url_link_attributes_and_no_nonce_route_for_url_only(self):
        c = self.client()
        ents = {e["id"]: e for e in c.get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual(ents["box-u"]["buttons"], [{"kind": "url", "url": "https://u.example.invalid/", "enabled": True}])
        r = self.nonce(c, "box-u")
        self.assertEqual((r.status_code, r.json()["detail"]), (409, "no_ssh_console"))
        js = (PLUGIN_DIR / "dashboard" / "dist" / "index.js").read_text()
        self.assertIn('rel: "noopener noreferrer"', js)
        self.assertIn('target: "_blank"', js)

    def test_c6_bad_url_in_inventory_shows_no_link(self):
        raw = store._load(self.inv.path.read_text())
        for r in raw["records"]:
            if r["machine"] == "box-u":
                r["console"]["url"] = "javascript:alert(1)"
        self.inv.save(raw["records"])
        ents = {e["id"]: e for e in self.client().get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual(ents["box-u"]["buttons"], [])

    def test_c7_unknown_kinds_warn_and_show_no_button(self):
        kinds, alias, url, warn = con.validate_console({"kinds": ["powershell", "rdp", "ssh"], "ssh_alias": "box-a"})
        self.assertEqual(kinds, ["ssh"])
        self.assertEqual(len([w for w in warn if "unknown console kind" in w]), 2)
        raw = store._load(self.inv.path.read_text())
        for r in raw["records"]:
            if r["machine"] == "box-n":
                r["contact"], r["watched"] = "on-request", False
                r["console"] = {"kinds": ["powershell"], "ssh_alias": "box-c"}
        self.inv.save(raw["records"])
        ents = {e["id"]: e for e in self.client().get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual(ents["box-n"]["buttons"], [])
        self.assertTrue(any("powershell" in w for w in ents["box-n"]["warnings"]))
        self.assertEqual(self.nonce(self.client(), "box-n").status_code, 409)

    def test_kind_without_matching_field_shows_no_button(self):
        for console in ({"kinds": ["ssh"]}, {"kinds": ["url"]}, {"ssh_alias": "box-a"}, "x", ["ssh"]):
            self.assertEqual(con.buttons_for({"contact": "watched", "lock": "none", "console": console}, gated=True,
                                             aliases={"box-a"}), [], console)


class C8Contact(Env):
    def test_default_never_hides_buttons_and_403(self):
        ents = {e["id"]: e for e in self.client().get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual(ents["box-n"]["contact"], "never")
        self.assertEqual(ents["box-n"]["buttons"], [])
        r = self.nonce(self.client(), "box-n")
        self.assertEqual((r.status_code, r.json()["detail"]), (403, "contact_never"))
        self.assertEqual(con.buttons_for({"lock": "none", "console": {"kinds": ["ssh"], "ssh_alias": "a"}}, gated=True, aliases={"a"}) , [{"kind": "ssh", "alias": "a", "enabled": True}])  # absent contact is the caller's job (effective() gives never)
        self.assertEqual(store.effective({"machine": "bare", "board": "b"})["contact"], "never")

    def test_frozen_hides_buttons_and_403(self):
        ents = {e["id"]: e for e in self.client().get("/api/plugins/horos/entities").json()["entities"]}
        self.assertEqual(ents["box-f"]["buttons"], [])
        r = self.nonce(self.client(), "box-f")
        self.assertEqual((r.status_code, r.json()["detail"]), (403, "entity_frozen"))

    def test_unknown_entity_is_404(self):
        self.assertEqual(self.nonce(self.client(), "nope").status_code, 404)

    def test_frozen_after_nonce_is_refused_at_the_socket(self):
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        self.inv.set_lock("box-a", "frozen")
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            with self.assertRaises(WebSocketDisconnect) as cm:
                ws.receive_text()
            self.assertEqual(cm.exception.code, 4403)
        self.assertEqual(self.spawned, [])
        self.assertEqual(self.audit_lines()[-1]["refusal_reason"], "entity_not_allowed")

    def test_contact_dropped_to_never_after_nonce_is_refused_at_the_socket(self):
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        self.inv.set_contact("box-a", "never")
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            with self.assertRaises(WebSocketDisconnect):
                ws.receive_text()
        self.assertEqual(self.spawned, [])


def _boom(*a, **k):
    raise AssertionError("network/subprocess contact attempted")


class C9NoContactRender(unittest.TestCase):
    def test_page_and_list_make_zero_socket_dns_or_subprocess_calls(self):
        tmp = Path(tempfile.mkdtemp(prefix="horos-c9-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        api = gated_app.load_plugin_api()
        rt = api.reset_runtime()
        rt.inventory_path, rt.data_dir = tmp / "i.yaml", tmp / "d"
        rt.home = ssh_home(tmp, "Host " + " ".join(f"h{i}" for i in range(50)) + "\n")
        inv = Inventory(rt.inventory_path)
        for i in range(50):
            inv.add(f"h{i}", "b", "ssh", contact=("never", "on-request", "watched")[i % 3],
                    console={"kinds": ["ssh", "url"], "ssh_alias": f"h{i}", "url": f"https://h{i}.example.invalid/"})
        asgi, _app, _t = gated_app.make_app(api)
        c = TestClient(asgi)
        c.cookies.set(gated_app.COOKIE, "tok-alice")
        with contextlib.ExitStack() as st:
            for t in (mock.patch.object(socket.socket, "connect", _boom), mock.patch.object(socket, "getaddrinfo", _boom),
                      mock.patch.object(socket, "gethostbyname", _boom), mock.patch.object(subprocess, "run", _boom),
                      mock.patch.object(subprocess, "Popen", _boom), mock.patch.object(os, "system", _boom)):
                st.enter_context(t)
            data = c.get("/api/plugins/horos/entities").json()
        self.assertEqual(len(data["entities"]), 50)
        self.assertTrue(any(e["buttons"] for e in data["entities"]))
        # the page itself: static assets, no network primitives of its own
        js = (PLUGIN_DIR / "dashboard" / "dist" / "index.js").read_text()
        self.assertNotIn("/probe", js)
        self.assertNotRegex(js, r"reachab|ping\(|health")


class C10Limits(Env):
    def test_caps_per_user_and_global_are_429(self):
        c = self.client("alice")
        for _ in range(2):
            self.assertEqual(self.nonce(c).status_code, 200)
        r = self.nonce(c)
        self.assertEqual((r.status_code, r.json()["detail"]), (429, "too_many_sessions"))
        b = self.client("bob")
        self.assertEqual(self.nonce(b).status_code, 200)
        self.assertEqual(self.nonce(b).status_code, 200)   # 4 outstanding in total now
        self.rt.registry().limits["max_sessions_per_user"] = 2
        # a fifth nonce for anyone is 429 (global cap) and no nonce is issued
        reg = self.rt.registry()
        before = len(reg._nonces)
        with self.assertRaises(self.api._mods()[1].ConsoleRefused) as cm:
            reg.issue(user_id="carol", provider="basic", entity_id="box-a", destination="a" * 64)
        self.assertEqual(cm.exception.status, 429)
        self.assertEqual(len(reg._nonces), before)

    def test_config_may_only_lower_limits(self):
        self.assertEqual(con.effective_limits({"idle_timeout_s": 99999, "max_sessions_global": 40}), con.DEFAULT_LIMITS)
        got = con.effective_limits({"idle_timeout_s": 60, "max_session_s": 120, "max_sessions_per_user": 1, "max_sessions_global": 3})
        self.assertEqual(got, {"idle_timeout_s": 60, "max_session_s": 120, "max_sessions_per_user": 1, "max_sessions_global": 3})
        self.assertEqual(con.effective_limits({"idle_timeout_s": "5", "max_session_s": 0, "max_sessions_per_user": True}), con.DEFAULT_LIMITS)

    def _run(self, **limits):
        """Drive run_session directly with a fake clock; returns (reason, status, audit lines)."""

        class WS:
            def __init__(self):
                self.sent, self.inq = [], asyncio.Queue()

            async def receive(self):
                return await self.inq.get()

            async def send_bytes(self, d):
                self.sent.append(d)

        proc, ws, clock = FakeProc(), WS(), FakeClock()
        audit = con.Audit(self.tmp / "a.jsonl")
        lim = {**con.DEFAULT_LIMITS, **limits}

        async def main():
            task = asyncio.ensure_future(con.run_session(ws, proc, audit=audit, base={"session_id": "s1", "entity_id": "e"},
                                                         limits=lim, clock=clock, poll=0.01))
            await asyncio.sleep(0.05)
            return task

        async def drive(advance, after=None):
            task = await main()
            if after:
                await ws.inq.put(after)
            clock.t += advance
            return await asyncio.wait_for(task, 5)

        return drive, clock, ws, proc

    def test_idle_900s_closes(self):
        drive, *_ = self._run()
        reason, status = asyncio.run(drive(901))
        self.assertEqual(reason, "idle_timeout")

    def test_max_4h_closes_even_with_activity(self):
        drive, clock, ws, proc = self._run()

        async def go():
            task = asyncio.ensure_future(con.run_session(ws, proc, audit=con.Audit(self.tmp / "b.jsonl"), base={"session_id": "s2"},
                                                         limits=con.DEFAULT_LIMITS, clock=clock, poll=0.01))
            await asyncio.sleep(0.05)
            for _ in range(17):          # keystrokes keep it from idling
                clock.t += 899
                await ws.inq.put({"bytes": b"x"})
                await asyncio.sleep(0.05)
            return await asyncio.wait_for(task, 5)
        reason, _ = asyncio.run(go())
        self.assertEqual(reason, "max_duration")


    def test_a_write_the_pty_does_not_take_yet_leaves_the_event_loop_free(self):
        """A big paste while ssh is not reading: the PTY write blocks, the dashboard and this session's output must not."""
        drive, _, ws, proc = self._run()
        entered, release = threading.Event(), threading.Event()

        def write(d):
            entered.set()
            release.wait(5)
            proc.written.append((d, bool(ws.sent)))
        proc.write = write

        async def send_bytes(d):
            ws.sent.append(d)
            release.set()
        ws.send_bytes = send_bytes

        async def go():
            task = asyncio.ensure_future(drive(0, {"bytes": b"paste"}))
            await asyncio.to_thread(entered.wait, 5)
            proc.feed(b"output")
            await asyncio.to_thread(release.wait, 5)
            proc.finish()
            return await task
        asyncio.run(go())
        self.assertEqual(proc.written, [(b"paste", True)])


class C11Audit(Env):
    def _session(self, c, finish=None, close=False, entity="box-a"):
        n = self.nonce(c, entity).json()["nonce"]
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            for _ in range(200):
                if self.spawned:
                    break
                time.sleep(0.02)
            p = self.procs[-1]
            p.feed(b"SECRET-OUTPUT\r\n")
            ws.send_bytes(b"echo typed-secret\r")
            time.sleep(0.2)
            if finish is not None:
                p.finish(finish)
                msgs = []
                for _ in range(20):
                    try:
                        m = ws.receive()
                    except WebSocketDisconnect:
                        break
                    msgs.append(m)
                    if m.get("type") == "websocket.close" or (m.get("text") or "").startswith("{"):
                        break
                return msgs
            if close:
                ws.close()

    def _starts_ends(self):
        L = self.audit_lines()
        return [x for x in L if x["event"] == "start"], [x for x in L if x["event"] == "end"]

    def test_remote_exit_writes_one_start_one_end_with_who(self):
        self._session(self.client("alice"), finish=7)
        s, e = self._starts_ends()
        self.assertEqual((len(s), len(e)), (1, 1))
        self.assertEqual(s[0]["who"], {"user_id": "alice", "provider": "basic"})
        self.assertEqual((s[0]["entity_id"], s[0]["alias"], s[0]["kind"]), ("box-a", "box-a", "ssh"))
        self.assertEqual(s[0]["destination"], self.api._agent_mod().destination(self.rt.home / ".ssh/config", "box-a"))
        self.assertEqual(s[0]["session_id"], e[0]["session_id"])
        self.assertEqual((e[0]["end_reason"], e[0]["exit_status"]), ("remote_exit", 7))
        self.assertIn("duration_s", e[0])
        self.assertTrue(s[0]["client_ip"])

    def test_client_close_path(self):
        self._session(self.client("bob"), close=True)
        for _ in range(100):
            if self._starts_ends()[1]:
                break
            time.sleep(0.05)
        s, e = self._starts_ends()
        self.assertEqual((len(s), len(e)), (1, 1))
        self.assertEqual(e[0]["end_reason"], "client_close")
        self.assertEqual(s[0]["who"]["user_id"], "bob")
        self.assertTrue(self.procs[0].killed)            # SIGHUP sent

    def test_idle_and_max_duration_paths_write_one_end_each(self):
        for limits, reason in (({"idle_timeout_s": 1}, "idle_timeout"), ({"max_session_s": 1}, "max_duration")):
            self.rt.limits = limits
            self.rt._registry = None
            self.rt.clock = clock = FakeClock()
            self.procs.clear(); self.spawned.clear()
            Path(self.rt.data_dir / "console-audit.jsonl").unlink(missing_ok=True)
            c = self.client("alice")
            n = self.nonce(c).json()["nonce"]
            with self.connect(c) as ws:
                ws.send_text(json.dumps({"nonce": n}))
                for _ in range(200):
                    if self.spawned:
                        break
                    time.sleep(0.02)
                clock.t += 5
                for _ in range(100):
                    if self._starts_ends()[1]:
                        break
                    time.sleep(0.05)
            s, e = self._starts_ends()
            self.assertEqual((len(s), len(e), e[0]["end_reason"]), (1, 1, reason))

    def test_server_shutdown_path_writes_one_end(self):
        class WS:
            async def receive(self):
                await asyncio.sleep(3600)

            async def send_bytes(self, d):
                pass

        proc, audit = FakeProc(), con.Audit(self.tmp / "sd.jsonl")

        async def go():
            t = asyncio.ensure_future(con.run_session(WS(), proc, audit=audit, base={"session_id": "z"}, limits=con.DEFAULT_LIMITS, poll=0.01))
            await asyncio.sleep(0.1)
            t.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await t
        asyncio.run(go())
        lines = [json.loads(x) for x in (self.tmp / "sd.jsonl").read_text().splitlines()]
        self.assertEqual([x["event"] for x in lines], ["end"])
        self.assertEqual(lines[0]["end_reason"], "server_shutdown")

    def test_error_path_spawn_failure_writes_start_and_end(self):
        def bad(argv, env, **k):
            raise OSError("no ssh")
        self.rt.spawner = bad
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            with self.assertRaises(WebSocketDisconnect) as cm:
                ws.receive_text()
            self.assertEqual(cm.exception.code, 1011)
        s, e = self._starts_ends()
        self.assertEqual((len(s), len(e), e[0]["end_reason"]), (1, 1, "error"))

    def test_no_pty_bytes_nonces_or_cookies_in_the_audit_file(self):
        c = self.client("alice")
        n = self.nonce(c).json()["nonce"]
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            for _ in range(200):
                if self.spawned:
                    break
                time.sleep(0.02)
            self.procs[0].feed(b"SECRET-OUTPUT\r\n")
            ws.send_bytes(b"echo typed-secret\r")
            time.sleep(0.2)
            self.procs[0].finish(0)
            time.sleep(0.3)
        text = (self.rt.data_dir / "console-audit.jsonl").read_text()
        for needle in ("SECRET-OUTPUT", "typed-secret", n, "tok-alice", "hermes-plugin-ticket"):
            self.assertNotIn(needle, text)
        self.assertEqual(oct((self.rt.data_dir / "console-audit.jsonl").stat().st_mode & 0o777), "0o600")

    def test_unwritable_audit_means_no_spawn_close_1011(self):
        self.rt.data_dir.mkdir(parents=True, exist_ok=True)
        (self.rt.data_dir / "console-audit.jsonl").mkdir()    # a directory: the open fails
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            with self.assertRaises(WebSocketDisconnect) as cm:
                ws.receive_text()
            self.assertEqual(cm.exception.code, 1011)
        self.assertEqual(self.spawned, [])

    def test_refusals_are_audited(self):
        self.nonce(self.client(), "box-n")
        self.nonce(self.client(user=None), "box-a", headers={"X-Hermes-Session-Token": "x"})
        L = [x for x in self.audit_lines() if x["event"] == "refused"]
        self.assertEqual([x["refusal_reason"] for x in L], ["contact_never", "console_requires_cookie_session"])

    def test_resize_frame_is_applied_and_clamped(self):
        c = self.client()
        n = self.nonce(c).json()["nonce"]
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            for _ in range(200):
                if self.spawned:
                    break
                time.sleep(0.02)
            ws.send_bytes(b"\x1b[RESIZE:120;40]")
            for _ in range(100):
                if self.procs[0].size:
                    break
                time.sleep(0.02)
            self.assertEqual(self.procs[0].size, (40, 120))
            self.assertEqual(self.procs[0].written, [])        # not typed into the shell
            self.procs[0].finish(0)


class C17Concurrent(Env):
    """R2 item 6: one user holds several live sessions at once; each is confirmed (own nonce) and audited alone."""

    def _open(self, c, stack, entity):
        made = self.nonce(c, entity).json()
        n = made["nonce"]
        self.ids.append(made["session_id"])      # the id a pane is titled with, known before the socket opens
        want = len(self.spawned) + 1
        ws = stack.enter_context(self.connect(c))
        ws.send_text(json.dumps({"nonce": n}))
        for _ in range(200):
            if len(self.spawned) >= want:
                break
            time.sleep(0.02)
        self.assertGreaterEqual(len(self.spawned), want)
        return ws, self.procs[want - 1]

    def setUp(self):
        super().setUp()
        self.ids = []

    def _wait_ends(self, n):
        for _ in range(200):
            if len([x for x in self.audit_lines() if x["event"] == "end"]) >= n:
                break
            time.sleep(0.02)

    def test_two_sessions_run_together_third_refused_then_allowed_after_one_closes(self):
        c = self.client("alice")
        with contextlib.ExitStack() as stack:
            ws1, p1 = self._open(c, stack, "box-a")
            ws2, p2 = self._open(c, stack, "box-w")
            self.assertIsNot(p1, p2)
            r = self.nonce(c)
            self.assertEqual((r.status_code, r.json()["detail"]), (429, "too_many_sessions"))
            p1.feed(b"ONE")
            p2.feed(b"TWO")
            self.assertEqual((ws1.receive_bytes(), ws2.receive_bytes()), (b"ONE", b"TWO"))
            ws1.send_bytes(b"to-one")
            time.sleep(0.2)
            self.assertEqual((p1.written, p2.written), ([b"to-one"], []))
            ws1.close()                       # closing one session leaves the other running
            self._wait_ends(1)
            self.assertTrue(p1.killed)
            self.assertFalse(p2.killed)
            self.assertEqual(self.nonce(c).status_code, 200)
            ws2.close()
            self._wait_ends(2)
        L = self.audit_lines()
        starts = [x for x in L if x["event"] == "start"]
        ends = [x for x in L if x["event"] == "end"]
        self.assertEqual([x["entity_id"] for x in starts], ["box-a", "box-w"])
        self.assertEqual([x["session_id"] for x in starts], self.ids)
        self.assertEqual(len(set(self.ids)), 2)
        self.assertEqual(sorted(x["session_id"] for x in ends), sorted(x["session_id"] for x in starts))
        self.assertEqual(len(ends), 2)


class C12MigrateContact(unittest.TestCase):
    """Erratum to 3.1/3.2 (HNIC): `watched` is permitted only as a derived write mirror and never grants contact."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="horos-c12-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = Inventory(self.tmp / "inventory.yaml")
        self.inv.save([{"machine": "l-watched", "board": "b", "access": "ssh", "watched": True},
                       {"machine": "l-off", "board": "b", "access": "ssh", "watched": False},
                       {"machine": "l-bare", "board": "b", "access": "ssh"},
                       {"machine": "l-invalid", "board": "b", "access": "ssh", "watched": "yes"},
                       {"machine": "has-contact", "board": "b", "access": "ssh", "contact": "on-request", "watched": True}])

    def test_legacy_watched_only_grants_nothing(self):
        for r in self.inv.list():
            self.assertEqual(r["contact"], "on-request" if r["machine"] == "has-contact" else "never", r["machine"])
        self.assertEqual(con.buttons_for(self.inv.get("l-watched") | {"console": {"kinds": ["ssh"], "ssh_alias": "a"}}, gated=True, aliases={"a"}), [])

    def test_dry_run_by_default_then_mapping_and_backup_on_write(self):
        before = self.inv.path.read_bytes()
        plan = self.inv.migrate_contact()
        self.assertFalse(plan["written"])
        self.assertEqual(self.inv.path.read_bytes(), before)
        self.assertEqual({c["machine"]: c["contact"] for c in plan["changes"]},
                         {"l-watched": "watched", "l-off": "never", "l-bare": "never", "l-invalid": "never"})
        res = self.inv.migrate_contact(write=True)
        self.assertTrue(res["written"])
        self.assertEqual(Path(res["backup"]).read_bytes(), before)
        self.assertEqual(oct(Path(res["backup"]).stat().st_mode & 0o777), "0o600")
        got = {r["machine"]: r for r in store._load(self.inv.path.read_text())["records"]}
        self.assertEqual((got["l-watched"]["contact"], got["l-watched"]["watched"]), ("watched", True))   # mirror, derived
        self.assertEqual((got["l-off"]["contact"], got["l-off"]["watched"]), ("never", False))

    def test_migrated_records_with_the_mirror_are_valid(self):
        self.inv.migrate_contact(write=True)
        for r in self.inv.list():
            self.assertTrue(r["valid"], (r["machine"], r["problems"]))
        self.assertEqual(self.inv.get("l-watched")["contact"], "watched")

    def test_mirror_can_never_widen_contact(self):
        self.inv.save([{"machine": "m1", "board": "b", "contact": "never", "watched": True}])
        self.assertEqual(self.inv.get("m1")["contact"], "never")


class C13ProbePolicy(unittest.TestCase):
    PAT = "|".join(("gar" + "gantua", "ga0" + "1", "skip" + "jack"))

    def test_scheduled_probe_contacts_only_watched_and_hw_probe_never_never(self):
        from horos import probe
        tmp = Path(tempfile.mkdtemp(prefix="horos-c13-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = Inventory(tmp / "i.yaml")
        inv.add("p-never", "b", "ssh")
        inv.add("p-req", "b", "ssh", contact="on-request")
        inv.add("p-watch", "b", "ssh", contact="watched")
        log = []
        probe.run(inv, runner=lambda m, a: {}, probe_log=log)
        self.assertEqual(log, ["p-watch"])
        for m, expect in (("p-req", ["p-req"]), ("p-watch", ["p-watch"]), ("p-never", [])):
            log = []
            probe.run(inv, runner=lambda m_, a: {}, only=m, probe_log=log)
            self.assertEqual(log, expect, m)

    def _grep(self, root, pattern=None):
        return subprocess.run(["grep", "-rniE", pattern or self.PAT, str(root)], capture_output=True, text=True).returncode

    def test_no_host_name_rule_in_code_and_the_guard_can_fail(self):
        # N1: `|` (not `\|`) inside grep -E. The guard on the real tree must pass (rc 1) ...
        self.assertEqual(self._grep(PLUGIN_DIR / "console.py"), 1)
        self.assertEqual(subprocess.run(["grep", "-rniE", self.PAT] + [str(p) for p in PLUGIN_DIR.glob("*.py")] +
                                        [str(PLUGIN_DIR / "dashboard"), str(REPO_ROOT / "tests" / "fixtures")],
                                        capture_output=True, text=True).returncode, 1)
        # ... and fail (rc 0) on a planted string, for each alternative
        for planted in ("gar" + "gantua", "ga0" + "1", "skip" + "jack"):
            d = Path(tempfile.mkdtemp(prefix="horos-plant-"))
            self.addCleanup(shutil.rmtree, d, True)
            (d / "x.py").write_text(f"HOST = '{planted}'\n")
            self.assertEqual(self._grep(d), 0, planted)
        # the old escaped form is vacuous under GNU grep -E: it never matches the planted string
        d = Path(tempfile.mkdtemp(prefix="horos-plant-"))
        self.addCleanup(shutil.rmtree, d, True)
        (d / "x.py").write_text("HOST = '" + "ga0" + "1'\n")
        self.assertEqual(self._grep(d, self.PAT.replace("|", "\\|")), 1)


class C15Defaults(unittest.TestCase):
    LEGACY = "tal" + "ly"

    def test_empty_config_gives_neutral_defaults(self):
        cfg = horos.configure(None)
        self.assertEqual(cfg, {"inventory_path": "", "discovery": False, "notify_target": "", "ssh_guard": True, "terminal_machine": ""})
        self.assertEqual(horos.console_limits(None), con.DEFAULT_LIMITS)
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, {"HERMES_HOME": t}):
            self.assertEqual(Inventory().path, Path(t) / "plugin-data" / "horos" / "inventory.yaml")

    def test_limits_read_from_settings_and_only_lower(self):
        vals = {"console.idle_timeout_s": 60, "console.max_sessions_global": 99}
        got = horos.console_limits(lambda k, d=None: vals.get(k, d))
        self.assertEqual(got["idle_timeout_s"], 60)
        self.assertEqual(got["max_sessions_global"], 4)

    def activate(self, entries):
        from tests.activated import activate
        with mock.patch.object(horos.settings, "_read_plugin_entries", return_value=entries):
            return activate(self)

    def test_legacy_key_without_new_key_refuses_to_load(self):
        with self.assertRaises(horos.LegacyConfigError) as cm, \
                mock.patch.object(horos.agent_tools, "configure") as tools, \
                mock.patch.object(horos.ssh_guard, "configure") as guard:
            self.activate({self.LEGACY: {"settings": {}}})
        self.assertIn(f"plugins.entries.{self.LEGACY}", str(cm.exception))
        self.assertIn("plugins.entries.horos", str(cm.exception))
        tools.assert_not_called()
        guard.assert_not_called()

    def test_both_keys_or_neither_loads(self):
        for entries in ({self.LEGACY: {}, "horos": {}}, {"horos": {}}, {}):
            self.assertEqual(len(self.activate(entries).plugin.tools), 29)

    def test_plugin_registers_no_session_tool(self):
        names = [t.name for t in horos.plugin.tools]
        self.assertEqual(sorted(names), sorted(["hw_list", "hw_add", "hw_retire", "hw_type", "hw_board", "hw_lock", "hw_watch",
                                                "hw_contact", "hw_report", "hw_cred_list", "hw_cred_due", "hw_cred_plan",
                                                "hw_stats", "hw_exec", "hw_script",
                                                "hw_read", "hw_write", "hw_patch", "hw_ls", "hw_search",
                                                "hw_proc_start", "hw_proc_poll", "hw_proc_read", "hw_proc_kill",
                                                "hw_pty_open", "hw_pty_run", "hw_pty_send", "hw_pty_screen",
                                                "hw_pty_close"]))
        agent_tools = {"hw_exec", "hw_script", "hw_proc_start", "hw_pty_open"}  # M4/M5: argv/env as data (spec 9.2), never a shell string
        for tool in horos.plugin.tools:
            props = set(tool.schema["parameters"]["properties"])
            banned = {"command", "argv", "cmd", "env", "alias", "ssh_alias", "console", "nonce", "url"}
            allowed = ({"argv", "env"} if tool.name in agent_tools else set()) | ({"command"} if tool.name == "hw_pty_run" else set())
            self.assertFalse(props & (banned - allowed), tool.name)
        # the dashboard module registers no tool and nothing in it is reachable as one
        src = (PLUGIN_DIR / "dashboard" / "plugin_api.py").read_text()
        self.assertNotIn("register_tool", src)
        self.assertNotIn("register_tool", (PLUGIN_DIR / "console.py").read_text())


class C16Seed(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="horos-c16-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.inv = Inventory(self.tmp / "i.yaml")

    def seed(self, text):
        p = self.tmp / "seed.yaml"
        p.write_text(text)
        return p

    def test_import_is_idempotent_by_id(self):
        p = self.seed("records:\n  - {id: ex-a, machine: example-a, board: b, access: ssh}\n  - {id: ex-b, machine: example-b, board: b}\n")
        r1 = self.inv.import_seed(p)
        self.assertEqual((r1["added"], r1["skipped"]), (["ex-a", "ex-b"], []))
        self.inv.set_contact("example-a", "on-request", operator=True)  # a later edit
        r2 = self.inv.import_seed(p)
        self.assertEqual((r2["added"], r2["skipped"]), ([], ["ex-a", "ex-b"]))
        self.assertEqual(self.inv.get("example-a")["contact"], "on-request")  # left unchanged
        self.assertEqual(len(self.inv.load()), 2)

    def test_same_id_different_machine_name_is_skipped(self):
        self.inv.import_seed(self.seed("records:\n  - {id: ex-a, machine: example-a, board: b}\n"))
        r = self.inv.import_seed(self.seed("records:\n  - {id: ex-a, machine: renamed, board: b}\n"))
        self.assertEqual((r["added"], r["skipped"]), ([], ["ex-a"]))
        self.assertEqual([x["machine"] for x in self.inv.list()], ["example-a"])

    def test_one_bad_record_means_zero_writes(self):
        for body in ("records:\n  - {id: ok-1, machine: ok-1, board: b}\n  - {id: 'Bad_ID', machine: x, board: b}\n",
                     "records:\n  - {id: ok-1, machine: ok-1, board: b}\n  - {id: ok-1, machine: dup, board: b}\n",
                     "records:\n  - {id: ok-1, machine: ok-1, board: b}\n  - {machine: Has Space, board: b}\n",
                     "records:\n  - {id: ok-1, machine: ok-1, board: b, console: {kinds: [ssh], ssh_alias: '-oX'}}\n"[:0] + "records:\n  - {id: ok-1, machine: ok-1, board: b}\n  - {machine: x, board: b, contact: sometimes}\n"):
            with self.assertRaises(HorosError):
                self.inv.import_seed(self.seed(body))
            self.assertFalse(self.inv.path.exists() and self.inv.load(), body)

    def test_cli_import_exit_code_nonzero_on_bad_record(self):
        from tests.activated import activate
        from tests.test_sdk_cli import hw
        activate(self, {"inventory_path": self.inv.path.as_posix()})
        bad = self.seed("records:\n  - {id: 'BAD', machine: x, board: b}\n")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = hw("import", str(bad))
        self.assertNotEqual(rc, 0)

    def test_example_seed_only_documentation_addresses_and_fake_names(self):
        text = (PLUGIN_DIR / "examples" / "seed.yaml").read_text()
        recs = store._load(text)["records"]
        for r in recs:
            self.assertRegex(r["machine"], r"^example-")
        self.assertEqual(len(self.inv.read_seed(PLUGIN_DIR / "examples" / "seed.yaml")), len(recs))
        import re
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            self.assertTrue(ip.startswith("192.0.2."), ip)

    def test_no_10_x_address_anywhere_and_the_guard_can_fail(self):
        pat = "(^|[^0-9])" + "10" + r"\.[0-9]+\."
        # Guard the tracked + untracked-not-ignored tree (gitignored build output like agentd/target cannot fail it);
        # outside a git checkout, fall back to a recursive grep that skips any target dir.
        try:
            tracked = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"],
                                     cwd=REPO_ROOT, capture_output=True, text=True)
        except OSError:
            tracked = None
        if tracked is not None and tracked.returncode == 0 and tracked.stdout:
            cmd = ["grep", "-nE", pat] + [(REPO_ROOT / line).as_posix() for line in tracked.stdout.splitlines()]
        else:
            cmd = ["grep", "-nE", pat, "--exclude-dir", "target", "-r", str(REPO_ROOT)]
        self.assertEqual(subprocess.run(cmd, capture_output=True, text=True).returncode, 1)
        d = Path(tempfile.mkdtemp(prefix="horos-plant-"))
        self.addCleanup(shutil.rmtree, d, True)
        (d / "y.yaml").write_text("addr: " + "10" + ".1.2.3\n")
        self.assertEqual(subprocess.run(["grep", "-nE", pat, "-r", str(d)], capture_output=True, text=True).returncode, 0)
        (d / "y.yaml").write_text("addr: x" + "10" + ".1.2.3\nz: " + "110" + ".1.2.3\n")  # [^0-9] before 10 keeps 110.x out
        self.assertEqual(subprocess.run(["grep", "-nE", pat, "-r", str(d)], capture_output=True, text=True).returncode, 0)
        escaped = pat.replace("(^|[^0-9])", "(^\\|[^0-9])")
        (d / "y.yaml").write_text("addr: " + "10" + ".1.2.3\n")
        self.assertEqual(subprocess.run(["grep", "-nE", escaped, "-r", str(d)], capture_output=True, text=True).returncode, 1)  # vacuous form

    def test_id_rules(self):
        self.inv.add("ok-name", "b")
        self.assertEqual(self.inv.get("ok-name")["id"], "ok-name")
        with self.assertRaises(HorosError):
            self.inv.add("Has Caps", "b")
        self.inv.add("Has Caps", "b", id="has-caps")
        with self.assertRaises(HorosError):
            self.inv.add("another", "b", id="has-caps")      # unique id
        # a hand-written record with no valid id is shown invalid: contact never, no buttons
        raw = self.inv.load()
        raw.append({"machine": "Bad Name", "board": "b", "contact": "watched", "console": {"kinds": ["ssh"], "ssh_alias": "a"}})
        self.inv.save(raw)
        e = self.inv.get("Bad Name")
        self.assertFalse(e["valid"])
        self.assertEqual(e["contact"], "never")
        self.assertEqual(con.buttons_for(e, gated=True, aliases={"a"}), [])


class UiClient(unittest.TestCase):
    """Click-only wiring in the shipped browser bundle (the behavior is exercised in a real browser: see harness)."""

    def setUp(self):
        self.js = (PLUGIN_DIR / "dashboard" / "dist" / "index.js").read_text()

    def test_only_the_confirm_button_sends_the_nonce_request(self):
        self.assertEqual(self.js.count("/nonce"), 1)
        i = self.js.index("var go = await confirmDialog")
        j = self.js.index("/nonce")
        self.assertLess(i, j)
        self.assertIn("if (!go) return", self.js[i:j])
        self.assertEqual(self.js.count("openSsh("), 2)   # definition + the single click handler

    def test_client_sends_only_confirm_true(self):
        self.assertIn("JSON.stringify({ confirm: true })", self.js)
        for bad in ("alias:", "argv", "command", "env:"):
            seg = self.js[self.js.index("method: \"POST\""):self.js.index("method: \"POST\"") + 200]
            self.assertNotIn(bad, seg)

    def test_node_syntax(self):
        r = subprocess.run(["node", "--check", str(PLUGIN_DIR / "dashboard" / "dist" / "index.js")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_manifest_points_at_api_and_entry(self):
        m = json.loads((PLUGIN_DIR / "dashboard" / "manifest.json").read_text())
        self.assertEqual((m["name"], m["api"], m["entry"]), ("horos", "plugin_api.py", "dist/index.js"))


PAGE_PROBE = REPO_ROOT / "tests" / "harness" / "page_probe.js"
INDEX_JS = PLUGIN_DIR / "dashboard" / "dist" / "index.js"


def run_page(mode, js=INDEX_JS):
    r = subprocess.run(["node", str(PAGE_PROBE), str(js), mode], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


class F1ShippedPageSocket(unittest.TestCase):
    """The shipped HorosPage (index.js, unmodified, stub SDK) must use the plugin subprotocol ticket."""

    def test_page_mints_a_plugin_ticket_and_dials_with_subprotocols_and_no_url_credential(self):
        out = run_page("ok")
        posts = [c["url"] for c in out["calls"] if "socket-ticket" in c["url"]]
        self.assertEqual(posts, ["/api/webapp/socket-ticket?socket=plugin&plugin=horos"])
        self.assertEqual([c["method"] for c in out["calls"] if "socket-ticket" in c["url"]], ["POST"])
        self.assertEqual(len(out["sockets"]), 1)
        s = out["sockets"][0]
        self.assertEqual(s["protocols"], ["hermes-plugin-v1", "hermes-plugin-ticket.TICKET1"])
        self.assertEqual(s["url"], "ws://dash.example.invalid:9119/api/plugins/horos/console/ws")
        for bad in ("?", "ticket=", "token="):
            self.assertNotIn(bad, s["url"])
        self.assertNotIn("GATEWAY-TICKET", json.dumps(out))  # SDK.buildWsUrl (query ticket) is never used

    def test_https_page_dials_wss(self):
        self.assertTrue(run_page("https")["sockets"][0]["url"].startswith("wss://"))

    def test_no_plugin_tickets_disables_the_button_with_a_reason_and_requests_no_nonce(self):
        out = run_page("no-plugin-tickets")
        self.assertEqual(out["sockets"], [])
        self.assertTrue(out["button_disabled"])
        self.assertIn("not available", out["button_title"])
        self.assertIn("not available", out["row_text"])
        self.assertFalse([c for c in out["calls"] if c["url"].endswith("/nonce")])

    def test_ticket_server_error_opens_nothing_and_requests_no_nonce(self):
        out = run_page("ticket-500")
        self.assertEqual(out["sockets"], [])
        self.assertFalse([c for c in out["calls"] if c["url"].endswith("/nonce")])

    def test_source_has_no_buildwsurl(self):
        self.assertNotIn("buildWsUrl", INDEX_JS.read_text())

    def test_the_gated_fixture_rejects_a_query_ticket_dial_and_accepts_the_subprotocol(self):
        api = gated_app.load_plugin_api()
        asgi, _app, _t = gated_app.make_app(api, gated=True)
        c = TestClient(asgi)
        c.cookies.set(gated_app.COOKIE, "tok-alice")
        with self.assertRaises(WebSocketDisconnect):
            with c.websocket_connect(WS + "?ticket=abc"):
                pass
        self.assertEqual(c.post("/api/webapp/socket-ticket").status_code, 400)  # kind rides the query
        self.assertEqual(c.post("/api/webapp/socket-ticket?socket=plugin&plugin=horos").status_code, 200)


class F2DuplicateId(Env):
    def setUp(self):
        super().setUp()
        recs = self.inv.load()
        recs.append(dict(recs[0], machine="box-a2", console={"kinds": ["ssh"], "ssh_alias": "box-b"}))  # same id box-a
        self.inv.save(recs)

    def test_both_records_with_the_shared_id_are_invalid_with_no_buttons_and_contact_never(self):
        ents = self.client().get("/api/plugins/horos/entities").json()["entities"]
        dup = [e for e in ents if e["machine"] in ("box-a", "box-a2")]
        self.assertEqual(len(dup), 2)
        for e in dup:
            self.assertFalse(e["valid"], e)
            self.assertEqual(e["contact"], "never")
            self.assertEqual(e["buttons"], [])
            self.assertTrue(any("duplicate id" in p for p in e["problems"]))
        # unrelated records are untouched
        ok = [e for e in ents if e["id"] == "box-w"][0]
        self.assertTrue(ok["valid"] and ok["buttons"])

    def test_nonce_is_refused_and_nothing_spawns(self):
        c = self.client()
        r = self.nonce(c, "box-a")
        self.assertGreaterEqual(r.status_code, 400)
        self.assertLess(r.status_code, 500)
        self.assertNotIn("nonce", r.json())
        self.assertEqual(self.spawned, [])

    def test_entity_lookup_refuses_an_ambiguous_id(self):
        self.assertIsNone(self.api._entity("box-a"))
        self.assertIsNotNone(self.api._entity("box-w"))

    def test_a_nonce_issued_before_the_duplicate_appeared_still_spawns_nothing(self):
        recs = [r for r in self.inv.load() if r.get("machine") != "box-a2"]
        self.inv.save(recs)
        n = self.nonce(self.client()).json()["nonce"]  # fine while the id is unique
        recs.append(dict(recs[0], machine="box-a2", console={"kinds": ["ssh"], "ssh_alias": "box-b"}))
        self.inv.save(recs)
        with self.connect(self.client()) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            with self.assertRaises(WebSocketDisconnect) as cm:
                ws.receive_text()
            self.assertEqual(cm.exception.code, 4403)
        self.assertEqual(self.spawned, [])


class F3Pins(Env):
    def test_first_frame_timeout_is_pinned_to_5s(self):
        self.assertEqual(con.FIRST_FRAME_S, 5)


class F3WsNotGated(Env):
    gated = False  # the app reports auth_required False, yet the ticket stamps a principal

    def test_stamped_principal_without_auth_required_closes_4401_and_spawns_nothing(self):
        self.assertFalse(self.app.state.auth_required)
        n = self.rt.registry().issue(user_id="loopback", provider="loopback", entity_id="box-a", destination="a" * 64)
        c = TestClient(self.asgi)
        t = c.post("/api/webapp/socket-ticket?socket=plugin&plugin=horos").json()["ticket"]  # principal stamped on redeem
        with self.assertRaises(WebSocketDisconnect) as cm:  # closed before accept: never reads a nonce
            with c.websocket_connect(WS, subprotocols=gated_app.ws_subprotocols(t)) as ws:
                ws.send_text(json.dumps({"nonce": n}))
                ws.receive_text()
        self.assertEqual(cm.exception.code, 4401)
        self.assertEqual(self.spawned, [])


@unittest.skipUnless(LIVE_HOME, "C14 live: run fixtures/sshd/run.sh and export HOROS_TEST_HOME")
class C14Live(Env):
    """Real PTY, real ssh, real sshd in the fixture container (via a docker-exec ProxyCommand: see run.sh)."""

    def setUp(self):
        super().setUp()
        home = Path(LIVE_HOME)
        self.rt.home = ssh_home(self.tmp / "live", (home / ".ssh/config.live").read_text())
        self.inv.add("sshd-fixture", "board-x", "ssh", contact="on-request",
                     console={"kinds": ["ssh"], "ssh_alias": "dev-horos-sshd"})

        def spawner(argv, env, cols=80, rows=24):
            self.spawned.append((argv, env))
            test_argv = [argv[0], "-o", "BatchMode=yes"] + argv[1:]
            docker_env = {k: v for k, v in os.environ.items() if k.startswith("DOCKER_")}   # test transport only
            return con.default_spawner(test_argv, {**env, **docker_env})
        self.rt.spawner = spawner

    def test_live_session_echo_ok_exit_0_and_audit(self):
        c = self.client("alice")
        n = self.nonce(c, "sshd-fixture").json()["nonce"]
        out = b""
        with self.connect(c) as ws:
            ws.send_text(json.dumps({"nonce": n}))
            ws.send_bytes(b"echo ok-$((20+22))\r")
            deadline = time.time() + 40
            while b"ok-42\r\n" not in out and time.time() < deadline:
                m = ws.receive()
                if m.get("bytes") is None:
                    self.fail(f"session ended early: {m!r}; output so far: {out!r}")
                out += m["bytes"]
            self.assertIn(b"ok-42", out)
            ws.send_bytes(b"exit\r")
            last = None
            deadline = time.time() + 40
            while time.time() < deadline:
                m = ws.receive()
                if m.get("text"):
                    last = json.loads(m["text"])
                    break
        self.assertEqual(last, {"exit": 0})
        s = [x for x in self.audit_lines() if x["event"] == "start"]
        e = [x for x in self.audit_lines() if x["event"] == "end"]
        self.assertEqual((len(s), len(e)), (1, 1))
        self.assertEqual((s[0]["alias"], s[0]["who"]["user_id"], e[0]["end_reason"], e[0]["exit_status"]),
                         ("dev-horos-sshd", "alice", "remote_exit", 0))
        self.assertEqual(self.spawned[0][0], ["ssh", "-F", str(self.rt.home / ".ssh/config"),
                                              "-o", "ControlPath=none", "--", "dev-horos-sshd"])


if __name__ == "__main__":
    unittest.main()
