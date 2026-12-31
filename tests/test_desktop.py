"""PC-013: the Horos page on the stock Hermes webapp (desktop-plugin half, desktop/plugin.js).

stdlib unittest + node (no pytest/vitest here).
Run: TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t . -v
The shipped plugin.js runs unmodified in a fake-DOM harness (tests/harness/desktop_probe.js); the old
dashboard page runs in page_probe.js. Real-webapp proof (unmodified stock webapp, real tab) is a separate card.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "horos"
PLUGIN_JS = PLUGIN_DIR / "desktop" / "plugin.js"
OLD_JS = PLUGIN_DIR / "dashboard" / "dist" / "index.js"
DESKTOP_PROBE = REPO_ROOT / "tests" / "harness" / "desktop_probe.js"
PAGE_PROBE = REPO_ROOT / "tests" / "harness" / "page_probe.js"
STOCK = Path("/opt/hermes")  # read-only stock Hermes tree (lint + surface policy); tests skip without it


def probe(mode, step="confirm"):
    r = subprocess.run(["node", str(DESKTOP_PROBE), str(PLUGIN_JS), mode, step], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def nonce_calls(out):
    return [c for c in out["calls"] if c["url"].endswith("/nonce")]


def ticket_mints(out):
    return [c for c in out["calls"] if "&plugin=" in c["url"]]


def css(style):
    """An inline style as {property: value}; a later declaration wins, as it does in the browser."""
    return dict(d.split(":", 1) for d in style.split(";") if ":" in d)


def click(run):
    """What a lifecycle click must send: the confirm, and the destination of the status read before it."""
    return {"confirm": True, "destination": run["status_reads"][0]["destination"]}


class OldSurfaceRed(unittest.TestCase):
    """Characterisation of the old dashboard page: on a surface with no plugin sockets it looks usable
    until after Confirm. This is the 'red' the desktop page fixes (see DesktopUnsupportedState)."""

    def test_old_page_shows_an_enabled_button_and_no_reason_on_load_when_sockets_are_unavailable(self):
        r = subprocess.run(["node", str(PAGE_PROBE), str(OLD_JS), "no-plugin-tickets", "noclick"], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertFalse(out["button_disabled"])
        self.assertNotIn("not available", out["row_text"])


class DesktopContract(unittest.TestCase):
    def test_node_syntax(self):
        r = subprocess.run(["node", "--check", "--input-type=module"], input=PLUGIN_JS.read_text(), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_only_sdk_react_imports(self):
        specs = re.findall(r"^import .* from '([^']+)'", PLUGIN_JS.read_text(), re.M)
        self.assertEqual(sorted(specs), ["@hermes/plugin-sdk", "react", "react/jsx-runtime"])

    def test_registers_a_route_a_nav_and_a_palette_entry_for_the_same_path(self):
        out = probe("ok", "load")
        self.assertEqual(out["plugin_id"], "horos")
        self.assertEqual(sorted(r["area"] for r in out["registered"]), ["palette", "routes", "routes", "sidebar.nav"])
        self.assertEqual({r["data"]["path"] for r in out["registered"] if "path" in r["data"]}, {"/horos", "/horos/console"})
        self.assertEqual([r["data"]["path"] for r in out["registered"] if r["area"] == "sidebar.nav"], ["/horos"])

    def test_unified_package_layout_and_plugin_yaml_name_match(self):
        self.assertTrue(PLUGIN_JS.is_file())
        self.assertIn("name: horos", (PLUGIN_DIR / "plugin.yaml").read_text())

    def test_no_estate_values_and_no_credential_handling(self):
        src = "\n".join(l for l in PLUGIN_JS.read_text().splitlines() if not l.lstrip().startswith("//"))
        for bad in ("buildWsUrl", "X-Hermes-Session-Token", "ctx.rest", "localStorage", "sessionStorage", "ticket="):
            self.assertNotIn(bad, src)

    @unittest.skipUnless(STOCK.is_dir(), "stock tree not present")
    def test_stock_admission_lint_refuses_nothing(self):
        sys.path.insert(0, str(STOCK))
        try:
            from hermes_cli.plugin_validate_desktop import desktop_surface_findings
        finally:
            sys.path.remove(str(STOCK))
        self.assertEqual(desktop_surface_findings(PLUGIN_JS.read_text()), [])


class DesktopSession(unittest.TestCase):
    def test_load_renders_with_no_ticket_nonce_or_socket(self):
        out = probe("ok", "load")
        self.assertEqual(out["sockets"], [])
        self.assertEqual(ticket_mints(out), [])
        self.assertEqual(nonce_calls(out), [])
        self.assertFalse(out["on_load"]["button_disabled"])
        self.assertIsNone(out["on_load"]["unsupported"])

    def test_the_support_probe_names_no_plugin_so_it_can_never_mint(self):
        out = probe("ok", "load")
        posts = [c["url"] for c in out["calls"] if "socket-ticket" in c["url"]]
        self.assertEqual(posts, ["/api/webapp/socket-ticket?socket=plugin"])

    def test_cancel_makes_no_ticket_nonce_or_socket(self):
        out = probe("ok", "cancel")
        self.assertEqual(ticket_mints(out), [])
        self.assertEqual(nonce_calls(out), [])
        self.assertEqual(out["sockets"], [])

    def test_confirm_mints_one_plugin_ticket_posts_confirm_only_and_dials_with_subprotocols(self):
        out = probe("ok", "confirm")
        self.assertEqual(len(ticket_mints(out)), 1)
        n = nonce_calls(out)
        self.assertEqual(len(n), 1)
        self.assertEqual(json.loads(n[0]["body"]), {"confirm": True})
        self.assertEqual(n[0]["credentials"], "same-origin")
        self.assertEqual(n[0]["headers"], {"Content-Type": "application/json"})
        self.assertEqual(len(out["sockets"]), 1)
        s = out["sockets"][0]
        self.assertEqual(s["protocols"], ["hermes-plugin-v1", "hermes-plugin-ticket.TICKET1"])
        self.assertEqual(s["url"], "ws://webapp.example.invalid:9119/api/plugins/horos/console/ws")
        for bad in ("?", "ticket=", "token="):
            self.assertNotIn(bad, s["url"])

    def test_every_request_is_cookie_credentialed_and_carries_no_session_header(self):
        for c in probe("ok", "confirm")["calls"]:
            self.assertEqual(c["credentials"], "same-origin")
            self.assertNotIn("x-hermes-session-token", json.dumps(c["headers"] or {}).lower())

    def test_ticket_server_error_opens_nothing_and_requests_no_nonce(self):
        out = probe("ticket-500", "confirm")
        self.assertEqual(out["sockets"], [])
        self.assertEqual(nonce_calls(out), [])


class DesktopUnsupportedState(unittest.TestCase):
    """Unsupported surfaces visibly disable the action and say why, on load, before any click."""

    def check(self, mode, fragment):
        out = probe(mode, "confirm")   # a disabled button cannot be clicked: nothing more happens
        on = out["on_load"]
        self.assertTrue(on["button_disabled"], mode)
        self.assertIn(fragment, on["button_title"])
        self.assertIn(fragment, on["unsupported"])
        self.assertIn(fragment, on["text"])
        self.assertEqual(out["after"], on)
        self.assertEqual(out["sockets"], [])
        self.assertEqual(ticket_mints(out), [])
        self.assertEqual(nonce_calls(out), [])

    def test_surface_without_plugin_tickets(self):
        self.check("no-plugin-tickets", "not available on this surface")

    def test_gateway_that_predates_plugin_sockets(self):
        self.check("old-gateway", "predates plugin sockets")

    def test_signed_out_browser(self):
        self.check("signed-out", "signed-in browser session")

    def test_probe_network_failure_fails_closed(self):
        self.check("probe-network", "could not be checked")

    def test_missing_backend_shows_why_and_renders_no_button(self):
        out = probe("no-backend", "load")
        self.assertIn("enable the horos plugin", out["on_load"]["error"])
        self.assertIsNone(out["on_load"]["button_disabled"])
        self.assertEqual(out["sockets"], [])


class DesktopLayout(unittest.TestCase):
    """PC-013 usability: the page must read as a table with a button, not as one run-on string."""

    def test_table_has_column_headers_and_spaced_cells(self):
        on = probe("ok", "load")["on_load"]
        # R1 widened the inventory table (machine, board, type, access, lock, contact, watched, health, last check);
        # R2-03 C11 put Resources right after Health
        self.assertEqual(on["headers"], ["Machine", "Board", "Type", "Access", "Lock", "Contact", "Watched",
                                         "Health", "Resources", "Last check", "Actions"])
        self.assertTrue(on["th_styled"] and on["td_styled"])

    def test_console_is_a_real_filled_button_on_theme_tokens(self):
        on = probe("ok", "load")["on_load"]
        self.assertEqual(on["button_tag"], "button")
        for tok in ("var(--color-primary)", "var(--color-primary-foreground", "padding", "border-radius"):
            self.assertIn(tok, on["button_style"])

    def test_no_hardcoded_colours_in_page_styles(self):
        src = "\n".join(l for l in PLUGIN_JS.read_text().splitlines() if not l.lstrip().startswith("//"))
        self.assertEqual(re.findall(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", src), [])

    def test_empty_inventory_shows_an_empty_state_not_a_blank_page(self):
        out = probe("empty", "load")
        self.assertIn("No machines", out["on_load"]["empty"])
        self.assertEqual(out["on_load"]["headers"], [])
        self.assertIsNone(out["on_load"]["error"])
        self.assertEqual(out["sockets"], [])

    def test_unsupported_surface_still_disables_with_visible_reason(self):
        on = probe("no-plugin-tickets", "load")["on_load"]
        self.assertTrue(on["button_disabled"])
        self.assertIn("not available on this surface", on["text"])


class DesktopInlineDetails(unittest.TestCase):
    """Issue #1: details and the edit form open in a full-width row directly under their machine row, not at the
    page edges. 32 machines, driven on the last row; the fake DOM has no layout, so 'in view' is the recorded
    scrollIntoView call."""

    @classmethod
    def setUpClass(cls):
        cls.out = probe("many", "inline")["inline"]

    def test_inline_row_follows_its_machine_row_spans_every_column_and_is_scrolled_into_view(self):
        o = self.out["open"]
        self.assertTrue(o["adjacent"] and o["has_detail"])
        self.assertEqual(o["colspan"], str(o["columns"]))
        self.assertTrue(o["scrolled"])
        self.assertTrue(o["focus_inside"])

    def test_chevron_aria_expanded_toggles_false_true_false(self):
        self.assertEqual(self.out["aria"], ["false", "true", "false"])
        self.assertEqual(self.out["collapsed_rows"], 0)

    def test_edit_renders_the_form_in_the_same_inline_row_and_focuses_its_first_field(self):
        e = self.out["edit"]
        self.assertTrue(e["same_row"] and e["adjacent"])
        self.assertTrue(e["first_field_focused"])

    def test_edit_type_lists_each_type_once_with_the_records_own_preselected(self):
        e = self.out["edit"]
        self.assertEqual(len(e["type_options"]), len(set(e["type_options"])), e["type_options"])
        self.assertNotIn("", e["type_options"])   # a tagged record offers no Unset entry
        self.assertEqual(e["type_value"], "dev")

    def test_edit_form_offers_the_records_board(self):
        self.assertEqual(self.out["edit"]["board_value"], "b")     # Type stays first; Board is editable too

    def test_escape_closes_the_row_and_returns_focus_to_the_chevron_in_view(self):
        e = self.out["esc"]
        self.assertEqual((e["rows"], e["expanded"]), (0, "false"))
        self.assertTrue(e["focus_on_chevron"] and e["chevron_scrolled"])

    def test_only_one_machine_is_expanded_at_a_time(self):
        o = self.out["one"]
        self.assertEqual((o["open"], o["rows"]), (["box-31"], 1))
        self.assertTrue(o["adjacent"])

    def test_opening_details_or_edit_makes_no_request_at_all(self):
        self.assertTrue(self.out["edit"]["same_row"])   # the flow really opened details and edit
        self.assertEqual(self.out["fetches"], [])


class DesktopAgentFlow(unittest.TestCase):
    """R2-01 M3 page side (spec 9.3): the contact drop-down gains connected; choosing it opens the install
    confirm (entity, alias, preset); Confirm POSTs agent/install with the destination that confirm showed and shows
    installed/failed; leaving connected or retiring a connected machine opens the decommission confirm and POSTs
    agent/uninstall."""

    def test_contact_dropdown_offers_connected(self):
        out = probe("ok", "agent")["agent"]
        self.assertIn("connected", out["options"])

    def test_install_confirm_names_entity_alias_and_the_preset_from_the_level(self):
        out = probe("ok", "agent")["agent"]
        self.assertIsNotNone(out["confirm_text"])
        self.assertIn("box-a", out["confirm_text"])
        self.assertIn("ssh alias box-a", out["confirm_text"])
        self.assertIn("observe", out["confirm_text"])  # the probe entity is staging -> observe preset

    def test_confirm_posts_install_with_the_destination_its_confirm_showed_and_renders_installed(self):
        run = probe("ok", "agent")
        out = run["agent"]
        posts = [i for i, c in enumerate(out["calls"]) if c.endswith("/agent/install")]
        self.assertEqual([out["calls"][i] for i in posts], ["POST /api/plugins/horos/machines/box-a/agent/install"])
        self.assertEqual(json.loads(out["bodies"][posts[0]]), click(run))
        self.assertIn("installed", out["msg"])
        self.assertFalse(out["dialog_left"])

    def test_install_failure_renders_the_reason_from_the_response(self):
        out = probe("agent-fail", "agent")["agent"]
        self.assertIn("needs a login shell", out["msg"])

    def test_cancel_of_the_install_confirm_posts_nothing(self):
        out = probe("ok", "agent-cancel")["agent"]
        self.assertEqual(out["calls"], ["GET /api/plugins/horos/machines/box-a/agent/status"])  # the read its confirm showed
        self.assertFalse(out["dialog_left"])

    def test_leaving_connected_opens_the_decommission_confirm_then_uninstalls_then_patches(self):
        run = probe("decom", "decom")
        out = run["agent"]
        self.assertIn("jobs and PTY sessions", out["confirm_text"])
        posts = [i for i, c in enumerate(out["calls"]) if not c.startswith("GET ")]
        self.assertEqual([out["calls"][i] for i in posts], ["POST /api/plugins/horos/machines/box-a/agent/uninstall",
                                                            "PATCH /api/plugins/horos/machines/box-a"])
        self.assertEqual(json.loads(out["bodies"][posts[0]]), click(run))
        self.assertEqual(json.loads(out["bodies"][posts[1]]), {"contact": "watched"})

    def test_retire_on_a_connected_machine_confirms_decommission_then_uninstalls_then_retires(self):
        run = probe("retire-connected", "retire-connected")
        out = run["agent"]
        self.assertIn("jobs and PTY sessions", out["confirm_text"])
        posts = [i for i, c in enumerate(out["calls"]) if not c.startswith("GET ")]
        self.assertEqual([out["calls"][i] for i in posts], ["POST /api/plugins/horos/machines/box-a/agent/uninstall",
                                                            "POST /api/plugins/horos/machines/box-a/retire"])
        self.assertEqual([json.loads(out["bodies"][i]) for i in posts], [click(run), {"confirm": True}])   # the uninstall carries it


class DesktopAgentPanel(unittest.TestCase):
    """R2-01 M6 page side (spec 9.3, RA57): a connected machine's details carry the Agent panel: state, version,
    run-as, unit, heartbeat, live stats (disks % full first), a Log tail button, Upgrade / Uninstall on the M3
    routes, and a stats poll that stops when the row closes."""

    def test_panel_renders_state_version_runas_unit_and_heartbeat(self):
        out = probe("panel", "panel")["panel"]
        self.assertTrue(out["section"])
        for frag in ("installed", "0.1.0", "Run as", "u", "Unit", "user", "Last heartbeat"):
            self.assertIn(frag, out["text"])
        self.assertIn("GET /api/plugins/horos/machines/box-a/agent/stats", out["calls"])

    def test_panel_says_that_a_background_helper_starts_on_connect(self):
        self.assertIn("Background (starts on connect)", probe("panel-background", "panel")["panel"]["text"])

    def test_panel_renders_the_failed_and_update_available_states(self):
        for mode, state in (("panel-failed", "failed"), ("panel-update", "update-available")):
            with self.subTest(mode=mode):
                out = probe(mode, "panel")["panel"]
                self.assertTrue(out["section"])
                self.assertIn(state, out["text"])

    def test_disks_render_with_pct_full_first(self):
        out = probe("panel", "panel")["panel"]
        self.assertEqual(out["disks"], ["87.5", "41.2", "9"])

    def test_log_tail_button_gets_the_log_and_shows_the_lines(self):
        out = probe("panel", "panel")["panel"]
        self.assertIn("GET /api/plugins/horos/machines/box-a/agent/log?lines=50", out["calls"])
        self.assertIn("exec.run", out["log"])

    def test_upgrade_and_uninstall_confirm_then_call_the_m3_routes(self):
        run = probe("panel", "panel")
        out = run["panel"]
        self.assertTrue(out["upDialog"] and out["decomDialog"])
        self.assertEqual(out["upJobs"], "This ends: make all; terminal build.")
        posts = [i for i, c in enumerate(out["calls"]) if c.startswith("POST ")]
        self.assertEqual([out["calls"][i] for i in posts], ["POST /api/plugins/horos/machines/box-a/agent/upgrade",
                                                            "POST /api/plugins/horos/machines/box-a/agent/uninstall"])
        # each click carries the destination of the status read that its own confirm showed
        self.assertEqual([json.loads(out["bodies"][i]) for i in posts],
                         [{"confirm": True, "destination": r["destination"]} for r in run["status_reads"]])

    def test_the_stats_poll_is_armed_and_stops_when_the_row_closes(self):
        out = probe("panel", "panel-close")["panel"]
        self.assertTrue(out["armed"])                 # the poll timer exists while the row is open
        self.assertFalse(any(out["armed"]))
        self.assertTrue(all(out["after_close"]))      # every poll timer cancelled by the close
        self.assertTrue(out["gone"])


class DesktopDestination(unittest.TestCase):
    """2.5.0 page side: a lifecycle confirm holds for the ssh destination it showed. GET agent/status is read before the
    confirm, which shows the alias and the address ssh resolves it to; the click sends that lookup's digest back. The
    probe's routes refuse a click that carries any other digest, as the real ones do, so a flow that ends well sent it."""

    STATUS = "GET /api/plugins/horos/machines/box-a/agent/status"
    INSTALL = "POST /api/plugins/horos/machines/box-a/agent/install"

    def test_every_lifecycle_confirm_shows_the_alias_and_the_address_the_status_read_gave(self):
        runs = {"install": probe("ok", "agent"), "leave connected": probe("decom", "decom"),
                "retire": probe("retire-connected", "retire-connected")}
        shown = {name: (run["agent"]["confirm_text"], run["status_reads"][0]) for name, run in runs.items()}
        panel = probe("panel", "panel")
        shown["upgrade"] = (panel["panel"]["upText"], panel["status_reads"][0])
        shown["uninstall"] = (panel["panel"]["decomText"], panel["status_reads"][1])
        for name, (text, read) in shown.items():
            with self.subTest(confirm=name):
                self.assertIn(read["ssh_alias"], text)
                self.assertIn(read["address"], text)
                self.assertNotIn(read["destination"], text)     # the digest is for the route, not for the operator

    def test_without_a_destination_that_ssh_resolves_nothing_is_asked_or_sent(self):
        out = probe("target-unresolved", "agent")["agent"]
        self.assertEqual((out["calls"], out["confirm_text"]), ([self.STATUS], None))
        self.assertFalse(out["msg"].endswith("destination unresolved"))   # why, as advice: not the route's token spaced out

    def test_a_destination_that_changed_after_the_confirm_is_refused_once_and_only_the_operator_asks_again(self):
        run = probe("target-changed", "agent")
        out, (first, now) = run["agent"], run["status_reads"]
        self.assertEqual(out["calls"], [self.STATUS, self.INSTALL])        # one click, one POST: the page asks no second time
        self.assertEqual(json.loads(out["bodies"][1]), {"confirm": True, "destination": first["destination"]})
        self.assertFalse(out["dialog_left"])
        # started again by the operator: a new read, a confirm that shows where the alias leads now, and a click that is taken
        again = out["again"]
        self.assertIn(now["address"], again["confirm_text"])
        self.assertNotIn(first["address"], again["confirm_text"])
        self.assertEqual(again["calls"][2:5], [self.STATUS, self.INSTALL, "GET /api/plugins/horos/entities"])
        self.assertEqual(json.loads(again["bodies"][3]), {"confirm": True, "destination": now["destination"]})

    def test_a_console_socket_that_the_server_refuses_is_not_dialled_again(self):
        life = probe("ok", "refused-socket")["life"]                    # two consoles; the first one's nonce is refused
        self.assertEqual((life["retries"], life["dials"]), (0, 2))
        self.assertNotIn("4403", life["status"])                         # said in words, not as a close code

    def test_a_changed_destination_reads_the_same_on_the_install_console_and_credential_confirms(self):
        said = probe("creds-changed", "creds")["creds"]["msg"]          # the Rotate confirm's refusal is the sentence alone
        self.assertNotEqual(said, "destination changed")                 # a sentence of its own, not the token spaced out
        self.assertTrue(probe("target-changed", "agent")["agent"]["msg"].endswith(said))
        self.assertTrue(probe("ok", "refused-socket")["life"]["status"].endswith(said))

    def test_a_retire_that_removes_a_helper_carries_the_destination_and_any_other_carries_none(self):
        retire = "POST /api/plugins/horos/machines/box-a/retire"

        def posts(run):
            out = run["agent"]
            return [(c, json.loads(out["bodies"][i])) for i, c in enumerate(out["calls"]) if c.startswith("POST ")]
        helper, plain = probe("retire-helper", "retire"), probe("ok", "retire")
        # not connected, with the helper a failed install left: one retire, which uninstalls, with what its confirm showed
        self.assertEqual(posts(helper), [(retire, click(helper))])
        self.assertIn(helper["status_reads"][0]["address"], helper["agent"]["confirm_text"])
        # the status read says there is no helper: the confirm alone, as before
        self.assertEqual(posts(plain), [(retire, {"confirm": True})])
        self.assertNotIn(plain["status_reads"][0]["address"], plain["agent"]["confirm_text"])


class DesktopResources(unittest.TestCase):
    """R2-03 C11: the last agent sample is drawn, not only printed. A collapsed row carries CPU, memory and fullest-disk
    fill bars (ok below 70 %, warn below 90 %, crit from 90 %; muted when the machine is not up); the Agent panel carries
    CPU and memory series charts and one bar per disk. The fake DOM has no layout: a bar is its attributes and its fill's
    style, a chart its svg attributes and path data."""

    @classmethod
    def setUpClass(cls):
        cls.rows = {r["id"]: r for r in probe("meters", "load")["rows"]}
        cls.panel = probe("panel", "panel")["panel"]

    def meters(self, machine):
        return {m["data-kind"]: m for m in self.rows[machine]["meters"]}

    def test_a_row_draws_cpu_memory_and_the_fullest_disk_each_with_its_level(self):
        m = self.meters("box-a")                                        # a sample at 12 / 75 / 95 %
        self.assertEqual([x["label"] for x in self.rows["box-a"]["meters"]], ["CPU", "Mem", "Disk"])
        self.assertEqual({k: (v["data-pct"], v["data-level"]) for k, v in m.items()},
                         {"cpu": ("12.3", "ok"), "mem": ("75.0", "warn"), "disk": ("95.0", "crit")})
        for v in m.values():
            self.assertEqual(float(css(v["fill"])["width"].rstrip("%")), float(v["data-pct"]))   # the bar is as long as the number
            self.assertNotIn("data-stale", v)
        self.assertEqual(len({css(v["fill"])["background"] for v in m.values()}), 3)             # one ink per level

    def test_levels_turn_at_70_and_90_on_the_number_that_is_shown(self):
        self.assertEqual({k: (v["data-pct"], v["data-level"]) for k, v in self.meters("box-s").items()},
                         {"cpu": ("70.0", "warn"), "mem": ("89.9", "warn"), "disk": ("90.0", "crit")})   # 69.96, 89.94, 90
        # 69.94 stays ok; a sample without a memory total or a disk draws only what it has
        self.assertEqual({k: (v["data-pct"], v["data-level"]) for k, v in self.meters("box-e").items()}, {"cpu": ("69.9", "ok")})

    def test_each_bar_is_a_meter_that_names_its_level_and_titles_the_exact_numbers(self):
        m = self.meters("box-a")
        for v in m.values():
            self.assertEqual((v["role"], v["aria-valuenow"], v["aria-valuemin"], v["aria-valuemax"]), ("meter", v["data-pct"], "0", "100"))
        for kind, word in (("cpu", "ok"), ("mem", "warning"), ("disk", "critical")):            # never colour alone
            self.assertIn(m[kind]["data-pct"] + "%", m[kind]["aria-label"])
            self.assertIn(word, m[kind]["aria-label"])
            self.assertIn(word, m[kind]["title"])
        self.assertIn("12.0 GiB / 16.0 GiB", m["mem"]["title"])
        self.assertIn("/data", m["disk"]["title"])                        # the fullest disk, used / total in binary units
        self.assertIn("1.5 GiB / 1.6 GiB", m["disk"]["title"])

    def test_a_machine_without_a_sample_shows_a_dash_and_no_meter(self):
        self.assertEqual((self.rows["box-n"]["cell"], self.rows["box-n"]["meters"]), ("\u2014", []))
        self.assertEqual(probe("ok", "load")["rows"], [{"id": "box-a", "cell": "\u2014", "meters": []}])   # no health block at all

    def test_a_machine_that_is_not_up_shows_muted_bars_and_the_age_of_the_sample(self):
        stale, fresh = self.meters("box-s"), self.meters("box-a")
        for v in stale.values():
            self.assertEqual(v["data-stale"], "true")
            self.assertIn("4 min ago", v["title"])                        # the probe's clock is 240 s past the sample
        muted = {css(v["fill"])["background"] for v in stale.values()}
        self.assertEqual(len(muted), 1)                                    # one ink whatever the level
        self.assertFalse(muted & {css(v["fill"])["background"] for v in fresh.values()})

    def test_charts_plot_one_point_per_sample_of_the_series(self):
        c = self.panel["charts"]
        for kind, n in (("mem", 7), ("cpu", 6)):                           # seven points; cpu is null in one of them
            with self.subTest(kind=kind):
                self.assertEqual((c[kind]["tag"], c[kind]["role"], c[kind]["points"]), ("svg", "img", str(n)))
                self.assertEqual(len(re.findall("[ML]", c[kind]["line"])), n)
                self.assertTrue(c[kind]["label"])

    def test_a_null_or_a_hole_in_time_breaks_the_line_and_is_never_drawn_as_zero(self):
        c = self.panel["charts"]
        self.assertEqual((c["cpu"]["line"].count("M"), c["mem"]["line"].count("M")), (3, 2))   # runs: around the null, after the hole
        self.assertNotIn(",100.0", c["cpu"]["line"])                      # y is 100 minus the percent: no point at 0 %
        self.assertIn("35.0%", c["cpu"]["label"])                         # the mean of six numbers, not of seven with a zero
        self.assertEqual(c["cpu"]["dots"].count("M"), 1)                  # the lone sample after the hole is a dot

    def test_one_sample_shows_its_value_and_collecting_history_without_a_path(self):
        one = probe("panel-one", "panel")["panel"]
        self.assertEqual(one["values"], {"cpu": "12.5%", "mem": "25.0%"})
        self.assertEqual((one["collecting"], self.panel["collecting"]), (2, 0))
        for kind in ("cpu", "mem"):
            self.assertEqual((one["charts"][kind]["points"], one["charts"][kind]["paths"]), ("1", 0))

    def test_the_cpu_and_memory_value_labels_keep_their_test_ids(self):
        self.assertEqual(self.panel["values"], {"cpu": "12.5%", "mem": "25.0%"})
        self.assertIn("3.7 GiB / 14.9 GiB", self.panel["stats_text"])     # memory in binary units too

    def test_disks_and_gpus_are_bars_in_binary_units_with_the_level_in_words(self):
        rows = self.panel["disk_rows"]
        self.assertEqual([(r["text"][0], r["pct"], r["level"]) for r in rows],
                         [("/data", "87.5", "warn"), ("/", "41.2", "ok"), ("/boot", "9", "ok")])       # fullest first
        self.assertEqual(rows[0]["text"][2:], ["87.5% used", "745.1 GiB / 838.2 GiB", "warning"])
        self.assertEqual(rows[2]["text"][2:], ["9.0% used", "138.2 MiB / 1.5 GiB", ""])
        self.assertEqual([css(r["fill"])["width"] for r in rows], ["87.5%", "41.2%", "9%"])
        gpu = self.panel["gpu_rows"][0]
        self.assertEqual((gpu["text"][0], gpu["text"][2], gpu["text"][3]), ("RTX-6000", "25.0% used", "953.7 MiB / 3.7 GiB"))

    def test_the_panel_of_a_machine_that_is_not_up_is_muted_and_marked_stale(self):
        stale = probe("panel-stale", "panel")["panel"]
        self.assertEqual((stale["stale"], self.panel["stale"]), ("true", None))

        def inks(p):
            return {css(p["charts"][k]["style"])["color"] for k in ("cpu", "mem")} | {css(r["fill"])["background"] for r in p["disk_rows"]}
        self.assertEqual(len(inks(stale)), 1)
        self.assertFalse(inks(stale) & inks(self.panel))

    def test_a_poll_redraws_the_charts_in_the_same_box_with_one_read_and_one_timer(self):
        p = probe("panel", "panel-poll")["panel"]
        self.assertEqual(p["before"], {"gets": 1, "armed": 1, "points": "7"})
        self.assertEqual(p["after"], {"gets": 2, "armed": 1, "points": "8", "same_box": True, "charts": 1})


class DesktopPolicyEditor(unittest.TestCase):
    """R2-01 M4 page side (spec 9.3): a connected machine's details carry the policy editor. Expanding it is the
    one expand that reads (GET agent/policy); the section shows 'differs from the default', Reset PUTs the preset,
    Save confirms then PUTs the edited policy, and Cancel PUTs nothing."""

    def test_expanding_a_connected_machine_gets_its_policy_and_shows_the_differs_note(self):
        out = probe("policy", "policy")["policy"]
        self.assertTrue(out["section"])
        self.assertIn("differs from the default", out["differs"])
        gets = [c for c in out["calls"] if c.startswith("GET ") and c.endswith("/agent/policy")]
        self.assertEqual(gets, ["GET /api/plugins/horos/machines/box-a/agent/policy"] * 2)  # expand, then the re-read after the reset

    def test_reset_puts_the_selected_preset_with_confirm_true(self):
        out = probe("policy", "policy")["policy"]
        puts = [i for i, c in enumerate(out["calls"]) if c.startswith("PUT ")]
        self.assertEqual([out["calls"][i] for i in puts], ["PUT /api/plugins/horos/machines/box-a/agent/policy"])
        self.assertEqual(json.loads(out["bodies"][puts[0]]), {"preset": "operate", "confirm": True})

    def test_save_confirms_then_puts_the_edited_policy(self):
        out = probe("policy", "policy-save")["policy"]
        self.assertTrue(out["dialog"])
        puts = [i for i, c in enumerate(out["calls"]) if c.startswith("PUT ")]
        self.assertEqual(len(puts), 1)
        body = json.loads(out["bodies"][puts[0]])
        self.assertTrue(body["confirm"])
        self.assertFalse(body["policy"]["groups"]["exec"])
        self.assertTrue(body["policy"]["groups"]["proc"])

    def test_cancel_of_the_save_confirm_puts_nothing(self):
        out = probe("policy", "policy-cancel")["policy"]
        self.assertEqual(out["puts"], 0)
        self.assertFalse(out["dialog_left"])

    def test_the_policy_section_shows_the_note_the_route_returns_and_nothing_without_one(self):
        noted = probe("policy", "policy")["policy"]
        self.assertEqual(noted["note"], noted["note_sent"])                      # the route's own text, as sent
        plain = probe("policy-dev", "policy")["policy"]                          # this answer carries no note
        self.assertEqual((plain["section"], plain["note"]), (True, None))


class DesktopMultiConsole(unittest.TestCase):
    """R2 item 6: several consoles at once; each is its own Confirm, nonce, socket, pane and Close."""

    def test_two_consoles_make_two_confirms_two_nonces_two_sockets_and_two_titled_panes(self):
        m = probe("ok", "multi")["multi"]
        two = m["after_two"]
        self.assertEqual(m["dialogs"], [True, True])
        self.assertEqual((two["nonces"], two["mints"], two["sockets"], two["panes"], two["tabs"]), (2, 2, 2, 2, 2))
        self.assertEqual(len(set(two["sessions"])), 2)
        for text, sid in zip(two["texts"], two["sessions"]):
            self.assertIn("Terminal: box-a", text)
            self.assertIn(sid[:8], text)
        self.assertFalse(two["dialog_left"])

    def test_closing_one_pane_closes_only_that_session(self):
        m = probe("ok", "multi")["multi"]
        after = m["after_close"]
        self.assertEqual((after["panes"], after["tabs"]), (1, 1))
        self.assertEqual(after["closed"], [True, False])
        self.assertEqual(after["sessions"], m["after_two"]["sessions"][1:])

    def test_a_refused_limit_is_shown_and_disables_console_until_a_pane_closes(self):
        m = probe("limit", "multi")["multi"]
        third = m["after_third"]
        self.assertEqual((third["panes"], third["sockets"]), (2, 2))
        self.assertTrue(third["button_disabled"])
        self.assertIn("limit", third["button_title"])
        self.assertIn("too many sessions", third["msg"])
        after = m["after_close"]
        self.assertFalse(after["button_disabled"])
        self.assertIsNone(after["msg"])

    def test_a_dropped_socket_retries_through_ctx_set_timeout_and_closing_its_pane_cancels_the_retry(self):
        life = probe("ok", "reconnect")["life"]
        self.assertEqual(life["retry"], [{"ms": 2000, "cancelled": False}])
        self.assertEqual(life["after_close"], [True])
        self.assertEqual((life["closed"], life["dials"]), ([True, False], 2))

    def test_paste_reaches_the_session_on_both_pages(self):
        old = subprocess.run(["node", str(PAGE_PROBE), str(OLD_JS), "ok", "paste"], capture_output=True, text=True, timeout=60)
        self.assertEqual(old.returncode, 0, old.stderr)
        for page, got in (("webapp", probe("ok", "paste")["life"]), ("dashboard", json.loads(old.stdout))):
            with self.subTest(page):
                self.assertEqual(got["plain"], {"sent": ["a\rb\r"], "prevented": True})
                self.assertEqual(got["empty"]["sent"], [])
                self.assertEqual(got["bracketed"]["sent"], ["\x1b[200~a\rb\u241b[201~c\x1b[201~"])  # the text cannot end the marking
                self.assertEqual(got["redrawn"], "$ \r\nabc")
                self.assertEqual(got["off_again"]["sent"], ["a"])
                self.assertEqual(got["ctrl_v"], {"sent": [], "prevented": False})  # left to the browser, which then fires paste
                self.assertEqual(got["ctrl_v_mac"], {"sent": ["\x16"], "prevented": True})
                self.assertEqual(got["right_click"], {"editable": "true", "edit_prevented": True})
                self.assertEqual(got["after_key"], "false")

    def test_disposing_the_plugin_closes_every_open_panes_socket(self):
        self.assertEqual(probe("ok", "dispose")["life"]["closed"], [True, True])

    def test_no_untracked_timers(self):
        src = "\n".join(l for l in PLUGIN_JS.read_text().splitlines() if not l.lstrip().startswith("//"))
        self.assertEqual(re.findall(r"(?<![.\w])(?:setTimeout|setInterval)\(", src), [])


class DesktopDock(unittest.TestCase):
    """The Console dock: consoles open in a resizable panel beside the inventory, the Confirm sits next to the
    clicked button, Pop out closes the pane and opens the machine's console route in a new tab."""

    @classmethod
    def setUpClass(cls):
        cls.d = probe("ok", "dock")["dock"]

    def test_dock_and_grip_are_hidden_with_no_console_open(self):
        b = self.d["before"]
        self.assertEqual((b["present"], b["hidden"], b["grip_hidden"], b["panes"]), (True, True, True, 0))

    def test_confirm_renders_next_to_the_clicked_button_inside_its_row_not_in_the_dock(self):
        c = self.d["confirm"]
        self.assertTrue(c["next_to_button"] and c["in_row"])
        self.assertTrue(c["scrolled"])                         # brought into view where it was asked for
        self.assertFalse(c["in_dock"])
        self.assertTrue(c["dock_hidden"])                       # nothing docks before Confirm
        self.assertEqual((c["sockets"], c["nonces"]), (0, 0))   # and nothing dials or mints before it

    def test_after_confirm_the_pane_is_in_the_visible_dock_with_a_pop_out_button(self):
        o = self.d["one"]
        self.assertTrue(o["pane_in_dock"])
        self.assertFalse(o["hidden"] or o["grip_hidden"] or o["confirm_left"])
        self.assertEqual(o["popouts"], 1)

    def test_tabs_and_split_view_work_inside_the_dock(self):
        tb = self.d["tabbed"]
        self.assertEqual((tb["tabs"], tb["shown"], tb["all_in_dock"]), (2, [False, True], True))
        self.assertEqual(self.d["after_tab"], [True, False])
        self.assertEqual((self.d["split"]["shown"], self.d["split"]["pressed"]), ([True, True], "true"))

    def test_split_view_hands_the_docks_bounded_height_down_to_equal_rows_of_panes(self):
        s = self.d["split"]["styles"]
        dock, consoles, body = css(s["dock"]), css(s["consoles"]), css(s["body"])
        self.assertIn("max-height", dock)                                      # the bound: a dock no taller than the page shows
        self.assertEqual((dock.get("display"), dock.get("flex-direction")), ("flex", "column"))
        for box in (consoles, body):                                           # which the consoles and their body fill, and shrink into
            self.assertEqual((box.get("flex"), box.get("min-height")), ("1 1 auto", "0"))
        self.assertEqual(body.get("display"), "grid")
        self.assertRegex(body.get("grid-auto-rows", ""), r"^minmax\(\d+px,1fr\)$")   # equal rows share that height
        # side by side once two terminals of the dock's minimum width fit, stacked until then
        self.assertRegex(body.get("grid-template-columns", ""), r"^repeat\(auto-fit,minmax\(min\(320px,100%\),1fr\)\)$")

    def test_split_view_shows_every_pane_and_each_output_shrinks_and_scrolls_inside_its_own(self):
        s = self.d["split"]["styles"]
        self.assertEqual((len(s["panes"]), len(s["outs"])), (2, 2))
        for pane, out in zip(s["panes"], s["outs"]):
            p, o = css(pane), css(out)
            self.assertEqual((p.get("display"), p.get("min-height")), ("flex", "0"))
            self.assertRegex(o.get("flex", ""), r"^1 1 ")
            self.assertEqual((o.get("min-height"), o.get("max-height"), o.get("overflow")), ("0", "none", "auto"))

    def test_leaving_split_view_restores_the_tabbed_layout_with_the_active_pane(self):
        u = self.d["unsplit"]
        self.assertEqual((u["shown"], u["pressed"]), (self.d["after_tab"], "false"))
        self.assertEqual(u["styles"], self.d["tab_styles"])

    def test_the_grip_resizes_by_key_and_by_drag_and_remembers_the_width_through_ctx_storage(self):
        k, d = self.d["keyed"], self.d["dragged"]
        self.assertEqual((k["w0"], k["w1"], k["stored"]), (560, 584, 584))
        self.assertEqual((d["w"], d["stored"], d["listeners_left"]), (684, 684, 0))

    def test_pop_out_closes_that_panes_socket_and_opens_the_console_route_for_that_machine(self):
        p = self.d["popped"]
        self.assertEqual(p["closed"], [True, False])
        self.assertNotIn(p["sid0"], p["panes"])
        self.assertEqual(len(p["panes"]), 1)
        self.assertEqual(p["opened"], [{"url": "/?horos_console=box-a#/", "target": "_blank", "features": "noopener"}])

    def test_the_new_tab_takes_the_machine_from_the_query_and_navigates_to_its_console_route(self):
        # a cold load drops plugin routes from the hash, so the machine rides in the query (see consoleUrl)
        out = probe("ok", "popin")
        self.assertEqual(out["navs"], ["/horos/console?machine=box-a"])
        self.assertEqual(out["replaced"], ["/?x=1"])          # the parameter is removed, others are kept
        self.assertEqual(nonce_calls(out), [])                  # taking it contacts nothing: the route asks Confirm
        self.assertEqual(out["sockets"], [])

    def test_a_load_without_the_parameter_navigates_nowhere(self):
        out = probe("ok", "load")
        self.assertEqual((out["navs"], out["replaced"]), ([], []))

    def test_closing_the_last_pane_hides_the_dock_again_and_closes_every_socket(self):
        last = self.d["last"]
        self.assertTrue(last["hidden"] and last["grip_hidden"])
        self.assertEqual(last["closed"], [True, True])

    def test_a_list_refresh_while_a_confirm_waits_keeps_it_next_to_the_rebuilt_button(self):
        r = probe("ok", "refresh")["refresh"]
        self.assertTrue(r["placed"] and r["same_box"])
        self.assertEqual((r["boxes"], r["panes"], r["sockets"], r["left"]), (1, 1, 1, False))


class DesktopConsoleRoute(unittest.TestCase):
    """The pop-out route #/horos/console?machine=<id>: Confirm first, then one full-height pane with Close.
    It applies the inline button's checks and reasons and always asks for its own nonce."""

    def test_confirm_comes_first_and_nothing_is_minted_or_dialled_before_it(self):
        b = probe("ok", "console")["consolePage"]["before"]
        self.assertTrue(b["confirm"])
        self.assertEqual((b["sockets"], b["nonces"], b["mints"], b["panes"]), (0, 0, 0, 0))
        self.assertIn("box-a", b["text"])
        self.assertFalse(b["dock"])

    def test_confirm_mints_one_ticket_and_one_new_nonce_then_dials_with_the_subprotocols_only(self):
        a = probe("ok", "console")["consolePage"]["after"]
        self.assertEqual((a["sockets"], a["nonces"], a["mints"], a["panes"]), (1, 1, 1, 1))
        self.assertEqual(json.loads(a["nonce_body"]), {"confirm": True})
        self.assertEqual(a["protocols"], [["hermes-plugin-v1", "hermes-plugin-ticket.TICKET1"]])

    def test_the_page_is_one_full_height_pane_with_close_but_no_tabs_split_or_pop_out(self):
        a = probe("ok", "console")["consolePage"]["after"]
        self.assertEqual((a["tabs"], a["split"], a["popout"]), (0, False, 0))

    def test_close_closes_the_socket_and_removes_the_pane(self):
        c = probe("ok", "console")["consolePage"]["closed"]
        self.assertEqual((c["sockets"], c["panes"]), ([True], 0))

    def test_cancel_opens_nothing(self):
        a = probe("ok", "console-cancel")["consolePage"]["after"]
        self.assertEqual((a["sockets"], a["nonces"], a["mints"], a["panes"]), (0, 0, 0, 0))

    def test_unsupported_surfaces_show_the_inline_reason_and_contact_nothing(self):
        for mode in ("no-plugin-tickets", "old-gateway", "signed-out", "probe-network"):
            with self.subTest(mode=mode):
                out = probe(mode, "console")
                b = out["consolePage"]["before"]
                inline = probe(mode, "load")["on_load"]["button_title"]
                self.assertEqual(b["msg"], "Console unavailable: " + inline)
                self.assertFalse(b["confirm"])
                self.assertEqual((b["sockets"], b["nonces"], b["mints"]), (0, 0, 0))

    def test_a_restricted_machine_has_no_console_on_the_route_either(self):
        b = probe("restricted", "console")["consolePage"]["before"]
        self.assertEqual(b["msg"], "No Console is available for box-a")
        self.assertEqual((b["confirm"], b["sockets"], b["nonces"], b["mints"]), (False, 0, 0, 0))

    def test_an_unknown_machine_shows_so_and_contacts_nothing(self):
        b = probe("unknown-machine", "console")["consolePage"]["before"]
        self.assertEqual(b["msg"], "No such machine: nope")
        self.assertEqual((b["confirm"], b["sockets"], b["nonces"], b["mints"]), (False, 0, 0, 0))

    def test_a_refused_limit_shows_the_reason_and_opens_no_socket_or_pane(self):
        a = probe("limit1", "console")["consolePage"]["after"]
        self.assertIn("Console limit reached", a["msg"])
        self.assertIn("too many sessions", a["msg"])
        self.assertEqual((a["sockets"], a["panes"]), (0, 0))


class DesktopConfirmPlacement(unittest.TestCase):
    """Every confirm box sits next to the control that opened it (no shared container below the page)."""

    def test_install_and_decommission_confirms_follow_the_edit_forms_buttons(self):
        self.assertTrue(probe("ok", "agent")["agent"]["placed"])
        self.assertTrue(probe("decom", "decom")["agent"]["placed"])

    def test_agent_panel_upgrade_and_uninstall_confirms_follow_the_agent_panel(self):
        out = probe("panel", "panel")["panel"]
        self.assertTrue(out["upPlaced"] and out["decomPlaced"])

    def test_policy_save_confirm_follows_the_policy_editor(self):
        self.assertTrue(probe("policy", "policy-save")["policy"]["placed"])

    def test_credential_rotate_confirm_follows_the_credentials_panel(self):
        self.assertTrue(probe("creds", "creds")["creds"]["rotatePlaced"])


class DesktopMessageLine(unittest.TestCase):
    """The message line sits under the toolbar. An error is brought into view: a click whose confirm has gone leaves
    nothing else on screen to say how it ended. A form that repeats the refusal ends with its own line in view. The fake
    DOM has no layout, so 'in view' is the recorded scrollIntoView call."""

    def test_an_error_is_brought_into_view_and_a_result_that_went_well_moves_nothing(self):
        self.assertTrue(probe("target-changed", "agent")["agent"]["msg_in_view"])   # a refused install
        self.assertFalse(probe("ok", "agent")["agent"]["msg_in_view"])              # an install that went through

    def test_a_form_that_repeats_a_refusal_ends_with_its_own_line_in_view(self):
        self.assertTrue(probe("parity", "bound")["bound"]["bind"]["unseen"]["line_last_in_view"])


class DesktopTeams(unittest.TestCase):
    """R2-04 T1 page side: the Teams panel. It is closed on load behind a toolbar button that carries the team count; open,
    it lists each team and adds, edits (in a row under the team) and removes (after a confirm) through GET /teams,
    PUT /teams/<name> and DELETE /teams/<name>. Hardware boards are ticked from the inventory's own boards. The probe's team
    routes keep an in-memory list, so a row read after a save is what the route stored."""

    TEAMS = "/api/plugins/horos/teams"

    @classmethod
    def setUpClass(cls):
        cls.t = probe("teams", "teams")["teams"]

    def test_the_panel_is_closed_on_load_and_its_button_carries_the_team_count(self):
        # closed, its box is not displayed: an empty box would still cost the page column one flex gap
        self.assertEqual(self.t["closed"], {"panel": False, "label": "Teams (1)", "expanded": "false", "box": "display:none"})
        self.assertEqual((self.t["loads"], self.t["open"]["sent"]), (["GET " + self.TEAMS], []))   # one read; opening sends nothing
        self.assertEqual(self.t["shut"], {"panel": False, "label": "Teams (2)", "expanded": "false", "box": "display:none"})
        self.assertTrue(self.t["credentialed"])                                 # every team request rides the cookie

    def test_opened_it_sits_between_the_toolbar_and_the_inventory_and_lists_each_team(self):
        o = self.t["open"]
        self.assertEqual((o["panel"], o["expanded"], o["box"], o["names"]), (True, "true", "", ["ops"]))
        self.assertEqual(o["order"], sorted(set(o["order"])))                   # the toolbar, then the panel, then the table
        self.assertEqual(o["headers"], ["Team", "Hardware boards", "Kanban boards", "Agent profiles", "Actions"])
        boards, kanban, profiles = o["lists"]
        self.assertEqual((boards[0], kanban, profiles), ("b", ["ops-board"], ["ops-agent"]))
        self.assertTrue(boards[1].startswith("gone") and boards[1] != "gone")   # a board no machine is on is marked in words
        self.assertTrue(o["styled"])

    def test_add_offers_the_inventorys_boards_and_puts_the_new_team(self):
        a = self.t["add"]
        self.assertTrue(a["in_panel"] and not a["in_table"])
        self.assertIsNone(a["said_before"])                                     # no refusal line until something is refused
        self.assertEqual([(x["board"], x["checked"]) for x in a["ticks"]], [("b", False), ("lab", False)])
        self.assertEqual(a["sent"], [{"call": "PUT " + self.TEAMS + "/lab-team", "body": {
            "hardware_boards": ["lab"], "kanban_boards": ["lab-board", "shared", "lab-board-2"], "profiles": []}}])   # commas and spaces both separate
        self.assertEqual((a["names"], a["bar"]["label"], a["form_left"]), (["ops", "lab-team"], "Teams (2)", False))
        self.assertEqual(a["msg"]["kind"], "ok")
        self.assertTrue(a["msg_between"])                                       # the message line is between the toolbar and the panel

    def test_add_under_a_taken_name_sends_nothing_and_keeps_the_form(self):
        k = self.t["taken"]                                                     # PUT replaces: it would overwrite that team
        self.assertEqual((k["sent"], k["msg"]["kind"], k["form_left"]), ([], "error", True))
        self.assertEqual(k["said"], k["msg"]["text"])                           # said in the form too, next to its buttons

    def test_a_refused_save_shows_the_servers_reason_and_keeps_the_form_as_typed(self):
        r = self.t["refused"]
        self.assertEqual([c["call"] for c in r["sent"]], ["PUT " + self.TEAMS + "/fresh"])
        self.assertEqual((r["msg"], r["said"]), ({"kind": "error", "text": r["detail"]}, r["detail"]))   # the message line and the form
        self.assertEqual((r["form_left"], r["name_kept"], r["names"]), (True, "fresh", ["ops", "lab-team"]))

    def test_edit_opens_in_a_row_under_its_team_prefilled_and_puts_the_replaced_lists(self):
        e = self.t["edit"]
        self.assertTrue(e["adjacent"] and e["styled"])
        self.assertEqual(e["colspan"], str(e["columns"]))
        self.assertFalse(e["name_field"])                                       # a team keeps its name
        self.assertEqual([(x["board"], x["checked"]) for x in e["ticks"]], [("b", True), ("lab", False), ("gone", True)])
        self.assertNotEqual(e["ticks"][2]["label"], "gone")                     # still offered, and marked, until it is unticked
        self.assertEqual((e["kanban"], e["profiles"]), ("ops-board", "ops-agent"))
        self.assertEqual(e["sent"], [{"call": "PUT " + self.TEAMS + "/ops", "body": {
            "hardware_boards": ["b", "lab"], "kanban_boards": ["ops-board"], "profiles": ["ops-agent", "second"]}}])
        self.assertEqual((e["lists"], e["inline_left"]), ([["b", "lab"], ["ops-board"], ["ops-agent", "second"]], False))

    def test_remove_asks_first_cancel_sends_nothing_and_confirm_deletes(self):
        r = self.t["remove"]
        self.assertTrue(r["adjacent"] and r["names_team"])
        self.assertEqual((r["role"], r["sent_before"]), ("alertdialog", 0))
        self.assertEqual(r["cancelled"], {"sent": 0, "left": False, "focus_back": True, "names": ["ops", "lab-team"]})
        self.assertEqual(r["sent"], [{"call": "DELETE " + self.TEAMS + "/ops", "body": None}])
        self.assertEqual((r["names"], r["bar"]["label"], r["msg"]["kind"]), (["lab-team"], "Teams (1)", "ok"))

    def test_a_refused_remove_is_said_in_the_confirm_which_stays(self):
        g = self.t["gone"]                                                      # the team was removed elsewhere meanwhile
        self.assertEqual((g["msg"]["kind"], g["left"]), ("error", True))
        self.assertEqual(g["said"], g["msg"]["text"])

    def test_focus_moves_into_each_form_and_returns_to_the_button_that_opened_it(self):
        t = self.t
        self.assertTrue(t["add"]["focus_on_name"] and t["add"]["focus_back"])
        self.assertEqual(t["escaped"], {"form_left": False, "focus_back": True})            # Escape closes as Cancel does
        self.assertTrue(t["edit"]["focus_on_first_tick"] and t["edit"]["focus_back"])
        self.assertTrue(t["remove"]["focus_on_cancel"] and t["remove"]["focus_back"])        # its row is gone: back to Add team

    def test_a_refresh_leaves_an_unchanged_panel_and_an_open_form_alone_then_shows_the_new_team(self):
        r = self.t["refresh"]
        self.assertTrue(r["same_panel"])
        self.assertEqual(r["kept"], {"same_form": True, "typed": "typing", "names": ["lab-team"]})
        self.assertEqual((r["names"], r["bar"]["label"]), (["lab-team", "pushed"], "Teams (2)"))

    def test_with_no_team_yet_it_shows_an_empty_state_and_no_table(self):
        o = probe("ok", "teams-open")["teams"]
        self.assertEqual((o["closed"]["label"], o["empty"], o["table"], o["th"]), ("Teams (0)", True, False, 0))
        self.assertEqual((o["add"]["disabled"], o["form_after_click"]), (False, True))

    def test_without_an_inventory_board_add_is_disabled_and_says_why(self):
        o = probe("empty", "teams-open")["teams"]
        self.assertTrue(o["add"]["disabled"] and o["add"]["title"])
        self.assertFalse(o["form_after_click"])

    def test_a_failed_read_shows_the_servers_reason_and_offers_no_add(self):
        o = probe("teams-broken", "teams-open")["teams"]
        self.assertEqual((o["closed"]["label"], o["add"], o["table"]), ("Teams", None, False))   # no count to show
        self.assertIn(o["broken"], o["error"])


class DesktopNotes(unittest.TestCase):
    """R2-04 T1 page side: machine notes. The details show them as typed, and only for a machine that has some; the edit
    form carries a Notes field after Type, which stays the first field, and a Save PATCHes notes only when they changed."""

    MACHINES = "/api/plugins/horos/machines/"

    @classmethod
    def setUpClass(cls):
        cls.n = probe("notes", "notes")["notes"]

    def patch(self, machine, text):
        return [{"call": "PATCH " + self.MACHINES + machine, "body": {"notes": text}}]

    def test_details_show_the_notes_as_typed_and_only_for_a_machine_that_has_some(self):
        d = self.n["detail"]
        self.assertEqual((d["row"], d["notes"]["text"]), (True, "rack 3\nask before a reboot"))
        self.assertEqual(css(d["notes"]["style"])["white-space"], "pre-wrap")   # line breaks are kept
        self.assertEqual(self.n["none"], {"notes": None, "row": False})

    def test_the_edit_form_has_a_prefilled_notes_field_and_type_stays_the_first_and_focused_field(self):
        f = self.n["form"]
        self.assertEqual((f["tag"], f["value"]), ("textarea", "rack 3\nask before a reboot"))
        self.assertEqual((f["first"], f["focused"]), ("horos-f-type", "horos-f-type"))

    def test_a_save_that_changes_nothing_sends_nothing(self):
        self.assertEqual(self.n["unchanged"], {"sent": [], "form_left": False})

    def test_changed_notes_are_the_only_field_patched_and_the_details_then_show_them(self):
        s, text = self.n["saved"], "new line one\nline two"
        self.assertEqual(s["sent"], self.patch("box-a", text))
        self.assertEqual((s["shown"]["notes"]["text"], s["msg"]["kind"], self.n["refilled"]), (text, "ok", text))

    def test_emptied_notes_are_patched_as_empty_and_the_row_goes(self):
        c = self.n["cleared"]
        self.assertEqual((c["sent"], c["shown"]), (self.patch("box-a", ""), {"notes": None, "row": False}))

    def test_notes_of_a_connected_machine_are_a_patch_with_no_install_or_decommission_confirm(self):
        c = self.n["connected"]
        self.assertEqual((c["sent"], c["dialog"]), (self.patch("box-c", "on a connected machine"), False))
        self.assertEqual(c["shown"]["notes"]["text"], "on a connected machine")

    def test_notes_typed_in_the_save_that_enters_connected_follow_the_install_in_one_patch(self):
        run = probe("notes", "notes-install")
        i = run["notes"]
        self.assertEqual((i["before"], i["dialog"]), ([], True))                 # nothing is sent before the install confirm
        self.assertEqual(i["sent"], [{"call": "POST " + self.MACHINES + "box-a/agent/install", "body": click(run)}]
                         + self.patch("box-a", "typed with the install"))
        self.assertEqual((i["msg"]["kind"], i["form_left"]), ("ok", False))

    def test_a_patch_refused_after_the_install_is_said_with_its_reason(self):
        i = probe("notes-refuse", "notes-install")["notes"]
        self.assertEqual([c["call"].split()[0] for c in i["sent"]], ["POST", "PATCH"])
        self.assertEqual((i["msg"]["kind"], i["form_left"]), ("error", False))
        self.assertIn(i["refusal"], i["msg"]["text"])


class DesktopAgentSsh(unittest.TestCase):
    """The edit form's Agent ssh select: Blocked or Allowed, sent only when it changed, off on a restricted machine."""

    PATCH = "PATCH /api/plugins/horos/machines/box-a"

    @classmethod
    def setUpClass(cls):
        cls.a = probe("notes", "agent-ssh")["agentSsh"]

    def test_a_machine_without_the_field_reads_blocked_in_the_details_and_the_form(self):
        self.assertEqual((self.a["detail"], self.a["open"]["value"], self.a["open"]["disabled"]), ("blocked", "blocked", False))
        self.assertIn("Use it where the helper cannot run.", self.a["open"]["why"])

    def test_it_is_sent_only_when_it_changed_and_the_details_then_show_it(self):
        self.assertEqual(self.a["unchanged"], [])
        self.assertEqual(self.a["allowed"], {"sent": [{"call": self.PATCH, "body": {"agent_ssh": "allowed"}}], "row": "allowed"})
        self.assertEqual(self.a["reopened"]["value"], "allowed")

    def test_a_restricted_machine_disables_it_and_says_why(self):
        r = probe("restricted", "agent-ssh")["agentSsh"]
        for form in (r["open"], self.a["picked_restricted"]):
            self.assertEqual((form["value"], form["disabled"]), ("blocked", True))
            self.assertIn("restricted", form["why"])
        self.assertEqual(self.a["picked_back"], self.a["open"])

    def test_a_save_that_makes_the_machine_restricted_sends_the_type_alone(self):
        self.assertEqual(self.a["to_restricted"], [{"call": self.PATCH, "body": {"type": "restricted"}}])


class DesktopAliasPicker(unittest.TestCase):
    """R2-04 P1 page side: the ssh alias picker of the Add and Edit machine forms. It offers the gateway's ssh Hosts (GET
    /ssh-hosts, read with the inventory), and a Save carries ssh_alias only when a choice was made. Edit starts on the alias
    stored on the machine even when contact never hides the Console button.
    The probe's routes keep machines and aliases in memory, so a Console button read after a save is what the route stored."""

    MACHINES = "/api/plugins/horos/machines"
    KEEP = "no change"   # the Edit picker's own first choice: it sends nothing

    @classmethod
    def setUpClass(cls):
        cls.a = probe("parity", "alias")["alias"]

    def values(self, picker):
        return [o[0] for o in picker["options"]]

    def test_the_hosts_are_read_with_the_inventory_and_opening_a_form_requests_nothing(self):
        self.assertEqual(self.a["hosts_read"], ["GET /api/plugins/horos/ssh-hosts"])
        self.assertEqual(self.a["add"]["fetches"], 0)
        self.assertTrue(self.a["credentialed"])                                 # every request rides the cookie

    def test_add_offers_no_alias_then_every_host_and_starts_on_none(self):
        o = self.a["add"]["open"]
        self.assertEqual((self.values(o), o["value"], o["state"]), (["", "box-a", "box-b", "gone-host"], "", "ready"))
        self.assertTrue(o["label"] and o["note"])                               # a labelled field with its line of help

    def test_add_sends_no_alias_until_one_is_picked(self):
        none, picked = self.a["add"]["none"], self.a["add"]["picked"]
        self.assertEqual([c["call"] for c in none["sent"]], ["POST " + self.MACHINES])
        self.assertNotIn("ssh_alias", none["sent"][0]["body"])                  # the body Add sent before P1
        self.assertEqual((picked["sent"][0]["body"]["ssh_alias"], picked["console"]), ("box-b", "box-b"))   # its Console button follows
        self.assertEqual((picked["msg"]["kind"], picked["form_left"]), ("ok", False))

    def test_edit_starts_on_the_alias_the_console_button_shows_and_an_unchanged_save_sends_nothing(self):
        e = self.a["edit"]
        self.assertEqual((e["open"]["value"], e["open"]["current"]), (self.KEEP, "box-a"))
        self.assertEqual(self.values(e["open"])[:2], [self.KEEP, ""])
        self.assertNotIn("box-a", self.values(e["open"]))                       # its own alias is that first choice, not a second entry
        self.assertIn("box-a", e["open"]["options"][0][1])                      # which names it
        self.assertEqual(e["unchanged"], {"sent": [], "form_left": False})

    def test_type_stays_the_first_and_focused_field_of_the_edit_form(self):
        self.assertEqual((self.a["edit"]["first"], self.a["edit"]["focused"]), ("horos-f-type", "horos-f-type"))

    def test_edit_patches_a_picked_alias_and_an_empty_one_to_remove_it(self):
        e, path = self.a["edit"], "PATCH " + self.MACHINES + "/box-a"
        self.assertEqual(e["changed"]["sent"], [{"call": path, "body": {"ssh_alias": "box-b"}}])
        self.assertEqual((e["changed"]["console"], e["changed"]["msg"]["kind"], e["reopened"]["current"]), ("box-b", "ok", "box-b"))
        self.assertEqual(e["removed"], {"sent": [{"call": path, "body": {"ssh_alias": ""}}], "console": None})

    def test_no_change_preserves_an_absent_alias_and_a_stored_one_with_contact_never(self):
        for picker, current in ((self.a["edit"]["hidden"], ""), (self.a["never"], "box-b")):
            self.assertEqual((picker["value"], picker["current"], self.values(picker)[:2]), (self.KEEP, current, [self.KEEP, ""]))
        self.assertEqual(self.a["edit"]["kept"], {"sent": [], "form_left": False})
        self.assertIn("box-b", self.a["never"]["options"][0][1])
        self.assertEqual(self.a["never"]["sent"], [{"call": "PATCH " + self.MACHINES + "/box-n", "body": {"ssh_alias": "box-a"}}])

    def test_a_refused_alias_shows_the_routes_own_text_and_changes_nothing(self):
        for name in ("add", "edit"):
            r = self.a[name]["refused"]
            with self.subTest(form=name):
                self.assertEqual(len(r["sent"]), 1)
                self.assertEqual(r["msg"], {"kind": "error", "text": self.a["refused"]})
                self.assertTrue(r["form_left"] and r["same"])                   # the form stays; the list is as it was
        self.assertEqual((self.a["add"]["refused"]["kept"], self.a["edit"]["refused"]["kept"]), (["box-x", "gone-host"], "gone-host"))

    def test_a_failed_call_says_so_and_changes_nothing(self):
        for name in ("add", "edit"):
            r = self.a[name]["failed"]
            with self.subTest(form=name):
                self.assertEqual((r["sent"], r["msg"]["kind"]), (1, "error"))
                self.assertTrue(r["msg"]["text"] and r["form_left"] and r["same"])
        self.assertEqual((self.a["add"]["failed"]["kept"], self.a["edit"]["failed"]["kept"]), (["box-x", "box-b"], "box-b"))

    def test_a_list_read_while_the_form_is_open_refills_the_picker_in_place(self):
        r = self.a["add"]["refilled"]
        self.assertTrue(r["same_form"])
        self.assertEqual(r["kept"], ["box-x", "box-b"])                         # what was typed and picked stays
        self.assertEqual(r["options"], ["", "box-a", "box-b", "gone-host", "box-c"])

    def test_without_the_hosts_route_the_picker_says_so_and_keeps_its_own_choices(self):
        o = probe("parity-nolists", "alias-open")["alias"]
        self.assertEqual((self.values(o["add"]), o["add"]["state"]), ([""], "error"))
        self.assertEqual((self.values(o["edit"]), o["edit"]["value"], o["edit"]["state"]), ([self.KEEP, ""], self.KEEP, "error"))
        self.assertEqual(o["fetches"], 0)

    def test_with_no_host_in_the_ssh_config_the_picker_says_so(self):
        o = probe("parity-empty", "alias-open")["alias"]
        self.assertEqual((self.values(o["add"]), o["add"]["state"], o["edit"]["state"]), ([""], "empty", "empty"))

    def test_an_alias_picked_in_the_save_that_enters_connected_is_written_before_the_install_is_asked(self):
        run, path = probe("parity", "alias-install"), self.MACHINES + "/box-a"
        i = run["alias"]
        self.assertEqual(i["before"], [{"call": "PATCH " + path, "body": {"ssh_alias": "box-b"}}])   # the confirm shows where it leads
        self.assertIn("box-b", i["confirm_text"])                               # which names the alias the install will use
        self.assertIn(run["status_reads"][0]["address"], i["confirm_text"])     # and the address that alias resolves to
        self.assertEqual(i["sent"], [{"call": "POST " + path + "/agent/install", "body": click(run)},
                                     {"call": "PATCH " + path, "body": {"notes": "typed with the install"}}])
        self.assertEqual((i["msg"]["kind"], i["form_left"]), ("ok", False))

    def test_a_refused_alias_stops_the_install_before_it_is_asked(self):
        i = probe("parity", "alias-install-refused")["alias"]
        self.assertEqual([c["call"].split()[0] for c in i["before"]], ["PATCH"])
        self.assertEqual((i["confirm_text"], i["sent"]), (None, []))            # no confirm, no install, and no later PATCH
        self.assertEqual((i["msg"]["kind"], i["form_left"]), ("error", True))
        self.assertIn(i["refused"], i["msg"]["text"])

    def test_cancelling_the_install_keeps_the_alias_that_was_written_and_reports_it(self):
        i = probe("parity", "alias-install-cancel")["alias"]
        self.assertEqual((i["sent"], i["form_left"]), ([], True))               # no install, and no later PATCH
        self.assertEqual((i["console"], i["msg"]["kind"]), ("box-b", "info"))   # the list shows the stored alias; a line says so,
        self.assertTrue(i["msg_in_view"])                                       # where it is seen: something was saved


class DesktopCredentialForms(unittest.TestCase):
    """R2-04 P1 page side: credential add, adopt and edit, what hw cred add / adopt / edit do. Their buttons sit in the
    details' row of buttons and each form opens under that row; every field is a name, a date or a number, never a value.
    A save goes to the machine's credential routes and the Credentials panel then shows what the route stored (the probe
    keeps the rows in memory)."""

    CREDS = "/api/plugins/horos/machines/box-a/credentials"
    ON = {"disabled": False, "title": ""}

    @classmethod
    def setUpClass(cls):
        cls.c = probe("parity", "cred-forms")["credForms"]

    def test_the_three_buttons_sit_with_the_machines_other_actions_and_a_credential_row_gains_none(self):
        b = self.c["bar"]
        self.assertEqual(b["buttons"][-4:], ["horos-cred-add", "horos-cred-adopt", "horos-cred-edit", "horos-retire"])
        self.assertEqual((b["add"], b["adopt"], b["edit"]), (self.ON, self.ON, self.ON))
        self.assertEqual(b["row_buttons"], ["horos-cred-plan", "horos-cred-rotate", "horos-cred-retire"])   # the table keeps its width

    def test_a_machine_with_no_vault_ref_and_no_credential_is_offered_add_only(self):
        bare = self.c["bare"]
        self.assertEqual((bare["add"], bare["adopt"], bare["edit"]), (self.ON, None, None))
        self.assertEqual((bare["none"], bare["panel"]), (True, False))          # its details keep their one-line Credentials row

    def test_a_frozen_machine_has_all_three_disabled_with_the_reason(self):
        for name in ("add", "adopt", "edit"):
            self.assertTrue(self.c["frozen"][name]["disabled"] and self.c["frozen"][name]["title"], name)

    def test_no_field_of_any_form_takes_a_value(self):
        self.assertEqual(set(self.c["types"]), {"text", "date", "number", "select"})   # names, dates and numbers only

    def test_add_opens_under_the_buttons_with_its_fields_and_requests_nothing(self):
        a = self.c["add"]
        self.assertEqual([f[0] for f in a["fields"]], ["id", "kind", "ref", "purpose", "login", "also", "expires", "interval", "warn"])
        self.assertTrue(a["placed"])
        self.assertEqual((a["focus"], a["fetches"], a["said_before"]), ("horos-cred-f-id", 0, None))

    def test_add_without_an_id_or_a_ref_sends_nothing(self):
        e = self.c["add"]["empty"]
        self.assertEqual((e["sent"], e["msg"]["kind"], e["form_left"]), ([], "error", True))
        self.assertEqual(e["said"], e["msg"]["text"])                           # said in the form too, next to its buttons

    def test_add_posts_the_typed_fields_and_the_panel_then_shows_the_row(self):
        s = self.c["add"]["saved"]
        self.assertEqual(s["sent"], [{"call": "POST " + self.CREDS, "body": {
            "id": "deploy", "kind": "ssh-key", "vault_ref": "deploy-ref", "purpose": "ci deploys", "login_user": "deploy",
            "also_on": ["box-n", "box-f"], "expires": "2027-03-01", "interval_days": 90, "warn_days": 14}}])
        self.assertEqual(s["rows"][-1], ["deploy", "ssh-key", "ci deploys", "deploy-ref", "2027-03-01"])
        self.assertEqual((s["msg"]["kind"], s["form_left"], s["focus_back"]), ("ok", False, True))

    def test_a_field_left_empty_is_left_out_of_the_body(self):
        self.assertEqual(self.c["add"]["dup"]["sent"][0]["body"], {"id": "login-key", "kind": "ssh-key", "vault_ref": "deploy-ref"})

    def test_a_refused_add_shows_the_routes_own_text_and_changes_nothing(self):
        for name in ("dup", "days"):                                            # days: a sentence with underscores, shown as sent
            r = self.c["add"][name]
            with self.subTest(refusal=name):
                self.assertEqual(r["msg"], {"kind": "error", "text": self.c["refused"][name]})
                self.assertEqual(r["said"], r["msg"]["text"])
                self.assertTrue(r["form_left"] and r["same"])                   # the form stays; the rows are as they were
        self.assertEqual(self.c["add"]["dup"]["kept"], ["login-key", "deploy-ref"])

    def test_a_bare_token_refusal_still_has_its_underscores_spaced(self):
        self.assertEqual(probe("creds", "creds")["creds"]["msg"], "not implemented")   # the apply route's not_implemented

    def test_a_failed_add_says_so_and_changes_nothing(self):
        r = self.c["add"]["failed"]
        self.assertEqual((r["sent"], r["msg"]["kind"], r["kept"]), (1, "error", ["deploy", "deploy-ref"]))
        self.assertTrue(r["said"] and r["form_left"] and r["same"])

    def test_adopt_offers_the_machines_vault_refs_and_posts_the_picked_one(self):
        a = self.c["adopt"]
        self.assertEqual([f[0] for f in a["fields"]], ["name", "kind", "id"])
        self.assertEqual(([o[0] for o in a["options"]], a["focus"], a["placed"]), (["login-key", "deploy-token"], "horos-cred-f-name", True))
        self.assertEqual(a["saved"]["sent"], [{"call": "POST " + self.CREDS + "/adopt", "body": {"name": "deploy-token", "kind": "token", "id": "ci"}}])
        self.assertEqual(a["saved"]["rows"][-1][:4], ["ci", "token", "\u2014", "deploy-token"])
        self.assertEqual((a["saved"]["msg"]["kind"], a["saved"]["form_left"], a["saved"]["focus_back"]), ("ok", False, True))

    def test_a_refused_adopt_shows_the_routes_own_text_and_changes_nothing(self):
        r, text = self.c["adopt"]["dup"], self.c["refused"]["dup"]
        self.assertEqual(r["sent"], [{"call": "POST " + self.CREDS + "/adopt", "body": {"name": "login-key", "kind": "ssh-key"}}])   # no id typed: none sent
        self.assertEqual((r["msg"], r["said"]), ({"kind": "error", "text": text}, text))
        self.assertTrue(r["form_left"] and r["same"])

    def test_edit_picks_one_of_the_machines_credentials_and_starts_from_its_values(self):
        e = self.c["edit"]
        self.assertEqual([f[0] for f in e["fields"]], ["cred", "ref", "purpose", "expires", "interval", "warn"])
        self.assertEqual((e["options"], e["focus"], e["placed"]), (["login-key", "deploy", "ci"], "horos-cred-f-cred", True))
        self.assertEqual(e["values"], {"cred": "login-key", "ref": "login-key", "purpose": "gateway login", "expires": "", "interval": ""})
        self.assertEqual(e["switched"], {"cred": "deploy", "ref": "deploy-ref", "purpose": "ci deploys", "expires": "2027-03-01", "interval": "90", "warn": "14"})
        self.assertEqual(e["scheduled"], [])

    def test_an_edit_that_changes_nothing_sends_nothing(self):
        self.assertEqual(self.c["edit"]["unchanged"], {"sent": [], "form_left": False, "focus_back": True})

    def test_edit_puts_only_the_changed_fields_to_the_picked_credential(self):
        e = self.c["edit"]
        self.assertEqual(e["saved"]["sent"], [{"call": "PUT " + self.CREDS + "/login-key", "body": {
            "vault_ref": "login-key-2", "purpose": "gateway login, rotated quarterly", "interval_days": 90}}])
        self.assertEqual(e["saved"]["rows"][0][:4], ["login-key", "ssh-key", "gateway login, rotated quarterly", "login-key-2"])
        self.assertEqual((e["saved"]["msg"]["kind"], e["saved"]["form_left"], e["saved"]["focus_back"]), ("ok", False, True))
        self.assertEqual(e["other"]["sent"], [{"call": "PUT " + self.CREDS + "/ci", "body": {"expires": "2028-01-01"}}])
        self.assertEqual(e["other"]["rows"][2][4], "2028-01-01")

    def test_a_refused_edit_shows_the_routes_own_text_and_changes_nothing(self):
        r, text = self.c["edit"]["refused"], self.c["refused"]["ref"]
        self.assertEqual(r["sent"], [{"call": "PUT " + self.CREDS + "/login-key", "body": {"vault_ref": ""}}])
        self.assertEqual((r["msg"], r["said"]), ({"kind": "error", "text": text}, text))
        self.assertTrue(r["form_left"] and r["same"])

    def test_a_refresh_leaves_an_open_form_what_is_typed_in_it_and_its_focus(self):
        self.assertEqual(self.c["refreshed"], {"same_form": True, "typed": "typing", "focused": True, "placed": True})

    def test_escape_closes_the_form_and_not_the_row(self):
        self.assertEqual(self.c["escaped"], {"form_left": False, "detail_left": True, "focus_back": True})

    def test_a_form_goes_with_its_row(self):
        # the row closed and opened again; another row opened over it; then its own row again
        self.assertEqual((self.c["reopened"], self.c["moved"], self.c["returned"]), (False, False, False))
        self.assertEqual(self.c["after_edit"], {"form": False, "detail": True})   # the machine's edit form took the row and saved

    def test_every_request_rides_the_cookie(self):
        self.assertTrue(self.c["credentialed"])


class DesktopBoundAgents(unittest.TestCase):
    """R2-04 P1 page side: bound agents, the Hermes profiles whose terminal runs on a machine through the horos backend.
    A machine that has some lists them in a Bound agents row, each with Unbind (a confirm first); every machine has Bind,
    a checklist of every profile GET /bindings lists (several bind in one save) plus typed names for the route to check. The probe's routes
    keep the profiles in memory, so the row read after a save is what the route stored."""

    BIND = "/api/plugins/horos/machines/box-a/bindings/"

    @classmethod
    def setUpClass(cls):
        cls.b = probe("parity", "bound")["bound"]

    def test_the_profiles_are_read_with_the_inventory_and_opening_the_row_or_the_picker_requests_nothing(self):
        self.assertEqual(self.b["bindings_read"], ["GET /api/plugins/horos/bindings"])
        self.assertEqual((self.b["line"]["fetches"], self.b["bind"]["fetches"]), (0, 0))
        self.assertTrue(self.b["credentialed"])

    def test_a_machine_with_bound_agents_lists_them_after_console_each_with_its_unbind(self):
        line = self.b["line"]
        self.assertEqual((line["before"], line["agents"], len(line["unbind"])), ("Console", ["default"], 1))
        self.assertIn("default", line["unbind"][0])                             # the button names the profile it unbinds

    def test_a_machine_with_none_has_no_row_and_still_has_bind_frozen_or_not(self):
        n = self.b["none"]                                                      # box-f is frozen: a bind changes Hermes' config, not the inventory
        self.assertEqual((n["line"], n["bind"]), (False, False))
        self.assertNotIn("Bound agents", n["dts"])                              # its details are as short as before

    def test_bind_lists_every_profile_with_those_bound_here_ticked_and_fixed(self):
        o = self.b["bind"]["open"]
        self.assertEqual([t[:3] for t in o["ticks"]], [["default", True, True], ["coder", False, False],
                                                       ["reviewer", False, False], ["sandbox", False, False]])
        labels = {t[0]: t[3] for t in o["ticks"]}
        self.assertIn("bound here", labels["default"])                          # still listed: the picker never empties
        self.assertEqual(labels["coder"], "coder")                              # unbound and no terminal backend: nothing to say
        self.assertIn("box-n", labels["reviewer"])                              # bound to another machine: a bind moves it
        self.assertIn("docker", labels["sandbox"])                              # its own terminal backend would be replaced
        self.assertEqual((o["list"], o["name"], o["state"], o["focus"]), (True, True, "ready", "horos-bind-check"))
        self.assertTrue(self.b["bind"]["placed"])

    def test_bind_with_nothing_ticked_or_typed_sends_nothing(self):
        e = self.b["bind"]["empty"]
        self.assertEqual((e["sent"], e["msg"]["kind"], e["left"]), ([], "error", True))
        self.assertEqual(e["said"], e["msg"]["text"])

    def test_a_typed_name_is_sent_and_a_refused_one_shows_the_routes_own_text(self):
        r, text = self.b["bind"]["refused"], self.b["refused"]["profile"]
        self.assertEqual(r["sent"], [{"call": "PUT " + self.BIND + "nope", "body": None}])
        self.assertIn(text, r["msg"]["text"])
        self.assertEqual((r["msg"]["kind"], r["said"], r["left"], r["kept"], r["same"]), ("error", r["msg"]["text"], True, "nope", True))

    def test_a_bind_refused_for_a_profile_that_cannot_see_the_machine_shows_the_routes_own_text(self):
        r, text = self.b["bind"]["unseen"], self.b["refused"]["unseen"]
        self.assertEqual(r["sent"], [{"call": "PUT " + self.BIND + "outsider", "body": None}])
        self.assertIn(text, r["msg"]["text"])                                   # as sent: the setting it names keeps its underscore
        self.assertEqual((r["msg"]["kind"], r["said"], r["left"], r["same"]), ("error", r["msg"]["text"], True, True))

    def test_a_failed_bind_says_so_and_keeps_the_ticks(self):
        r = self.b["bind"]["failed"]
        self.assertEqual((r["sent"], r["msg"]["kind"], r["kept"]), (1, "error", ["coder"]))
        self.assertTrue(r["said"] and r["left"] and r["same"])

    def test_several_ticked_profiles_bind_in_one_save(self):
        s = self.b["bind"]["saved"]
        self.assertEqual(s["sent"], [{"call": "PUT " + self.BIND + "coder", "body": None},
                                     {"call": "PUT " + self.BIND + "reviewer", "body": None}])
        self.assertEqual((s["agents"], s["msg"]["kind"], s["left"], s["focus_back"]), (["default", "coder", "reviewer"], "ok", False, True))
        self.assertEqual([t[0] for t in self.b["bind"]["again"]["ticks"] if t[2]], ["default", "coder", "reviewer"])   # now fixed

    def test_a_refusal_midway_keeps_what_bound_and_says_both(self):
        p = self.b["bind"]["partial"]
        self.assertEqual(p["sent"], [{"call": "PUT " + self.BIND + "sandbox", "body": None}, {"call": "PUT " + self.BIND + "nope", "body": None}])
        self.assertIn("sandbox", p["agents"])
        self.assertTrue(p["msg"]["text"].startswith("Bound sandbox; nope:") and p["left"])

    def test_a_list_read_while_the_picker_is_open_refills_it_in_place_and_keeps_the_ticks(self):
        self.assertEqual(self.b["bind"]["refilled"], {"same_form": True, "ticked": ["fresh"], "placed": True,
                                                      "names": ["default", "coder", "reviewer", "sandbox", "fresh"]})

    def test_escape_closes_the_picker_and_not_the_row(self):
        self.assertEqual(self.b["bind"]["escaped"], {"left": False, "detail_left": True, "focus_back": True})

    def test_unbind_asks_first_and_cancel_sends_nothing(self):
        u = self.b["unbind"]
        self.assertEqual((u["role"], u["sent_before"], u["placed"], u["focus_on_cancel"]), ("alertdialog", 0, True, True))
        self.assertTrue("default" in u["text"] and "box-a" in u["text"])       # it names the profile and the machine
        self.assertEqual(u["cancelled"], {"sent": 0, "left": False, "agents": ["default", "coder", "reviewer", "sandbox"], "focus_back": True})

    def test_a_refused_unbind_shows_the_routes_own_text_in_the_confirm_which_stays(self):
        r, text = self.b["unbind"]["refused"], self.b["refused"]["unbound"]     # unbound elsewhere meanwhile
        self.assertEqual(r["sent"], [{"call": "DELETE " + self.BIND + "default", "body": None}])
        self.assertEqual((r["msg"], r["said"]), ({"kind": "error", "text": text}, text))
        self.assertTrue(r["left"] and r["same"])

    def test_a_failed_unbind_says_so_and_changes_nothing(self):
        r = self.b["unbind"]["failed"]
        self.assertEqual(r["msg"]["kind"], "error")
        self.assertTrue(r["said"] and r["left"] and r["same"])

    def test_a_confirmed_unbind_deletes_the_binding_and_the_row_goes_with_its_last_agent(self):
        s = self.b["unbind"]["saved"]
        self.assertEqual(s["sent"], [{"call": "DELETE " + self.BIND + "sandbox", "body": None}])
        self.assertEqual((s["agents"], s["msg"]["kind"], s["left"], s["focus_back"]), ([], "ok", False, True))
        self.assertNotIn("Bound agents", s["dts"])

    def test_without_a_profile_to_pick_bind_takes_a_typed_name_and_says_why(self):
        for mode, state in (("parity-nolists", "error"), ("parity-empty", "none")):
            with self.subTest(mode=mode):
                o = probe(mode, "bound-open")["bound"]
                self.assertEqual((o["ticks"], o["list"], o["name"], o["state"]), ([], False, True, state))
                self.assertTrue(o["note"])
                self.assertEqual((o["focus"], o["fetches"]), ("horos-bind-name", 0))


@unittest.skipUnless(STOCK.is_dir(), "stock tree not present")
class StockSurfacePolicy(unittest.TestCase):
    """The probe contract rests on the stock v1.0.3 policy table: assert it, so a change fails here."""

    def test_webapp_serves_plugins_and_plugin_tickets_dashboard_does_not(self):
        sys.path.insert(0, str(STOCK))
        try:
            from hermes_cli.web_server_surface import POLICIES
        finally:
            sys.path.remove(str(STOCK))
        self.assertTrue(POLICIES["webapp"].desktop_plugins and POLICIES["webapp"].gateway_ticket)
        self.assertFalse(POLICIES["dashboard"].desktop_plugins or POLICIES["dashboard"].gateway_ticket)


@unittest.skipUnless((STOCK / "apps/desktop/dist-webapp/assets").is_dir(), "stock webapp bundle not present")
class StockBundleTokens(unittest.TestCase):
    """t_9d10968a F1: a ``var(--x)`` the stock bundle never defines silently drops the declaration
    (dark text on a blue button, no table borders in light theme). Every token must be defined by the
    bundle, or carry a first fallback that is."""

    def test_every_theme_variable_the_page_uses_is_defined_by_the_stock_webapp(self):
        css = "\n".join(f.read_text(errors="replace") for f in (STOCK / "apps/desktop/dist-webapp/assets").glob("*.css"))
        defined = set(re.findall(r"(--[a-z0-9-]+)\s*:", css))
        src = "\n".join(l for l in PLUGIN_JS.read_text().splitlines() if not l.lstrip().startswith("//"))
        used = re.findall(r"var\((--[a-z0-9-]+)(?:\s*,\s*(var\(--[a-z0-9-]+|[^)]*))?", src)
        self.assertTrue(used)
        bad = []
        for name, fb in used:
            first_fb = fb[4:] if fb.startswith("var(") else None
            if name not in defined and not (first_fb and first_fb in defined):
                bad.append(name)
        self.assertEqual(sorted(set(bad)), [])


if __name__ == "__main__":
    unittest.main()
