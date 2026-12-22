"""Browser harness: the gated fixture dashboard + the SHIPPED dashboard/dist/index.js, served on 127.0.0.1 only.

  python3 serve.py <workdir> <test-home> [port] [--no-plugin-tickets]

<test-home> comes from tests/fixtures/sshd/run.sh (HOROS_TEST_HOME). The only ssh target is the
synthetic sshd fixture container (name/port from that run's env.sh). The real ssh is spawned
(`-F config.live`: see the C14 note).
GET /login/<user> sets the fixture session cookie; GET /harness loads the shipped bundle with a stub
__HERMES_PLUGIN_SDK__ / __HERMES_PLUGINS__ (a minimal React: createElement builds DOM, useRef/useEffect)
and mounts the registered HorosPage. The page script is NOT re-implemented here: every click goes
through the shipped HorosPage, its ticket mint and its socket dial.
--no-plugin-tickets makes /api/webapp/socket-ticket answer 404 (a surface without plugin tickets).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import uvicorn  # noqa: E402
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse  # noqa: E402

import gated_app  # noqa: E402
from horos import console as con  # noqa: E402
from horos.store import Inventory  # noqa: E402

# Stub of the host the page expects. Deliberately has NO buildWsUrl that works: the shipped page must not need it.
PAGE = """<!doctype html><meta charset=utf-8><title>Horos console harness (shipped page)</title>
<link rel=stylesheet href=/dist/style.css>
<div id=root></div>
<script>
(function () {
  var pending = [], registry = {};
  function h(tag, props) {
    var kids = Array.prototype.slice.call(arguments, 2);
    var e = document.createElement(tag);
    Object.keys(props || {}).forEach(function (k) {
      if (k === "ref") props.ref.current = e;
      else if (k === "className") e.className = props[k];
      else e.setAttribute(k, props[k]);
    });
    kids.forEach(function (c) { e.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return e;
  }
  window.__HERMES_PLUGIN_SDK__ = {
    React: { createElement: h },
    hooks: { useRef: function () { return { current: null }; }, useEffect: function (fn) { pending.push(fn); } },
    buildWsUrl: function () { return Promise.reject(new Error("stub SDK: buildWsUrl must not be used")); },
    fetchJSON: function (u, o) { return fetch(u, o).then(function (r) { return r.json(); }); }
  };
  window.__HERMES_PLUGINS__ = { register: function (name, C) { registry[name] = C; } };
  window.__mountPlugin = function (name) {
    document.getElementById("root").appendChild(registry[name]());
    pending.splice(0).forEach(function (f) { f(); });
  };
})();
</script>
<script src=/dist/index.js></script>
<script>__mountPlugin("horos");</script>"""


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    plugin_tickets = "--no-plugin-tickets" not in sys.argv
    work, home = Path(args[0]), Path(args[1])
    port = int(args[2]) if len(args) > 2 else 8765
    work.mkdir(parents=True, exist_ok=True)
    api = gated_app.load_plugin_api()
    rt = api.reset_runtime()
    rt.inventory_path, rt.data_dir, rt.home = work / "inventory.yaml", work / "data", home
    live_cfg = home / ".ssh" / "config.live"

    def spawner(argv, env, cols=80, rows=24):
        test_argv = [argv[0], "-F", str(live_cfg), "-o", "BatchMode=yes"] + argv[1:]
        docker_env = {k: v for k, v in os.environ.items() if k.startswith("DOCKER_")}
        return con.default_spawner(test_argv, {**env, **docker_env})
    rt.spawner = spawner

    inv = Inventory(rt.inventory_path)
    if not inv.path.exists():
        inv.add("sshd-fixture", "example-board", "ssh", contact="on-request",
                console={"kinds": ["ssh"], "ssh_alias": "dev-horos-sshd"})
        inv.add("example-never", "example-board", "ssh", console={"kinds": ["ssh"], "ssh_alias": "dev-horos-sshd"})
        inv.add("example-web", "example-board", "none", contact="on-request",
                console={"kinds": ["url"], "url": "https://console.example.invalid/"})
        inv.add("example-frozen", "example-board", "ssh", contact="on-request", console={"kinds": ["ssh"], "ssh_alias": "dev-horos-sshd"})
        inv.set_lock("example-frozen", "frozen")
    asgi, app, _tickets = gated_app.make_app(api, gated=True, plugin_tickets=plugin_tickets)

    # static + login routes sit in front of the gate (they are fixtures, not part of the plugin)
    from starlette.applications import Starlette
    from starlette.routing import Mount, Route

    dist = gated_app.PLUGIN_DIR / "dashboard" / "dist"

    async def login(request):
        r = RedirectResponse("/harness")
        r.set_cookie(gated_app.COOKIE, f"tok-{request.path_params['user']}", httponly=True, samesite="strict")
        return r

    async def harness(request):
        return HTMLResponse(PAGE)

    async def static(request):
        return FileResponse(dist / request.path_params["name"])

    front = Starlette(routes=[Route("/login/{user}", login), Route("/harness", harness),
                              Route("/dist/{name}", static), Mount("/", app=asgi)])
    uvicorn.run(front, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
