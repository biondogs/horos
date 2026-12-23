# Draft issue for NousResearch/hermes-agent (not filed)

**Title:** Plugin API: export `FileFetchError` for terminal-environment providers, and a public "does this request carry a sign-in cookie" helper for dashboard plugin routes

**Body:**

I maintain Horos, a hardware-inventory plugin heading for the catalog. `hermes plugins validate` passes but warns
(catalog rule 9) on two private imports. Neither has a public equivalent I can find in
`hermes_cli/data/plugin_api.json`, so per the rule I'm asking for the seams instead of shipping the imports.

1. **`tools.environments.base.FileFetchError`.** Horos registers a terminal environment provider
   (`ctx.register_terminal_environment_provider`). Its environment implements `fetch_file(remote_path, local_dest, *,
   max_bytes)` (listed as an optional method in `agent/terminal_env_provider.py`), and the caller expects a refusal or an
   over-size file to raise `FileFetchError`. `tools.environments:BaseEnvironment` is public, but the exception it pairs
   with is not. Ask: re-export `FileFetchError` from `tools.environments` (or `agent.terminal_env_provider`) and add it
   to `plugin_api.json`.

2. **The Webapp's per-gateway cookie suffix (`hermes_cli.webapp_sign_in.cookie_gateway`).** Horos's dashboard routes
   for operator actions (console, agent install, bind) accept only a signed-in browser session, never a bearer token.
   To tell the two apart they call `hermes_cli.dashboard_auth.cookies.read_session_cookies(request, gateway)`, which
   needs the suffix the Webapp gives its cookies (`hermes_session_at_<suffix>`); only the private `cookie_gateway`
   computes it. Ask: a public helper such as `hermes_cli.dashboard_auth.has_session_cookie(request) -> bool` (or export
   `cookie_gateway`), so a plugin route can require the cookie leg without knowing the naming scheme.

Happy to send a PR for either if you say which shape you want.
