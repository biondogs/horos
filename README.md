# Horos

![Horos](docs/media/banner.jpg)

Horos is a Hermes plugin for machine inventory, health checks and operator consoles.
See the [plugin guide](horos/README.md) and [installation instructions](horos/install/INSTALL.md).

The catalog installs only `horos/` (`subdir: horos`). It contains the Python package,
both UI surfaces, the skill, examples and operator files. `tests/` holds the unittest suite
and fixtures, `e2e/` the [Hermes Docker harness](e2e/README.md), and `agentd/` the optional
Rust daemon sources. Developer notes and upstream patches live in `docs/` and `upstream/`.

## Development

Run from the repository root. The short temporary path leaves room for the SSH agent socket.
The last command runs smoke and parity locally without remote credentials.

```sh
TMPDIR=$(mktemp -d /tmp/horos.XXXXXX) python3 -m unittest discover -s tests -t .
hermes plugins validate ./horos --install-deps
env -u HOROS_E2E_REMOTE -u HOROS_E2E_KEY -u HOROS_E2E_AGENTD_BIN python3 -m e2e.run --suite smoke,parity
```

Run `cargo test` from `agentd/` for the daemon.
