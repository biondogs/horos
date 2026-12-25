"""Bring up a human QC environment from the Horos e2e harness: `python3 -m e2e.qc_up` from the repo root.

Real Hermes container with this checkout's plugin, a disposable Vaultwarden with the real bw CLI, machine qc-box registered
with one throwaway credential (key K1, marker-tagged on the remote) and the agent installed, so contact=connected.
Nothing is torn down here. HOROS_QC_DIR names a lasting dir for qc-access.json (0600) and report/; TMPDIR must be a
lasting dir too: the staged plugin there is the container's bind-mount source.
"""
import json
import os
import types
from pathlib import Path

from e2e import checks_credentials as cc
from e2e.lib import USERNAME, HermesContainer, docker

QC = Path(os.environ["HOROS_QC_DIR"])
cc.MACHINE = "qc-box"  # the suite's machine name, read at call time by its steps


def main():
    rid = os.urandom(3).hex()
    c = HermesContainer("horos-qc-" + rid).start()
    if c.enable_via != "cli":
        raise SystemExit("hermes plugins enable horos refused: %s" % c.enable_error)
    report = QC / "report"
    report.mkdir(exist_ok=True)
    s = cc.Suite(types.SimpleNamespace(container=c, report=types.SimpleNamespace(dir=report)))
    s.rid = rid
    state = {"rid": rid, "container": c.name, "port": c.port, "vault": s.vault.name, "vault_net": s.vault.net,
             "remote_backup": None, "steps": {}}
    access = QC / "qc-access.json"
    for name, fn in (("snapshot", s.ce1), ("throwaway key K1", s.ce2), ("vault", s.vault_up),
                     ("register qc-box + credential", s.ce3), ("agent install", s.agent_install)):
        state["steps"][name] = str(fn())
        state["remote_backup"] = getattr(s.safe, "backup", None)
        print("OK", name, flush=True)
        write(access, c, s, state)
    vport = docker("port", s.vault.name, "443").stdout.split()[0].rsplit(":", 1)[1]
    state["vault_web"] = "https://127.0.0.1:%s" % vport
    write(access, c, s, state)
    print("QC_READY", c.base, flush=True)


def write(path, c, s, state):
    live = s.vault.live
    body = {**state, "hermes_url": c.base, "hermes_username": USERNAME, "hermes_password": c.password,
            "page": c.base + "/#/horos", "vault_email": live.EMAIL, "vault_password": live.PASSWORD,
            "credential": {"machine": cc.MACHINE, "id": cc.CID, "vault_ref": s.ref}}
    path.write_text(json.dumps(body, indent=2))
    path.chmod(0o600)


if __name__ == "__main__":
    main()
