"""Puts a policy saved before a test in force again: policy_back.py <machine> <policy.json>. Run by helper.sh."""
import json
import logging
import sys

sys.path.insert(0, "/opt/data/plugins")
logging.disable(logging.CRITICAL)
from horos import agent_lifecycle as lc, cli  # noqa: E402
from horos.store import Inventory, default_path  # noqa: E402

box, saved = sys.argv[1:3]
r = cli.agent_policy_set(Inventory(default_path()), box, lc.make_env({"user_id": "op", "provider": "test"}), policy=json.load(open(saved)))
print(box, "original policy pushed:", r["pushed"], r["preset"], r.get("error", ""))
