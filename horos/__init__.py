"""Horos — hardware inventory plugin.

Declares the hw_* tools, the ``hw`` CLI, the ssh guard, the terminal backend and the skill with hermes_sdk. Config lives
under plugins.entries.horos.settings. A machine is contacted only as its per-entity ``contact`` policy allows (default
never), and no credential is stored.
"""

from __future__ import annotations

import logging
from pathlib import Path

import yaml
from hermes_sdk import Plugin
from hermes_sdk.services import Services, SetupContext

from . import agent_tools, host, sdk_cli, sdk_guard, sdk_tools, ssh_guard, terminal_backend
from . import console as console_mod
from . import health as health_mod
from .cli import (agent_jobs, agent_log_tail, agent_policy_set, agent_policy_view,  # noqa: F401 - the dashboard page calls these
                  agent_ssh_audit, agent_ssh_set, job_label)
from .settings import (_CFG, LegacyConfigError, _bound_machine, _health, _inv, _state, _terminal_binding,  # noqa: F401
                       check_legacy_config, configure, console_limits)
from .store import PLUGIN_ID, data_dir
from .tools import HANDLERS, SCHEMAS, hw_list, hw_report, hw_retire  # noqa: F401

logger = logging.getLogger(__name__)

SKILL = "skills/horos/SKILL.md"


def _skill_description() -> str:
    """The SKILL.md frontmatter's description: Hermes lists a plugin skill with exactly what it is given."""
    head = (Path(__file__).parent / SKILL).read_text(encoding="utf-8").split("\n---", 1)[0]
    return yaml.safe_load(head.removeprefix("---"))["description"]


plugin = Plugin()
plugin.include(sdk_tools.group)
plugin.include(sdk_cli.group)
plugin.include(sdk_guard.group)  # Hermes' own terminal and code tools may not ssh to an inventory machine
plugin.skill(PLUGIN_ID, SKILL, _skill_description())  # skill_view("horos:horos")


def _terminal(services: Services):
    """terminal.backend: horos lands this profile on its terminal_machine."""
    return terminal_backend.provider(lambda: _bound_machine(host.setting))


plugin.provider(_terminal)


@plugin.setup
def activate(ctx: SetupContext) -> None:
    # Never unbound again: without Services the caller has no profile, and a caller without one is in no team. After an
    # unload the old Services refuse every question instead.
    host.bind(ctx.services)
    try:
        check_legacy_config()
    except LegacyConfigError as exc:
        logger.error("%s: %s", PLUGIN_ID, exc)
        raise
    _state["cfg"] = configure(host.setting)
    _state["limits"] = console_limits(host.setting)
    agent_tools.configure(inventory=_inv, binding=lambda: _terminal_binding(host.setting))
    ssh_guard.configure(inventory=_inv, enabled=lambda: _state["cfg"]["ssh_guard"],
                        audit=lambda: console_mod.Audit(data_dir() / "console-audit.jsonl"),
                        ssh_config=lambda: health_mod.SshRunner(None).config_file())
