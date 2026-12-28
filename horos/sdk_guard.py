"""The ssh and operator CLI guard as an SDK event handler: what ssh_guard refuses, Hermes blocks with the same text."""

from __future__ import annotations

from hermes_sdk import HookContext, Plugin
from hermes_sdk.hooks import ToolBlock, ToolProposed, tool

from . import job_watch, ssh_guard

group = Plugin()


@group.on(tool.before_call)
def guard_ssh(ctx: HookContext, event: ToolProposed) -> ToolBlock | None:
    job_watch.latest_session = ctx.session
    # No handler of its own for errors: the guard fails open where it did, and Hermes treats the rest as before.
    decision = ssh_guard.pre_tool_call(tool_name=event.tool_name, args=dict(event.args),
                                       session_id=event.session_id or "", task_id=event.task_id or "",
                                       tool_call_id=event.tool_call_id or "")
    return ToolBlock(decision["message"]) if decision else None
