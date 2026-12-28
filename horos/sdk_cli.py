"""The ``hw`` command tree. ``cli.py`` does the work; this module declares what an operator can type."""

from __future__ import annotations

from argparse import Namespace
from dataclasses import replace

from hermes_sdk import CliArgument as Arg
from hermes_sdk import CliResult, Plugin

from . import cli
from .console import KINDS as CONSOLE_KINDS
from .credentials import KINDS as CRED_KINDS
from .oob import BOOT, KINDS as OOB_KINDS, POWER, SERIAL, SLOTS
from .permissions import RIGHTS
from .store import CONTACTS

group = Plugin()


def _command(name: str, description: str, *arguments: Arg) -> None:
    command, action = (*name.split(" ")[1:], None, None)[:2]

    @group.cli_command(name, description, arguments=arguments)
    def run(ctx, values):
        given = {key: list(value) if isinstance(value, tuple) else value for key, value in values.items()}
        return CliResult(status=cli.cli(Namespace(hw_command=command, action=action, ui=ctx.ui, **given)))


MACHINE, ID = Arg("machine"), Arg("id")

_command("hw", "Horos hardware inventory")
_command("hw list", "list the machines",
         Arg("--board"), Arg("--type"), Arg("--watched", choices=("yes", "no")), Arg("--contact", choices=CONTACTS))
_command("hw add", "add a machine",
         MACHINE, Arg("board"), Arg("access"), Arg("--id"), Arg("--type"), Arg("--vault", repeat=True),
         Arg("--contact", choices=CONTACTS))
_command("hw retire", "remove a machine, and its agent if it has one",
         MACHINE, Arg("--yes", "confirm ending a connected machine's agent", flag=True),
         Arg("--force-forget", "drop the agent block even if the uninstall fails", flag=True))
_command("hw type", "set a machine's type", MACHINE, Arg("type"))
_command("hw board", "move a machine to another board", MACHINE, Arg("board"))
_command("hw lock", "set a machine's lock", MACHINE, Arg("lock"))
_command("hw watch", "turn watching a machine on or off", MACHINE, Arg("state", choices=("on", "off")))
_command("hw contact", "set when a machine may be contacted", MACHINE, Arg("contact", choices=CONTACTS))
_command("hw ssh", "show or set whether agents may ssh to a machine themselves (operator CLI)",
         MACHINE, Arg("value", "omit to print the current value", choices=("allow", "block"), optional=True))

_command("hw agent", "install, upgrade, uninstall or show a machine's remote agent (operator path)")
AGENT_OPTIONS = (
    Arg("--preset", "policy: store this preset (no flag: print the policy)", choices=("observe", "operate", "full")),
    Arg("--file", "policy: store the policy in this JSON/YAML file"),
    Arg("--lines", "log: how many lines of the daemon log (1-500)", kind=int, default=50),
    Arg("--yes", "skip the confirmation prompt", flag=True),
    Arg("--force-forget", "uninstall: drop the agent block even if the box cannot be reached", flag=True),
    Arg("--unit", choices=("auto", "user", "system", "background"), default="auto"),
)
for _action, _description, _used in (
        ("install", "install the agent", ("--yes", "--unit")),
        ("upgrade", "upgrade the agent to the pinned version", ("--yes", "--unit")),
        ("uninstall", "uninstall the agent", ("--yes", "--force-forget")),
        ("status", "show the agent's state (json)", ()),
        ("jobs", "list the background jobs and terminals running under the agent", ()),
        ("policy", "show or store the agent's policy (json)", ("--preset", "--file")),
        ("log", "show the end of the daemon log", ("--lines",))):
    # every action has always accepted every option; help shows the ones that do something
    _command(f"hw agent {_action}", _description, MACHINE,
             *(replace(option, hidden=option.name not in _used) for option in AGENT_OPTIONS))

_command("hw report", "print the inventory report",
         Arg("--format", choices=("md", "json"), default="md"),
         Arg("--notify", "also POST to notify_target (if set)", flag=True))
_command("hw migrate-contact", "convert legacy watched flags to contact (dry run unless --write)",
         Arg("--write", "write the changes (a backup is made first)", flag=True))
_command("hw import", "add the machines of a seed file", Arg("file", "optional seed file (see examples/seed.yaml)"))
_command("hw console", "set a machine's console options (operator CLI; opens nothing)",
         MACHINE, Arg("--kind", choices=CONSOLE_KINDS, repeat=True), Arg("--ssh-alias"), Arg("--url"))

_command("hw cred", "credentials: list, due, add, adopt, edit, retire, mark-rotated (names only)")
_command("hw cred list", "list credentials", Arg("machine", optional=True), Arg("--status"), Arg("--kind"))
_command("hw cred due", "list credentials that are due, overdue, expiring or expired",
         Arg("--within", "only rows within N days of their deadline", kind=int))
_command("hw cred add", "add a credential by its vault reference name",
         MACHINE, ID, Arg("--kind", "required", choices=CRED_KINDS),
         Arg("--ref", "required: vault reference NAME, never a value"),
         Arg("--purpose"), Arg("--interval-days", kind=int), Arg("--expires"), Arg("--login-user"),
         Arg("--also-on", repeat=True))
_command("hw cred adopt", "make one of the machine's vault names a credential",
         MACHINE, Arg("name", "an existing vault ref name"), Arg("--kind", "required", choices=CRED_KINDS),
         Arg("--id"))
_command("hw cred edit", "change a credential's fields",
         MACHINE, ID, Arg("--purpose"), Arg("--ref"), Arg("--expires"), Arg("--interval-days", kind=int),
         Arg("--warn-days", kind=int))
_command("hw cred retire", "retire a credential", MACHINE, ID)
_command("hw cred mark-rotated", "record that a credential was rotated", MACHINE, ID, Arg("--date"))
_command("hw cred plan", "print the rotation plan (offline; online preflight only when allowed)",
         MACHINE, ID, Arg("--offline", flag=True))
_command("hw cred rotate", "rotate an ssh key through the machine's agent (plan, confirm, apply)",
         MACHINE, ID, Arg("--dry-run", flag=True),
         Arg("--yes", "skip the type-yes prompt (production also needs --confirm-id)", flag=True),
         Arg("--confirm-id", "the machine id, typed: required with --yes on production/restricted"))
for _action in ("resume", "rollback"):
    _command(f"hw cred {_action}", f"{_action} an interrupted rotation from its audit trail (confirm-gated)",
             MACHINE, ID, Arg("--yes", flag=True), Arg("--confirm-id"))
_command("hw cred issue", "issue a short-lived ssh certificate (ssh-cert, spec 7.3)",
         MACHINE, ID, Arg("--yes", flag=True),
         Arg("--host", "a host certificate (only when ca.host_certs is set)", flag=True))
_command("hw cred ca", "turn on or change how an ssh-cert credential is signed (optional; changes nothing on the machine)",
         MACHINE, ID, Arg("--signer", "vault: the CA key is the credential's vault note; command: your own signer",
                          choices=("vault", "command")),
         Arg("--pubkey", "public key file of the gateway identity to certify"),
         Arg("--principal", "a login name the certificate is for (repeatable; default: the credential's login user)", repeat=True),
         Arg("--validity", "how long a certificate lasts, 24h at most (default 8h)"),
         Arg("--sign-with", "the signer command line (only with --signer command); it is stored as text, so no password or token in it"),
         Arg("--ca-public-key", "public key file of the CA (only with --signer command)"),
         Arg("--auto-renew", "renew it before it expires (never on production or restricted machines)", choices=("on", "off")),
         Arg("--host-certs", "also allow host certificates (issue --host)", choices=("on", "off")),
         Arg("--host-principal", "a host name for host certificates (repeatable; default: the machine's name)", repeat=True))
_command("hw cred ca-check", "print the operator CA checklist (read-only, spec 7.5)",
         MACHINE, Arg("--id", "one ssh-cert credential (default: all of the machine's)"))

_command("hw notes", "show or set a machine's notes (operator CLI)",
         MACHINE, Arg("text", "the new notes; omit to print them", optional=True),
         Arg("--clear", "empty the notes", flag=True))

_command("hw team", "teams bind hardware boards to kanban boards and profiles (operator path)")
_command("hw team list", "list the teams (json)")
for _action, _description in (("add", "add a team"), ("set", "replace the given lists of a team")):
    _command(f"hw team {_action}", _description,
             Arg("name"), Arg("--board", "a hardware board (repeatable)", repeat=True),
             Arg("--kanban", "a Hermes kanban board (repeatable)", repeat=True),
             Arg("--agent", "an agent profile name (repeatable)", repeat=True))  # --profile is Hermes' own flag
_command("hw team rm", "remove a team", Arg("name"))

_command("hw perm", "what each agent (Hermes profile) may do, within a machine's level and policy (operator path)")
_command("hw perm list", "list the permissions set per agent, and the defaults (json)")
_command("hw perm set", "allow or deny an agent rights, on every machine or on one",
         Arg("agent", "a Hermes profile name"), Arg("--machine", "only on this machine; it wins over the agent's own setting"),
         Arg("--allow", "repeatable", choices=RIGHTS, repeat=True), Arg("--deny", "repeatable", choices=RIGHTS, repeat=True),
         Arg("--clear", "back to the agent's own setting or the default (repeatable)", choices=RIGHTS, repeat=True))
_command("hw perm rm", "remove an agent's permissions: the defaults apply again",
         Arg("agent"), Arg("--machine", "only what is set for this machine"))

_command("hw oob", "a machine's BMC (iDRAC, iLO, IPMI) and IP-KVM: they answer while its system is down (operator path)")
_command("hw oob show", "print what is recorded (json); contacts nothing", MACHINE)
_command("hw oob set", "record or replace a machine's BMC or IP-KVM; contacts nothing",
         MACHINE, Arg("slot", choices=SLOTS), Arg("--kind", "required", choices=tuple(OOB_KINDS)),
         Arg("--url", "required: https://host, ipmi://host, or http://host for a JetKVM"),
         Arg("--user", "the login name (not for a JetKVM)"),
         Arg("--ref", "required: vault reference NAME of the password or API token, never a value; add #password for the item's password field"),
         Arg("--cert-sha256", "the certificate to trust, when the device signed its own"),
         Arg("--serial", "the serial console in the BMC's ssh shell", choices=tuple(SERIAL)),
         Arg("--serial-alias", "the ssh config Host that logs in to the BMC with a key"))
_command("hw oob rm", "forget a machine's BMC or IP-KVM", MACHINE, Arg("slot", choices=SLOTS))
_command("hw oob status", "ask both: power, health, what they can do (json)", MACHINE)
_command("hw oob sensors", "temperatures, fans and power from the BMC (json)", MACHINE)
_command("hw oob log", "the newest hardware event log entries from the BMC (json)", MACHINE)
_command("hw oob screen", "save a screenshot of the machine's display", MACHINE, Arg("out", "file to write"))
_command("hw oob power", "switch the machine's power", MACHINE, Arg("what", choices=POWER), Arg("--yes", "skip the confirmation prompt", flag=True))
_command("hw oob boot", "choose what the machine boots from the next time only", MACHINE, Arg("device", choices=BOOT))

_command("hw bindings", "list every Hermes profile and the machine its terminal is bound to (json)")
_command("hw bind", "run a Hermes profile's terminal on a machine (terminal.backend horos)", Arg("profile"), MACHINE)
_command("hw unbind", "unset a Hermes profile's horos terminal binding", Arg("profile"))
_command("hw discover", "probe the watched machines (only when discovery is on)")
_command("hw probe", "probe one machine", Arg("machine", "one machine; contact on-request or watched only"))
