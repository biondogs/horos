"""The plugin set up the way Hermes does it, with offline services."""

from hermes_sdk.testing import FakeServices, TestHost

import horos


def activate(case, settings=None, **services) -> TestHost:
    """``horos.plugin`` running for one test case with these plugin settings."""
    host = TestHost(horos.plugin, services=FakeServices(settings=settings or {}, **services), plugin_id="horos")
    case.addCleanup(horos.host.bind, None)
    case.addCleanup(host.dispose)
    return host.__enter__()
