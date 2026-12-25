"""Opt-in: deploy catalog apps in real containers and check them (see tests/container_apps.py).

    PHONECLUSTER_CONTAINER_TESTS=1 python3 -m unittest discover -s tests -p test_container_apps.py -v
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import container_apps as ca  # noqa: E402

ENABLED = os.environ.get(ca.ENABLE_ENV, "") == "1"


@unittest.skipUnless(ENABLED, f"set {ca.ENABLE_ENV}=1 to deploy catalog apps in real containers (pulls images)")
class ContainerAppTests(unittest.TestCase):
    engine: ca.Engine

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = ca.Engine.detect()

    def check_app(self, app: str, tier: int) -> None:
        outcome = ca.run_case(app, tier, self.engine)
        print("\n" + outcome.report(), flush=True)
        if not outcome.ok:
            self.fail(f"{outcome.report()}\n--- log tail ---\n{outcome.logs[-6000:]}")


def _add_case(app: str, tier: int) -> None:
    def test(self: ContainerAppTests) -> None:
        self.check_app(app, tier)

    test.__doc__ = f"{app} on Tier {tier}"
    if not ca.app_supports_arch(app):
        arches = ", ".join(ca.app_arches(app))
        test = unittest.skip(f"{app} targets {arches}, not {ca.host_arch()}")(test)
    else:
        known_issue = ca.SPECS[app].known_issue
        if known_issue:
            test.__doc__ += f" (known issue: {known_issue})"
            test = unittest.expectedFailure(test)
    setattr(ContainerAppTests, f"test_tier{tier}_{app.replace('-', '_')}", test)


def _add_stack_case(name: str) -> None:
    def test(self: ContainerAppTests) -> None:
        outcome = ca.run_stack(name, self.engine)
        print("\n" + outcome.report(), flush=True)
        if not outcome.ok:
            self.fail(f"{outcome.report()}\n--- log tail ---\n{outcome.logs[-6000:]}")

    test.__doc__ = f"{name} as a whole"
    if not ca.app_supports_arch(name):
        test = unittest.skip(f"an app of {name} does not run on {ca.host_arch()}")(test)
    setattr(ContainerAppTests, f"test_stack_{name.replace('-', '_')}", test)


if ENABLED:
    _cases = ca.selected_cases()
    for _app, _tier in _cases:
        if _app in ca.SPECS:
            _add_case(_app, _tier)
        else:
            _add_stack_case(_app)
    for _stack, _trigger in ca.STACK_TRIGGERS.items():
        if (_trigger, 3) in _cases:
            _add_stack_case(_stack)
else:
    ContainerAppTests.test_opt_in = lambda self: None  # type: ignore[attr-defined]


if __name__ == "__main__":
    unittest.main()
