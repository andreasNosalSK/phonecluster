"""For test files that start real workers: the computer that runs the tests is cool and has free memory.

A worker reads the temperature, battery and memory of its own machine and refuses jobs when it is too
hot. Without this a warm laptop fails tests that are about something else.

    from calm_host import calm_host as setUpModule
"""

from __future__ import annotations

import unittest
from unittest import mock

from phonecluster import telemetry


def calm_host() -> None:
    def replace(name: str, usual_path: object, calm: object) -> None:
        real = getattr(telemetry, name)

        def read(path=usual_path):  # a test's own folder is still read
            return calm if path is usual_path else real(path)

        patcher = mock.patch.object(telemetry, name, read)
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)

    replace("read_battery_via_sysfs", telemetry.POWER_SUPPLY_DIR, None)
    replace("read_thermal_zone_temp", telemetry.THERMAL_DIR, 30.0)
    replace("read_memory_info", telemetry.MEMINFO_PATH, {"total_mb": 8000, "available_mb": 6000, "used_mb": 2000})
