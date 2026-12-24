"""The apps of a phone that went away are recorded in one write, because the health loop waits for it."""

from __future__ import annotations

import unittest
from unittest import mock

import test_failover_backups as fixtures
from phonecluster import failover, state_vault


class JournalTests(fixtures.ClusterFixture):
    def lose_w1(self) -> int:
        """Three apps with data on w1, which goes away. Returns the number of journal writes in the deciding round."""
        profile = self.ctrl.apps.catalog.get_profile("db")
        self.ctrl.apps.catalog.get_profile.side_effect = lambda n: {**profile, "name": n}
        for app in ("db", "db2", "db3"):
            self.place(app, "w1")
        self.poll()
        self.cluster.online["w1"] = False
        with mock.patch.object(state_vault, "_atomic_write_bytes", wraps=state_vault._atomic_write_bytes) as write:
            self.poll(7)
        return sum(c.args[0].name == failover.STATE_FILENAME for c in write.call_args_list)

    def test_all_apps_of_a_lost_phone_are_recorded_together(self) -> None:
        writes = self.lose_w1()
        st = self.fo_state()
        self.assertEqual(sorted(st["pending"]), ["db", "db2", "db3"])
        self.assertEqual([e["app"] for e in st["events"] if e["kind"] == "no_backup"], ["db", "db2", "db3"])
        self.assertEqual(writes, 2)  # "the phone is gone", then its apps
        self.assertEqual([k for k in self.alerts.keys() if k.endswith(":down")], [f"failover:{a}:down" for a in ("db", "db2", "db3")])

    def test_a_possible_duplicate_is_not_replaced_and_a_failure_keeps_the_earlier_apps(self) -> None:
        with self.fo.store().edit() as st:
            st["pending"]["db"] = {"app": "db", "from_node": "w1", "uncertain_target": "w2"}
        real = self.fo._restore_offer

        def offer(app, *a, **k):
            if app == "db3":
                raise RuntimeError("broken record")
            return real(app, *a, **k)

        with mock.patch.object(self.fo, "_restore_offer", side_effect=offer), self.assertRaises(RuntimeError):
            self.lose_w1()
        pending = self.fo_state()["pending"]
        self.assertEqual(pending["db"]["uncertain_target"], "w2")
        self.assertIn("db2", pending)
        self.assertNotIn("db3", pending)


if __name__ == "__main__":
    unittest.main()
