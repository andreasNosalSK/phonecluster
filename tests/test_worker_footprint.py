"""What keeps the worker small and quick to start on an old phone. Loopback and fakes only."""

import unittest
from unittest import mock

from phonecluster import auth

class ReplayCacheTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        patcher = mock.patch.object(auth.time, "monotonic", lambda: self.now)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_a_worker_polled_for_a_day_keeps_minutes_of_nonces(self):
        cache = auth.ReplayCache(ttl_sec=150.0, max_entries=4096)
        for i in range(21600):
            self.now += 4.0
            self.assertTrue(cache.check_and_record(f"nonce-{i}"))
            self.assertLessEqual(len(cache._seen), 40)

    def test_a_nonce_is_refused_for_the_whole_window_and_the_flood_limit_holds(self):
        cache = auth.ReplayCache(ttl_sec=150.0, max_entries=64)
        self.assertTrue(cache.check_and_record("a"))
        self.now += 149.0
        self.assertTrue(cache.check_and_record("b"))
        self.assertFalse(cache.check_and_record("a"))
        self.now += 2.0
        self.assertFalse(cache.check_and_record("b"))
        for i in range(500):
            self.assertTrue(cache.check_and_record(f"flood-{i}"))
            self.assertLessEqual(len(cache._seen), 64)
        self.assertFalse(cache.check_and_record("flood-499"))


if __name__ == "__main__":
    unittest.main()
