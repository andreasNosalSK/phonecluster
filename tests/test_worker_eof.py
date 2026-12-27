"""Tests for exit polling after both output pipes have reached EOF."""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import worker


class TestWorkerPipeEOF(unittest.TestCase):
    def test_idle_polling_starts_short_and_backs_off_outside_the_lock(self):
        proc = mock.Mock(stdout=None, stderr=None)
        job = worker.ActiveJob("job", "test", 0.0, process=proc)
        pauses = []
        clock = mock.Mock()
        clock.monotonic.side_effect = lambda: sum(pauses)

        def sleep(seconds):
            self.assertFalse(job.proc_lock.locked())
            self.assertGreater(seconds, 0)
            pauses.append(seconds)

        def poll():
            self.assertTrue(job.proc_lock.locked())
            return 7 if len(pauses) >= 10 else None

        proc.poll.side_effect = poll
        clock.sleep.side_effect = sleep
        with mock.patch.object(worker, "time", clock):
            status = worker._run_process_bounded(proc, timeout_sec=4, job=job)
        self.assertEqual(status, (7, "", "", False))
        self.assertTrue(job.reaped)
        self.assertLessEqual(pauses[0], 0.005)
        self.assertEqual(pauses, sorted(pauses))
        self.assertEqual(pauses[-2:], [0.1, 0.1])

    def test_long_silent_wait_wakeup_count_is_bounded(self):
        proc = mock.Mock(stdout=None, stderr=None)
        job = worker.ActiveJob("job-silent", "silent", 0.0, process=proc)
        pauses = []
        clock = mock.Mock()
        clock.monotonic.side_effect = lambda: sum(pauses)
        clock.sleep.side_effect = pauses.append
        proc.poll.side_effect = lambda: 0 if sum(pauses) >= 10.0 else None
        with mock.patch.object(worker, "time", clock):
            rc, out, err, timed_out = worker._run_process_bounded(proc, timeout_sec=30.0, job=job)
        self.assertEqual((rc, out, err, timed_out), (0, "", "", False))
        self.assertTrue(job.reaped)
        # 7 doubling steps (~0.127s) + ~99 steady 0.1s steps = ~106 wakeups over 10s
        self.assertGreaterEqual(len(pauses), 100)
        self.assertLessEqual(len(pauses), 110)
        self.assertEqual(pauses[0], 0.001)
        self.assertEqual(pauses[-1], 0.1)

    def test_closed_pipes_do_not_extend_timeout(self):
        proc = mock.Mock(stdout=None, stderr=None)
        proc.poll.return_value = None
        clock = mock.Mock()
        pauses = []
        clock.monotonic.side_effect = lambda: sum(pauses)
        clock.sleep.side_effect = pauses.append
        with mock.patch.object(worker, "time", clock), mock.patch.object(worker, "_terminate_process_group") as stop:
            rc, _, err, timed_out = worker._run_process_bounded(proc, timeout_sec=0.067)
        stop.assert_called_once_with(proc, job=None)
        self.assertTrue(timed_out)
        self.assertEqual(rc, -9)
        self.assertIn("timed out", err)
        self.assertAlmostEqual(sum(pauses), 0.067)

    def test_normal_print_immediate_exit_and_nonzero_exit(self):
        cases = [
            ("print('hello')", 0, "hello\n", ""),
            ("import os; os._exit(0)", 0, "", ""),
            ("import os; os._exit(42)", 42, "", ""),
        ]
        for code, expected_rc, expected_out, expected_err in cases:
            with self.subTest(code=code):
                with subprocess.Popen(
                    [sys.executable, "-c", code],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                ) as proc:
                    job = worker.ActiveJob("job-basic", "basic", time.monotonic(), process=proc)
                    rc, out, err, timed_out = worker._run_process_bounded(proc, timeout_sec=60, job=job)
                    self.assertEqual((rc, out, err, timed_out), (expected_rc, expected_out, expected_err, False))
                    self.assertTrue(job.reaped)

    def test_child_keeps_exit_code_and_final_output_after_eof(self):
        code = (
            "import os, time\n"
            "os.write(1, b'out')\n"
            "os.write(2, b'err')\n"
            "os.close(1)\n"
            "os.close(2)\n"
            "time.sleep(0.01)\n"
            "os._exit(7)\n"
        )
        with subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as proc:
            job = worker.ActiveJob("job", "test", time.monotonic(), process=proc)
            self.assertEqual(worker._run_process_bounded(proc, timeout_sec=60, job=job), (7, "out", "err", False))
            self.assertTrue(job.reaped)

    def test_concurrent_cancellation_after_eof_does_not_deadlock(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        closed = Path(tmp.name) / "closed"
        code = (
            "import os, sys, time\n"
            "os.write(1, b'ready\\n')\n"
            "os.close(1)\n"
            "os.close(2)\n"
            "open(sys.argv[1], 'w').close()\n"
            "time.sleep(120.0)\n"
        )
        with subprocess.Popen(
            [sys.executable, "-c", code, str(closed)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as proc:
            job = worker.ActiveJob("job-cancel", "cancel", time.monotonic(), process=proc)

            cancelled_at: list[float] = []

            def cancel_soon() -> None:
                while not closed.exists():  # a busy computer needs a while to start the program
                    time.sleep(0.01)
                time.sleep(0.05)
                cancelled_at.append(time.monotonic())
                worker._terminate_process_group(proc, job=job)

            canceller = threading.Thread(target=cancel_soon, daemon=True)
            canceller.start()
            rc, out, _err, timed_out = worker._run_process_bounded(proc, timeout_sec=90.0, job=job)
            elapsed = time.monotonic() - cancelled_at[0]
            canceller.join(timeout=20.0)
            self.assertFalse(timed_out)
            self.assertNotEqual(rc, 0)
            self.assertEqual(out, "ready\n")
            self.assertTrue(job.reaped)
            self.assertLess(elapsed, 30.0)

    def test_descendant_retaining_pipe_does_not_stall_post_exit_drain(self):
        code = (
            "import subprocess, sys\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
            "print(p.pid, flush=True)\n"
        )
        grandchild_pid = None
        with subprocess.Popen(
            [sys.executable, "-c", code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        ) as proc:
            job = worker.ActiveJob("job-desc", "desc", time.monotonic(), process=proc)
            try:
                t0 = time.monotonic()
                rc, out, _err, timed_out = worker._run_process_bounded(proc, timeout_sec=90.0, job=job)
                elapsed = time.monotonic() - t0
                self.assertEqual(rc, 0)
                self.assertFalse(timed_out)
                self.assertTrue(job.reaped)
                grandchild_pid = int(out.strip())
                # Post-exit drain must stay bounded (~0.15s) instead of waiting for the grandchild
                self.assertLess(elapsed, 30.0)
            finally:
                if grandchild_pid is not None:
                    try:
                        os.kill(grandchild_pid, signal.SIGKILL)
                    except OSError:
                        pass


class QuietJobTests(unittest.TestCase):
    def test_quiet_job_with_open_pipes_is_looked_at_less_and_less_often(self):
        now = [0.0]
        waits: list[float] = []

        class Selector:
            def __init__(self):
                self.map = {}

            def register(self, stream, _events, data):
                self.map[id(stream)] = mock.Mock(fileobj=stream, data=data)

            def unregister(self, stream):
                self.map.pop(id(stream))

            def get_map(self):
                return self.map

            def select(self, timeout):
                waits.append(timeout)
                now[0] += timeout
                return []

            def close(self):
                pass

        proc = mock.Mock()
        proc.poll.side_effect = lambda: 0 if now[0] >= 100 else None
        with mock.patch.object(worker, "time", mock.Mock(monotonic=lambda: now[0])), \
                mock.patch.object(worker.selectors, "DefaultSelector", Selector), \
                mock.patch.object(worker.os, "set_blocking"):
            self.assertEqual(worker._run_process_bounded(proc, timeout_sec=600)[0], 0)
        self.assertEqual(waits[0], 0.1)
        running = [w for w in waits if w > 0.03]  # the rest is the short drain after the exit
        self.assertLessEqual(max(running), 1.0)
        self.assertLess(len(running), 200)  # 1000 at a fixed 0.1 s

    def test_quiet_job_still_stops_on_time(self):
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, start_new_session=True) as proc:
            started = time.monotonic()
            _rc, _out, err, timed_out = worker._run_process_bounded(proc, timeout_sec=0.5)
        self.assertTrue(timed_out)
        self.assertGreaterEqual(time.monotonic() - started, 0.5)
        self.assertIn("timed out", err)
