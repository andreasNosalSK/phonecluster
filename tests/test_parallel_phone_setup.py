"""`pc adb setup` sets up several phones at once: one PIN at a time, and no phone holds up or breaks another."""

from __future__ import annotations

import json
import re
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))

from test_adb_setup import FakePhones, _fast_sleep, _free_port  # noqa: E402
from waiting import wait_until  # noqa: E402

from phonecluster import adb_setup  # noqa: E402
from phonecluster.adb_setup import setup_phones  # noqa: E402
from phonecluster.config import ClusterConfig, load_config  # noqa: E402
from phonecluster.pairing import PairingManager  # noqa: E402


class ParallelSetupTest(unittest.TestCase):
    def setUp(self) -> None:
        self.w = FakePhones()
        self.addCleanup(self.w.close)
        # The fake phones share one address, so each worker needs its own port.
        real = adb_setup.render_phone_setup_script
        patcher = mock.patch.object(
            adb_setup, "render_phone_setup_script",
            side_effect=lambda **kw: real(**{**kw, "worker_port": _free_port()}))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_phones_run_together_and_one_failure_stays_alone(self) -> None:
        self.w.add_android("SERA")
        self.w.add_android("SERB", locked=True)
        self.w.add_ut("UTC")
        self.w.add_android("SERD", hwserial="ODD")
        lines: list[str] = []
        windows: list[str] = []
        real_open, real_close = PairingManager.open_session, adb_setup._PairingTurn._paired

        def open_session(manager: PairingManager, **kw: object) -> dict:
            self.assertFalse(manager.admin_status()["active"], "two pairing windows at once")
            self.assertEqual(kw["max_devices"], 1)
            windows.append("open")
            return real_open(manager, **kw)

        def paired(turn: object, record: dict) -> None:
            windows.append("paired")
            real_close(turn, record)

        real_choose = adb_setup._choose_method

        def choose(info: adb_setup.PhoneInfo, *a: object) -> tuple[str, str]:
            if info.serial == "SERD":
                raise KeyError("something nobody expected")
            return real_choose(info, *a)

        with mock.patch.object(PairingManager, "open_session", open_session), \
                mock.patch.object(adb_setup._PairingTurn, "_paired", paired), \
                mock.patch.object(adb_setup, "_choose_method", choose):
            res = setup_phones(self.w.options(), say=lines.append, sleep=_fast_sleep)

        self.assertEqual([r["serial"] for r in res["results"]], ["SERA", "SERB", "UTC", "SERD"])
        self.assertEqual([r["status"] for r in res["results"]], ["ok", "failed", "ok", "failed"], json.dumps(res, indent=1))
        self.assertFalse(res["ok"])
        self.assertEqual((res["succeeded"], res["failed"]), (2, 2))
        self.assertIn("locked", res["results"][1]["message"])
        self.assertEqual(windows, ["open", "paired"] * 2)

        # Each node belongs to the right phone, with its own token and pinned certificate.
        cfg = load_config(self.w.config)
        workers = {n.id: n for n in cfg.nodes if n.role != "master"}
        self.assertEqual(len(workers), 2)
        self.assertIn("hw-serial:HWSERA", workers[res["results"][0]["node_id"]].tags)
        self.assertIn("hw-serial:UTUTC", workers[res["results"][2]["node_id"]].tags)
        self.assertEqual(len({n.auth_token for n in workers.values()} | {cfg.auth_token}), 3)
        self.assertTrue(all(n.tls_fingerprint for n in workers.values()))

        # Every line says whose it is, and a fix directly follows its failure.
        self.assertTrue(all(re.match(r"\[[1-4]/4\] ", line) for line in lines if not line.startswith(("Created", "Setting up"))), lines)
        failed = next(i for i, line in enumerate(lines) if "FAILED: The phone's screen" in line)
        self.assertTrue(lines[failed + 1].startswith("[2/4]   fix: "))

        # The PIN went to the phone it was made for, on stdin only.
        pins = [(c["argv"][1], c["stdin"].split()[2]) for c in self.w.calls() if "input text" in c["stdin"]]
        self.assertEqual([serial for serial, _ in pins], ["SERA"])
        self.assertFalse(any(pins[0][1] in " ".join(c["argv"]) for c in self.w.calls()))

    def test_one_phone_on_cable_and_wifi_is_set_up_once(self) -> None:
        self.w.add_android("SERA")
        self.w.add_android("WIFI-SERA", hwserial="HWSERA")
        res = setup_phones(self.w.options(), say=lambda _m: None, sleep=_fast_sleep)
        self.assertEqual(sorted(r["status"] for r in res["results"]), ["ok", "skipped"], json.dumps(res, indent=1))
        self.assertEqual(len({r["node_id"] for r in res["results"]}), 1)
        self.assertEqual(len(load_config(self.w.config).nodes), 2)


class PairingTurnTest(unittest.TestCase):
    class Window:
        def __init__(self) -> None:
            self.turn = threading.Lock()
            self.callbacks: list = []
            self.closed = 0

        def open(self, ttl: int, on_paired: object) -> dict:
            self.callbacks.append(on_paired)
            return {}

        def close_session(self) -> None:
            self.closed += 1

    def _turn(self, window: "PairingTurnTest.Window", log: list) -> adb_setup._PairingTurn:
        return adb_setup._PairingTurn(window, before=lambda: log.append("before"), after=log.append)  # type: ignore[arg-type]

    def test_next_phone_waits_until_the_first_has_paired(self) -> None:
        window, log = self.Window(), []
        first, second = self._turn(window, log), self._turn(window, log)
        first.open(60)
        t = threading.Thread(target=second.open, args=(60,), daemon=True)
        t.start()
        time.sleep(0.1)
        self.assertEqual(len(window.callbacks), 1)
        window.callbacks[0]({"id": "node1"})
        t.join(20.0)
        self.assertEqual(log, ["before", "node1", "before"])
        first.close()  # its turn is over: must not close the window of the second phone
        self.assertEqual(window.closed, 0)
        second.close()
        self.assertEqual(window.closed, 1)
        self.assertFalse(window.turn.locked())

    def test_a_phone_that_never_answers_loses_its_turn_when_its_pin_expires(self) -> None:
        window, log = self.Window(), []
        silent, second = self._turn(window, log), self._turn(window, log)
        silent.open(0.2)  # type: ignore[arg-type]
        t0 = time.monotonic()
        second.open(60)
        self.addCleanup(second.close)
        self.assertLess(time.monotonic() - t0, 30)
        self.assertEqual(window.closed, 1)

    def test_answer_that_comes_after_giving_up_changes_nothing(self) -> None:
        window, log = self.Window(), []
        turn = self._turn(window, log)
        turn.open(60)
        turn.close()
        window.callbacks[0]({"id": "node1"})
        self.assertEqual((log, turn.node_id), (["before"], ""))

    def test_failing_follow_up_still_ends_the_turn(self) -> None:
        window = self.Window()
        turn = adb_setup._PairingTurn(window, before=lambda: None, after=lambda _id: 1 / 0)  # type: ignore[arg-type]
        turn.open(60)
        with self.assertRaises(ZeroDivisionError):
            window.callbacks[0]({"id": "node1"})
        self.assertFalse(window.turn.locked())


class ManyPhonesTest(unittest.TestCase):
    def test_list_asks_the_phones_together_and_keeps_their_order(self) -> None:
        w = FakePhones()
        self.addCleanup(w.close)
        w.add_android("SERA")
        w.add_android("SERB", state="unauthorized")
        w.add_ut("UTC")
        together = threading.Barrier(2, timeout=10)
        real = adb_setup.probe_phone

        def probe(adb: object, serial: str) -> object:
            together.wait()  # breaks unless both phones are asked at the same time
            if serial == "UTC":
                raise adb_setup.AdbSetupError("gone")
            return real(adb, serial)  # type: ignore[arg-type]

        with mock.patch.object(adb_setup, "probe_phone", probe):
            rows = adb_setup.list_phones(w.options())
            missing = adb_setup.unenrolled_adb_phones(ClusterConfig("c", "t" * 32, []), str(w.adb_bin))
        self.assertEqual([r["serial"] for r in rows], ["SERA", "SERB", "UTC"])
        self.assertEqual((rows[0]["os"], rows[1]["state"], rows[2]["error"]), ("android", "unauthorized", "gone"))
        self.assertEqual([(m["serial"], m["state"]) for m in missing], [("SERA", "device"), ("SERB", "unauthorized")])

    def test_at_most_four_at_a_time_and_every_phone_once(self) -> None:
        lock, now, peak, seen = threading.Lock(), [0], [0], []

        def work(idx: int) -> None:
            with lock:
                now[0] += 1
                peak[0] = max(peak[0], now[0])
                seen.append(idx)
            wait_until(lambda: peak[0] >= adb_setup.PHONES_AT_ONCE, "as many phones at once as allowed")
            time.sleep(0.02)  # one more would show now
            with lock:
                now[0] -= 1

        adb_setup._for_each_phone(work, 11, on_abort=lambda: None)
        self.assertEqual(sorted(seen), list(range(11)))
        self.assertEqual(peak[0], adb_setup.PHONES_AT_ONCE)

    def test_ctrl_c_stops_the_phones_that_wait_and_starts_no_more(self) -> None:
        hub = adb_setup.SetupHub()
        runs = [hub.add_run("", b"", f"{i:016x}") for i in range(8)]
        started: list[int] = []

        def work(idx: int) -> None:
            started.append(idx)
            runs[idx].wait_for(lambda _s: False, 60)

        real_join = threading.Thread.join

        def join(thread: threading.Thread, timeout: object = None) -> None:
            if timeout is None and thread.name.startswith("phone-setup"):
                wait_until(lambda: len(started) >= adb_setup.PHONES_AT_ONCE, "the first phones")
                time.sleep(0.02)
                raise KeyboardInterrupt
            real_join(thread, timeout)

        t0 = time.monotonic()
        with mock.patch.object(threading.Thread, "join", join), self.assertRaises(KeyboardInterrupt):
            adb_setup._for_each_phone(work, 8, on_abort=hub.close)
        self.assertLess(time.monotonic() - t0, 30)
        self.assertEqual(len(started), adb_setup.PHONES_AT_ONCE)

    def test_phone_is_told_to_wait_for_its_turn(self) -> None:
        hub = adb_setup.SetupHub()
        self.addCleanup(hub.close)
        run = hub.add_run("", b"", "0" * 16)
        self.assertEqual(run.wait_fingerprint(0.01), "wait")
        threading.Timer(0.1, run.set_fingerprint, ("AAAA-BBBB",)).start()
        t0 = time.monotonic()
        self.assertEqual(run.wait_fingerprint(10), "AAAA-BBBB")
        self.assertLess(time.monotonic() - t0, 30)
        hub.drop_run("0" * 16)
        self.assertEqual(run.wait_fingerprint(10), "")


if __name__ == "__main__":
    unittest.main()
