"""`pc btop` on a real (pseudo) terminal: colours, characters, keys, mouse, resizing and putting the terminal back."""

from __future__ import annotations

import os
import re
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from phonecluster import btop
from phonecluster.btop import (
    Canvas,
    TopModel,
    UIState,
    braille_cell,
    canvas_to_ansi,
    color_mode,
    draw_graph,
    draw_meter,
    glyph_mode,
    handle_key,
    parse_keys,
    render_screen,
    sgr,
    to_glyphs,
)

ROOT = Path(__file__).resolve().parent.parent

try:
    import fcntl
    import pty
    import struct
    import termios
except ImportError:  # Windows
    pty = None  # type: ignore[assignment]


def _phone(name: str, cpu: float = 40.0, cores: int = 8, procs: int = 3) -> dict:
    return {
        "id": name, "online": True, "ready_for_jobs": True,
        "health": {
            "cpu_pct": cpu, "cpu_cores": cores, "per_core_pct": [cpu + i for i in range(cores)], "cpu_temp_c": 44.0, "load_1m": 1.5,
            "mem_total_mb": 4096, "mem_available_mb": 1024, "mem_cached_mb": 900, "mem_free_mb": 300,
            "swap_total_mb": 1024, "swap_used_mb": 256, "battery_pct": 63, "battery_status": "DISCHARGING", "uptime_sec": 93784,
            "disks": [{"mount": "/data", "total_gb": 100, "used_gb": 25, "read_kbps": 4, "write_kbps": 64}],
            "net_rx_kbps": 453.0, "net_tx_kbps": 12.0,
            "net_ifaces": [{"name": "wlan0", "rx_kbps": 453, "tx_kbps": 12, "rx_total_mb": 965, "tx_total_mb": 42}],
            "top_processes": [{"pid": 100 + i, "name": f"proc{i}", "command": f"/usr/bin/proc{i} --serve", "threads": 4,
                               "user": "u0_a1", "cpu_pct": 80.0 - i, "mem_pct": 3.0, "mem_mb": 120} for i in range(procs)],
        },
    }


def _model(*phones: dict, samples: int = 3) -> TopModel:
    m = TopModel()
    for _ in range(samples):
        m.ingest({"nodes": list(phones)}, [])
    return m


class TestBtopLook(unittest.TestCase):
    def test_braille_graph_grows_from_the_middle_line_like_btop(self) -> None:
        self.assertEqual(braille_cell(4, 4), "⣿")
        self.assertEqual((braille_cell(1, 1), braille_cell(1, 1, downward=True)), ("⣀", "⠉"))
        cv = Canvas(3, 4)
        draw_graph(cv, 0, 0, 2, 3, [0, 0, 50, 50, 100, 100])
        draw_graph(cv, 2, 0, 2, 3, [0, 0, 50, 50, 100, 100], downward=True)
        self.assertEqual(cv.text().split("\n"), ["  ⣿", " ⣿⣿", " ⣿⣿", "  ⣿"])
        self.assertEqual((cv.style_at(1, 2), cv.style_at(0, 2)), ("cpu:0", "cpu:100"))  # coloured by height
        draw_graph(cv, 0, 0, 2, 3, [float("nan"), 1e12, -5])  # nonsense from a phone must not crash

    def test_layout_matches_btop(self) -> None:
        text = render_screen(_model(_phone("phone-a"), _phone("phone-b", 70)), UIState(), 150, 42).text()
        for needle in ("╭─┐¹cpu┌──┐menu┌┐preset 0┌", "total─▲▼─busiest phone", "╭─┐²mem┌", "┬─┐disks┌", "├─Used:─", " GiB─┤", "╭─┐³net┌",
                       "╭─┐download┌", "╰─┘upload└", "Mibps)", "╭─┐⁴proc┌┐filter┌", "┘↑ select ↓└┘info ↵└", "┘1/6└╯",
                       "BAT▼ 63%", "up 1d 02:03:04"):
            self.assertIn(needle.replace(" GiB─┤", " GiB─┤"), text)
        self.assertIn("busiest core", render_screen(_model(_phone("phone-a")), UIState(focus="phone-a"), 150, 42).text())

    def test_phones_without_per_core_data(self) -> None:
        bare = _phone("phone-a")
        del bare["health"]["per_core_pct"]
        off = {"id": "phone-b", "online": False}
        for phones, focus in (((bare,), ""), ((off,), ""), ((bare, off), "phone-b"), ((), "")):
            for size in ((150, 42), (80, 24), (40, 12)):
                render_screen(_model(*phones), UIState(focus=focus), *size)
        self.assertIn("per-core usage not reported", render_screen(_model(bare), UIState(), 150, 42).text())

    def test_every_size_draws_whole_boxes(self) -> None:
        m = _model(*[_phone(f"phone-{i}", cores=8, procs=20) for i in range(7)])
        for w in (36, 44, 60, 79, 80, 100, 133, 220):
            for h in (10, 14, 21, 22, 24, 40, 60):
                for boxes in ({"cpu", "mem", "net", "proc"}, {"mem"}, {"net", "proc"}, {"cpu"}, {"cpu", "mem", "net"}):
                    with self.subTest(size=(w, h), boxes=sorted(boxes)):
                        cv = render_screen(m, UIState(boxes=set(boxes), focus="phone-1" if h == 24 else ""), w, h)
                        lines = ["".join(row) for row in cv._chars]
                        self.assertEqual((lines[0][0], lines[0][-1], lines[-1][0], lines[-1][-1]), ("╭", "╮", "╰", "╯"))
                        for line in lines:
                            self.assertIn(line[-1], "│╮╯┤")
                            self.assertIn(line[0], "│╭╰├")
                        for y in range(cv.h):  # every style resolves to a colour
                            for _x, _t, style in cv.runs(y):
                                sgr(style, "true")

    def test_processes_fade_with_distance_and_keep_a_cpu_history(self) -> None:
        m = _model(_phone("phone-a", procs=30))
        cv = render_screen(m, UIState(), 150, 42)
        styles = {cv.style_at(y, x) for y in range(cv.h) for x in range(cv.w)}
        self.assertTrue(any(s.startswith("proc_misc~") for s in styles))
        self.assertEqual(len(m.history("proc", "phone-a", "100")), 3)
        m.ingest({"nodes": [_phone("phone-a", procs=0)]}, [])
        self.assertEqual(m.history("proc", "phone-a", "100")[-1], 0.0)
        for _ in range(20):
            m.ingest({"nodes": [_phone("phone-a", procs=0)]}, [])
        self.assertEqual(m.history("proc", "phone-a", "100"), [])  # forgotten, so the history cannot grow for ever
        m.ingest({"nodes": []}, [])
        self.assertFalse([k for k in m.extra if k[1] == "phone-a"])

    def test_more_keys(self) -> None:
        m = _model(_phone("phone-a", procs=30))
        ui = UIState()
        handle_key("<KEY_END>", ui, m)
        text = render_screen(m, ui, 150, 42).text()
        self.assertEqual(ui.proc_sel, 29)
        self.assertIn("30/30", text)
        handle_key("\n", ui, m)
        self.assertIn("/usr/bin/proc29 --serve", render_screen(m, ui, 150, 42).text())
        handle_key("\x1b", ui, m)
        self.assertFalse(ui.proc_info or ui.show_help)
        handle_key("\x1b", ui, m)  # nothing left to close: btop's menu
        self.assertTrue(ui.show_help)
        handle_key("\x1b", ui, m)
        handle_key("d", ui, m)
        self.assertNotIn("/data", render_screen(m, ui, 150, 42).text())
        self.assertEqual(handle_key("/", ui, m), "")  # the filter prompt belongs to the app


class TestBtopTerminals(unittest.TestCase):
    def test_colour_and_character_detection(self) -> None:
        for env, want in (({"TERM": "xterm-256color", "COLORTERM": "truecolor"}, "true"), ({"TERM": "xterm-256color"}, "256"),
                          ({"TERM": "linux"}, "16"), ({"TERM": "xterm-kitty"}, "true"), ({"TERM": "dumb", "COLORTERM": "truecolor"}, "mono"),
                          ({"TERM": "xterm-256color", "COLORTERM": "truecolor", "NO_COLOR": "1"}, "mono"), ({}, "mono")):
            self.assertEqual(color_mode(env), want, env)
        for env, enc, want in (({"TERM": "xterm", "LANG": "sk_SK.UTF-8"}, "utf-8", "braille"), ({"TERM": "linux"}, "utf-8", "tty"),
                               ({"TERM": "xterm"}, "ascii", "ascii"), ({"TERM": "xterm", "LC_ALL": "C"}, "utf-8", "ascii"),
                               ({"TERM": "xterm", "LANG": "C", "LC_CTYPE": "C.UTF-8"}, "utf-8", "ascii"), ({"TERM": "xterm"}, "utf-8", "braille")):
            self.assertEqual(glyph_mode(env, enc), want, (env, enc))

    def test_simpler_characters_keep_the_layout(self) -> None:
        cv = render_screen(_model(_phone("phone-a"), _phone("phönix")), UIState(), 120, 34)
        plain = ["".join(row) for row in cv._chars]
        for mode in ("ascii", "tty"):
            for line in plain:
                self.assertEqual(len(to_glyphs(line, mode)), len(line))
        self.assertTrue(to_glyphs(cv.text(), "ascii").isascii())
        self.assertNotRegex(to_glyphs(cv.text(), "tty"), "[\u2800-\u28ff╭╮╰╯]")
        self.assertRegex(canvas_to_ansi(cv, "true"), r"38;2;\d+;\d+;\d+")
        self.assertNotIn("38;2;", canvas_to_ansi(cv, "256"))
        self.assertNotRegex(canvas_to_ansi(cv, "16"), r"[34]8;")
        mono = canvas_to_ansi(cv, "mono", "ascii")
        self.assertEqual(set(re.findall(r"\033\[([\d;]*)m", mono)) - {"0", "0;1", "0;2", "0;1;4", "0;1;7"}, set())
        meter = Canvas(4, 1)
        draw_meter(meter, 0, 0, 4, 50.0)
        self.assertIn("··", canvas_to_ansi(meter, "mono"))  # without colours the empty end needs its own character

    def test_key_parsing(self) -> None:
        self.assertEqual(parse_keys("a\x1b[A\x1bOB\x1b[5~\x1b[Z\t\r"), (["a", "<KEY_UP>", "<KEY_DOWN>", "<KEY_PPAGE>", "<KEY_BTAB>", "\t", "\r"], ""))
        self.assertEqual(parse_keys("\x1b[<0;10;5M\x1b[<0;10;5m\x1b[<65;1;1M"), ([("click", 9, 4), ("wheel", 0, 0, 3)], ""))
        self.assertEqual(parse_keys("q\x1b[<0;1"), (["q"], "\x1b[<0;1"))  # the rest arrives with the next read
        self.assertEqual(parse_keys("\x1b"), ([], "\x1b"))
        self.assertEqual(parse_keys("\x1b\x1b[B"), (["\x1b", "<KEY_DOWN>"], ""))
        self.assertEqual(parse_keys("\x1b[200~x"), (["x"], ""))  # unknown sequences are skipped, not typed

    def test_clicks_press_the_label_under_the_mouse(self) -> None:
        m = _model(_phone("phone-a", procs=10))
        cv = render_screen(m, UIState(), 150, 42)
        lines = ["".join(row) for row in cv._chars]
        for label, key in (("menu", "m"), ("preset 0", "p"), ("filter", "f"), ("tree", "e"), ("zero", "z"), ("¹cpu", "1"), ("quit", "q"), ("info ↵", "\n")):
            y = next(i for i, line in enumerate(lines) if f"┐{label}┌" in line or f"┘{label}└" in line)
            self.assertEqual(cv.hit(y, lines[y].index(label) + 1), key, label)
        y = next(i for i, line in enumerate(lines) if "proc4 " in line)
        self.assertEqual(cv.hit(y, lines[y].index("proc4 ")), ("row", 4))
        self.assertIsNone(cv.hit(20, 0))

    def test_top_falls_back_to_the_classic_view_without_a_full_screen_terminal(self) -> None:
        with mock.patch.dict(os.environ, {"TERM": "dumb"}):
            with self.assertRaises(btop.TerminalError):
                btop.Terminal()


class _Screen:
    """What a real terminal shows after the output of `Terminal.paint()`: a (character, colours) pair per cell."""

    def __init__(self, width: int, height: int) -> None:
        self.width, self.height = width, height
        self.cells: dict[tuple[int, int], tuple[str, str]] = {}

    def feed(self, data: str) -> None:
        y, x, pen = 0, 0, ""
        for seq, char in re.findall(r"\x1b\[([\d;?]*[a-zA-Z])|([^\x1b])", data):
            if char:
                self.cells[y, x] = (char, pen)
                x += 1
            elif seq.endswith("H"):
                y, x = (int(v) - 1 for v in seq[:-1].split(";"))
            elif seq.endswith("m"):
                pen = f"\x1b[{seq}"
            elif seq == "2J":
                self.cells = {(r, c): (" ", pen) for r in range(self.height) for c in range(self.width)}


class TestBtopPainting(unittest.TestCase):
    def _terminal(self, mode: str) -> tuple[btop.Terminal, list[str]]:
        term = btop.Terminal.__new__(btop.Terminal)
        term.mode, term.glyphs, term._prev = mode, "braille", None
        sent: list[str] = []
        term._write = sent.append  # type: ignore[method-assign]
        return term, sent

    def test_every_frame_ends_up_on_the_screen_exactly(self) -> None:
        for mode in ("true", "256", "16", "mono"):
            term, sent = self._terminal(mode)
            screen = _Screen(100, 30)
            for step in range(12):
                m = _model(_phone("phone-a", cpu=(step * 37) % 90, procs=step), _phone("phone-b", cpu=step, cores=4), samples=step + 1)
                cv = render_screen(m, UIState(proc_sel=step % 3, show_help=step == 5, proc_filter="proc" if step > 8 else ""), 100, 30)
                sent.clear()
                term.paint(cv)
                screen.feed("".join(sent))
                for y in range(cv.h):
                    want = [(btop._shown(ch, style, mode, "braille"), sgr(style, mode, True)) for ch, style in zip(cv._chars[y], cv._styles[y])]
                    self.assertEqual([screen.cells[y, x] for x in range(cv.w)], want, (mode, step, y))

    def test_an_unchanged_frame_sends_nothing_and_a_small_change_only_itself(self) -> None:
        term, sent = self._terminal("256")
        for text in ("cpu 10%", "cpu 10%", "cpu 12%"):
            cv = Canvas(80, 3)
            cv.put(1, 0, text)
            cv.put(1, 70, text)
            sent.clear()
            term.paint(cv)
            if text == "cpu 12%":
                self.assertEqual(re.findall(r"\x1b\[(\d+;\d+)H", sent[0]), ["2;6", "2;76"])  # not the 70 cells in between
                self.assertEqual(sent[0].count("38;5;"), 1)  # both pieces have the same colours
        sent.clear()
        term.paint(cv)
        self.assertEqual(sent, [])

    def test_text_is_clipped_at_every_edge(self) -> None:
        cv = Canvas(5, 1)
        self.assertEqual(cv.put(0, -2, "abcdefghij", "title"), 8)
        self.assertEqual((cv.text(), cv.style_at(0, 0), cv.style_at(0, 4)), ("cdefg", "title", "title"))
        self.assertEqual((cv.put(0, 5, "xy"), cv.put(0, -4, "xy"), cv.put(1, 0, "xy")), (7, -2, 0))
        self.assertEqual((cv.text(), cv.w, len(cv._chars[0]), len(cv._styles[0])), ("cdefg", 5, 5, 5))


_APP = """
import sys, logging, threading, time
sys.path[:0] = [{root!r}, {tests!r}]
from test_btop_terminal import _phone
from phonecluster.btop import run_btop
logging.basicConfig(level=logging.WARNING)
class Ctrl:
    def cluster_summary_and_jobs(self):
        logging.getLogger("x").warning("LOGGED-IN-BACKGROUND")
        return {{"nodes": [_phone("phone-a"), _phone("phone-b", 71)]}}, []
rc = run_btop(Ctrl(), 0.2)
print("AFTER rc", rc, flush=True)
"""


@unittest.skipIf(pty is None, "needs a pseudo terminal")
class TestBtopOnATerminal(unittest.TestCase):
    def setUp(self) -> None:
        self.master, slave = pty.openpty()
        self.addCleanup(os.close, self.master)
        self._size(150, 42)
        self.before = termios.tcgetattr(slave)
        self.slave = slave
        self.addCleanup(os.close, slave)
        tmp = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
        self.addCleanup(os.unlink, tmp.name)
        with tmp:
            tmp.write(_APP.format(root=str(ROOT), tests=str(ROOT / "tests")))
        env = {**os.environ, "TERM": "xterm-256color", "COLORTERM": "truecolor", "LC_ALL": "C.UTF-8", "PYTHONUTF8": "1"}
        env.pop("NO_COLOR", None)
        import subprocess

        self.proc = subprocess.Popen([sys.executable, tmp.name], stdin=slave, stdout=slave, stderr=slave, env=env, start_new_session=True)
        self.addCleanup(self.proc.wait)
        self.addCleanup(self.proc.kill)
        self.out = ""

    def _size(self, w: int, h: int) -> None:
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, struct.pack("HHHH", h, w, 0, 0))

    def _until(self, needle: str, timeout: float = 20.0) -> str:
        """Read until `needle` shows up in what was printed since the last call."""
        import select

        start, deadline = len(self.out), time.monotonic() + timeout
        while needle not in re.sub(r"\x1b\[[\d;?]*[a-zA-Z]", "", self.out[start:]) and needle not in self.out[start:]:
            if time.monotonic() > deadline:
                self.fail(f"{needle!r} not shown; got {self.out[start:][-600:]!r}")
            if select.select([self.master], [], [], 0.2)[0]:
                self.out += os.read(self.master, 65536).decode("utf-8", "replace")
        return self.out[start:]

    def _check_restored(self) -> None:
        for seq in ("\x1b[?1049l", "\x1b[?25h", "\x1b[?1000l"):
            self.assertIn(seq, self.out)
        after = termios.tcgetattr(self.slave)
        self.assertEqual(after[:4], self.before[:4])

    def test_keys_mouse_resize_and_a_clean_exit(self) -> None:
        first = self._until("phone-b")
        self.assertTrue(first.startswith("\x1b[?1049h"))
        self.assertIn("38;2;85;109;89", first)  # btop's cpu box colour
        self.assertNotIn("LOGGED-IN-BACKGROUND", first)  # log lines do not land on the screen
        os.write(self.master, b"\t")
        self._until("phone-a┌")
        os.write(self.master, b"?")
        self._until("SSH to the focused phone")
        os.write(self.master, b"\x1b")
        self._until("Command:")
        os.write(self.master, b"\x1b[<0;11;1M")  # a click on "menu"
        self._until("this menu")
        os.write(self.master, b"?fproc2\r")
        for width in range(80, 110):  # a new size is painted from scratch, so the whole label is in the output
            self._size(width, 24)
            os.kill(self.proc.pid, signal.SIGWINCH)
            if "┐f proc2┌" in re.sub(r"\x1b\[[\d;?]*[a-zA-Z]", "", self._until("\x1b[2J") + self._until("\x1b[?2026l")):
                break
        else:
            self.fail("the typed filter is not in the proc box's border")
        os.write(self.master, b"q")
        self._until("AFTER rc 0")
        self.assertIn("LOGGED-IN-BACKGROUND", self.out[self.out.index("\x1b[?1049l"):])  # shown once the screen is back
        self._check_restored()

    def test_terminal_is_put_back_when_the_program_is_stopped(self) -> None:
        self._until("phone-b")
        os.kill(self.proc.pid, signal.SIGTERM)
        self._until("\x1b[?1049l")
        self.assertEqual(self.proc.wait(timeout=20), 128 + signal.SIGTERM)
        self._check_restored()


if __name__ == "__main__":
    unittest.main()
