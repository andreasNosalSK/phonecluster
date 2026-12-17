"""The QR encoder behind `pc remote add`: checked against the standard's tables and an independent decoder."""

from __future__ import annotations

import random
import unittest

from phonecluster import qr

# --------------------------------------------------------------------------- a small, separate decoder
# Written from ISO/IEC 18004 independently of the encoder's drawing code, so the two only agree when
# the symbol is right. Reed-Solomon blocks are checked by syndromes, not by re-encoding.

_EXP = [0] * 512
_LOG = [0] * 256
_v = 1
for _i in range(255):
    _EXP[_i] = _v
    _LOG[_v] = _i
    _v <<= 1
    if _v & 0x100:
        _v ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _syndromes_zero(block: list[int], ecc_len: int) -> bool:
    for i in range(ecc_len):
        acc = 0
        for c in block:
            acc = _mul(acc, _EXP[i]) ^ c
        if acc:
            return False
    return True


def _format_codes() -> dict[int, tuple[int, int]]:
    """All 32 valid format words -> (ecl bits, mask), built straight from the BCH(15,5) definition."""
    out = {}
    for data in range(32):
        v = data << 10
        g = 0b10100110111
        for i in range(14, 9, -1):
            if v & (1 << i):
                v ^= g << (i - 10)
        out[((data << 10) | v) ^ 0b101010000010010] = (data >> 3, data & 7)
    return out


_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
          9: [6, 26, 46], 10: [6, 28, 50], 11: [6, 30, 54], 12: [6, 32, 58], 13: [6, 34, 62], 14: [6, 26, 46, 66],
          15: [6, 26, 48, 70], 16: [6, 26, 50, 74], 17: [6, 30, 54, 78], 18: [6, 30, 56, 82], 19: [6, 30, 58, 86],
          20: [6, 34, 62, 90], 21: [6, 28, 50, 72, 94], 22: [6, 26, 50, 74, 98], 23: [6, 30, 54, 78, 102],
          24: [6, 28, 54, 80, 106], 25: [6, 32, 58, 84, 110], 26: [6, 30, 58, 86, 114], 27: [6, 34, 62, 90, 118],
          32: [6, 34, 60, 86, 112, 138], 40: [6, 30, 58, 86, 114, 142, 170]}
# (total codewords, ecc per block, [(blocks, data per block), ...]) for level M, straight from the standard's table
_M_BLOCKS = {1: (26, 10, [(1, 16)]), 2: (44, 16, [(1, 28)]), 5: (134, 24, [(2, 43)]), 7: (196, 18, [(4, 31)]),
             10: (346, 26, [(4, 43), (1, 44)]), 13: (532, 22, [(8, 37), (1, 38)]),
             15: (655, 24, [(5, 41), (5, 42)]), 20: (1085, 26, [(3, 41), (13, 42)]),
             27: (1828, 28, [(22, 45), (3, 46)]), 3: (70, 26, [(1, 44)]), 4: (100, 18, [(2, 32)]),
             6: (172, 16, [(4, 27)]), 8: (242, 22, [(2, 38), (2, 39)]), 9: (292, 22, [(3, 36), (2, 37)]),
             11: (404, 30, [(1, 50), (4, 51)]), 12: (466, 22, [(6, 36), (2, 37)]), 14: (581, 24, [(4, 40), (5, 41)]),
             16: (733, 28, [(7, 45), (3, 46)]), 17: (815, 28, [(10, 46), (1, 47)]), 18: (901, 26, [(9, 43), (4, 44)]),
             19: (991, 26, [(3, 44), (11, 45)]), 21: (1156, 26, [(17, 42)]), 22: (1258, 28, [(17, 46)]),
             23: (1364, 28, [(4, 47), (14, 48)]), 24: (1474, 28, [(6, 45), (14, 46)]),
             25: (1588, 28, [(8, 47), (13, 48)]), 26: (1706, 28, [(19, 46), (4, 47)])}


def _decode(m: list[list[bool]]) -> bytes:
    size = len(m)
    ver = (size - 17) // 4
    codes = _format_codes()
    first = 0
    seq = [(8, 0), (8, 1), (8, 2), (8, 3), (8, 4), (8, 5), (8, 7), (8, 8), (7, 8), (5, 8), (4, 8), (3, 8), (2, 8), (1, 8), (0, 8)]
    for i, (x, y) in enumerate(seq):
        first |= int(m[y][x]) << i
    second = 0
    seq2 = [(size - 1 - i, 8) for i in range(8)] + [(8, size - 7 + i) for i in range(7)]
    for i, (x, y) in enumerate(seq2):
        second |= int(m[y][x]) << i
    assert first == second, "the two format copies differ"
    assert first in codes, f"format word {first:015b} is not a valid BCH code"
    ecl, mask = codes[first]
    assert ecl == 0, "expected level M"
    assert m[size - 8][8], "dark module missing"

    func = [[False] * size for _ in range(size)]

    def mark(x0: int, y0: int, w: int, h: int) -> None:
        for y in range(max(y0, 0), min(y0 + h, size)):
            for x in range(max(x0, 0), min(x0 + w, size)):
                func[y][x] = True

    mark(0, 0, 9, 9)
    mark(size - 8, 0, 8, 9)
    mark(0, size - 8, 9, 8)
    mark(6, 0, 1, size)
    mark(0, 6, size, 1)
    al = _ALIGN[ver]
    for ay in al:
        for ax in al:
            if (ax <= 8 and ay <= 8) or (ax <= 8 and ay >= size - 9) or (ax >= size - 9 and ay <= 8):
                continue
            mark(ax - 2, ay - 2, 5, 5)
    if ver >= 7:
        mark(size - 11, 0, 3, 6)
        mark(0, size - 11, 6, 3)
        bits = 0
        for i in range(18):
            bits |= int(m[i // 3][size - 11 + i % 3]) << i
        assert bits >> 12 == ver, "version information does not match the size"

    masks = [lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (y // 2 + x // 3) % 2 == 0,
             lambda x, y: (x * y) % 2 + (x * y) % 3 == 0, lambda x, y: ((x * y) % 2 + (x * y) % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + (x * y) % 3) % 2 == 0]
    bits_out: list[int] = []
    col = size - 1
    up = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for y in rows:
            for x in (col, col - 1):
                if not func[y][x]:
                    bits_out.append(int(m[y][x] ^ masks[mask](x, y)))
        up = not up
        col -= 2
    total, ecc_len, groups = _M_BLOCKS[ver]
    codewords = [int("".join(map(str, bits_out[i:i + 8])), 2) for i in range(0, total * 8, 8)]
    sizes = [d for n, d in groups for _ in range(n)]
    blocks: list[list[int]] = [[] for _ in sizes]
    k = 0
    for i in range(max(sizes)):
        for b, n in enumerate(sizes):
            if i < n:
                blocks[b].append(codewords[k])
                k += 1
    for _ in range(ecc_len):
        for b in blocks:
            b.append(codewords[k])
            k += 1
    data: list[int] = []
    for b, n in zip(blocks, sizes):
        assert _syndromes_zero(b, ecc_len), "a Reed-Solomon block does not check out"
        data.extend(b[:n])
    stream = "".join(f"{c:08b}" for c in data)
    assert stream[:4] == "0100", "expected byte mode"
    count_len = 8 if ver <= 9 else 16
    n = int(stream[4:4 + count_len], 2)
    pos = 4 + count_len
    return bytes(int(stream[pos + 8 * i:pos + 8 * i + 8], 2) for i in range(n))


class TestQrEncoder(unittest.TestCase):
    def test_capacities_match_the_standard(self) -> None:
        for ver, (total, ecc, groups) in _M_BLOCKS.items():
            self.assertEqual(qr._raw_data_modules(ver) // 8, total, ver)
            self.assertEqual(qr.data_capacity(ver), sum(n * d for n, d in groups), ver)
            self.assertEqual(qr._ECC_PER_BLOCK_M[ver], ecc, ver)
        self.assertEqual([qr.byte_capacity(v) for v in (1, 7, 10, 40)], [14, 122, 213, 2331])

    def test_alignment_positions_match_the_standard(self) -> None:
        for ver, expected in _ALIGN.items():
            self.assertEqual(qr._alignment_positions(ver, ver * 4 + 17), expected, ver)

    def test_round_trips_through_an_independent_decoder(self) -> None:
        rnd = random.Random(1234)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \n[]:."
        seen_versions = set()
        for n in (0, 1, 14, 15, 26, 27, 84, 85, 122, 123, 213, 214, 250, 300, 331, 332, 400, 666, 1125):
            text = "".join(rnd.choice(alphabet) for _ in range(n))
            m = qr.encode(text)
            seen_versions.add((len(m) - 17) // 4)
            self.assertEqual(_decode(m), text.encode(), f"{n} bytes")
        self.assertTrue({1, 2, 7, 10, 13, 20, 27} <= seen_versions, seen_versions)

    def test_a_wireguard_config_fits_and_decodes(self) -> None:
        conf = ("[Interface]\nPrivateKey = " + "A" * 43 + "=\nAddress = 10.77.0.2/32\n[Peer]\nPublicKey = " + "B" * 43
                + "=\nPresharedKey = " + "C" * 43 + "=\nEndpoint = myhome.duckdns.org:51820\nAllowedIPs = 10.77.0.1/32\n"
                "PersistentKeepalive = 25\n")
        m = qr.encode(conf)
        self.assertLessEqual(len(m), 77)  # version 15 or smaller: easy to scan from a laptop screen
        self.assertEqual(_decode(m), conf.encode())

    def test_too_much_data_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            qr.encode(b"x" * 3000)

    def test_renderings(self) -> None:
        m = qr.encode("hi")
        svg = qr.to_svg(m)
        self.assertTrue(svg.startswith("<svg") and 'viewBox="0 0 29 29"' in svg)
        term = qr.to_terminal(m)
        self.assertEqual(len(term.splitlines()), (21 + 4 + 1) // 2)
        self.assertIn("\x1b[97;40m", term)


if __name__ == "__main__":
    unittest.main()
