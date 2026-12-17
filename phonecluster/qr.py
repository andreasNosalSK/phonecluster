"""A small QR code encoder (byte mode, error correction level M), standard library only.

Used to show WireGuard client configs as a code the WireGuard phone app can scan
(`pc remote add`, dashboard "Remote access" card). Follows ISO/IEC 18004: Reed-Solomon
over GF(256), all eight masks scored with the standard penalty rules.
"""

from __future__ import annotations

# Error-correction codewords per block and number of blocks, level M, versions 1-40 (index 0 unused).
_ECC_PER_BLOCK_M = (
    -1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
    26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
)
_BLOCKS_M = (
    -1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
    17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
)
_FORMAT_ECL_M = 0  # format-information bits for level M


def _raw_data_modules(ver: int) -> int:
    """Modules left for data and error correction once the function patterns are drawn."""
    result = (16 * ver + 128) * ver + 64
    if ver >= 2:
        num_align = ver // 7 + 2
        result -= (25 * num_align - 10) * num_align - 55
        if ver >= 7:
            result -= 36
    return result


def data_capacity(ver: int) -> int:
    """Data codewords (bytes) a version holds at level M."""
    return _raw_data_modules(ver) // 8 - _ECC_PER_BLOCK_M[ver] * _BLOCKS_M[ver]


def byte_capacity(ver: int) -> int:
    """Payload bytes a version holds in byte mode at level M."""
    header_bits = 4 + (8 if ver <= 9 else 16)
    return (data_capacity(ver) * 8 - header_bits) // 8


# --------------------------------------------------------------------------- Reed-Solomon over GF(256)


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in reversed(range(8)):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: bytes | list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


# --------------------------------------------------------------------------- the symbol


def _alignment_positions(ver: int, size: int) -> list[int]:
    if ver == 1:
        return []
    num_align = ver // 7 + 2
    step = 26 if ver == 32 else (ver * 4 + num_align * 2 + 1) // (num_align * 2 - 2) * 2
    result = [size - 7 - i * step for i in range(num_align - 1)] + [6]
    return list(reversed(result))


def _mask_bit(mask: int, x: int, y: int) -> bool:
    if mask == 0:
        return (x + y) % 2 == 0
    if mask == 1:
        return y % 2 == 0
    if mask == 2:
        return x % 3 == 0
    if mask == 3:
        return (x + y) % 3 == 0
    if mask == 4:
        return (x // 3 + y // 2) % 2 == 0
    if mask == 5:
        return x * y % 2 + x * y % 3 == 0
    if mask == 6:
        return (x * y % 2 + x * y % 3) % 2 == 0
    return ((x + y) % 2 + x * y % 3) % 2 == 0


class _Symbol:
    def __init__(self, ver: int) -> None:
        self.ver = ver
        self.size = ver * 4 + 17
        self.modules = [[False] * self.size for _ in range(self.size)]
        self.is_function = [[False] * self.size for _ in range(self.size)]

    def set_function(self, x: int, y: int, dark: bool) -> None:
        self.modules[y][x] = dark
        self.is_function[y][x] = True

    def draw_function_patterns(self) -> None:
        size = self.size
        for i in range(size):
            self.set_function(6, i, i % 2 == 0)
            self.set_function(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < size and 0 <= y < size:
                        self.set_function(x, y, max(abs(dx), abs(dy)) not in (2, 4))
        pos = _alignment_positions(self.ver, size)
        last = len(pos) - 1
        for i, ay in enumerate(pos):
            for j, ax in enumerate(pos):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue  # these overlap the finder patterns
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set_function(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)
        self.draw_format_bits(0)  # reserves the area; redrawn with the real mask later
        self.draw_version()

    def draw_format_bits(self, mask: int) -> None:
        data = _FORMAT_ECL_M << 3 | mask
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = (data << 10 | rem) ^ 0x5412
        size = self.size

        def bit(i: int) -> bool:
            return (bits >> i) & 1 != 0

        for i in range(6):
            self.set_function(8, i, bit(i))
        self.set_function(8, 7, bit(6))
        self.set_function(8, 8, bit(7))
        self.set_function(7, 8, bit(8))
        for i in range(9, 15):
            self.set_function(14 - i, 8, bit(i))
        for i in range(8):
            self.set_function(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set_function(8, size - 15 + i, bit(i))
        self.set_function(8, size - 8, True)  # the dark module

    def draw_version(self) -> None:
        if self.ver < 7:
            return
        rem = self.ver
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = self.ver << 12 | rem
        for i in range(18):
            dark = (bits >> i) & 1 != 0
            a = self.size - 11 + i % 3
            b = i // 3
            self.set_function(a, b, dark)
            self.set_function(b, a, dark)

    def draw_codewords(self, data: list[int]) -> None:
        size = self.size
        i = 0
        total = len(data) * 8
        right = size - 1
        while right >= 1:
            if right == 6:
                right = 5
            upward = ((right + 1) & 2) == 0
            for vert in range(size):
                y = size - 1 - vert if upward else vert
                for j in range(2):
                    x = right - j
                    if not self.is_function[y][x] and i < total:
                        self.modules[y][x] = (data[i >> 3] >> (7 - (i & 7))) & 1 != 0
                        i += 1
            right -= 2

    def apply_mask(self, mask: int) -> None:
        for y in range(self.size):
            row, func = self.modules[y], self.is_function[y]
            for x in range(self.size):
                if not func[x] and _mask_bit(mask, x, y):
                    row[x] = not row[x]

    def penalty(self) -> int:
        size, m = self.size, self.modules
        score = 0
        lines = [m[y] for y in range(size)] + [[m[y][x] for y in range(size)] for x in range(size)]
        finder_a = [True, False, True, True, True, False, True, False, False, False, False]
        finder_b = finder_a[::-1]
        for line in lines:
            run_color, run_len = line[0], 1
            for v in line[1:]:
                if v == run_color:
                    run_len += 1
                else:
                    if run_len >= 5:
                        score += 3 + (run_len - 5)
                    run_color, run_len = v, 1
            if run_len >= 5:
                score += 3 + (run_len - 5)
            padded = [False] * 4 + list(line) + [False] * 4  # the quiet zone counts as light
            for k in range(len(padded) - 10):
                window = padded[k:k + 11]
                if window == finder_a or window == finder_b:
                    score += 40
        for y in range(size - 1):
            for x in range(size - 1):
                c = m[y][x]
                if c == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    score += 3
        dark = sum(sum(1 for v in row if v) for row in m)
        total = size * size
        k = (abs(dark * 20 - total * 10) + total - 1) // total - 1
        score += max(k, 0) * 10
        return score


def _split_and_interleave(ver: int, data: list[int]) -> list[int]:
    num_blocks = _BLOCKS_M[ver]
    ecc_len = _ECC_PER_BLOCK_M[ver]
    raw_codewords = _raw_data_modules(ver) // 8
    num_short = num_blocks - raw_codewords % num_blocks
    short_len = raw_codewords // num_blocks
    divisor = _rs_divisor(ecc_len)
    blocks_data: list[list[int]] = []
    blocks_ecc: list[list[int]] = []
    k = 0
    for i in range(num_blocks):
        n = short_len - ecc_len + (0 if i < num_short else 1)
        chunk = data[k:k + n]
        k += n
        blocks_data.append(chunk)
        blocks_ecc.append(_rs_remainder(chunk, divisor))
    out: list[int] = []
    for i in range(max(len(b) for b in blocks_data)):
        for b in blocks_data:
            if i < len(b):
                out.append(b[i])
    for i in range(ecc_len):
        for b in blocks_ecc:
            out.append(b[i])
    assert len(out) == raw_codewords
    return out


def encode(payload: bytes | str) -> list[list[bool]]:
    """Encode `payload` as a QR code; returns rows of modules (True = dark), without the quiet zone."""
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    ver = next((v for v in range(1, 41) if byte_capacity(v) >= len(data)), 0)
    if not ver:
        raise ValueError(f"{len(data)} bytes is too much for one QR code (at most {byte_capacity(40)})")
    bits: list[int] = []

    def put(value: int, length: int) -> None:
        bits.extend((value >> i) & 1 for i in reversed(range(length)))

    put(0b0100, 4)  # byte mode
    put(len(data), 8 if ver <= 9 else 16)
    for b in data:
        put(b, 8)
    capacity_bits = data_capacity(ver) * 8
    put(0, min(4, capacity_bits - len(bits)))
    put(0, -len(bits) % 8)
    codewords = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = 0xEC
    while len(codewords) < data_capacity(ver):
        codewords.append(pad)
        pad ^= 0xEC ^ 0x11

    sym = _Symbol(ver)
    sym.draw_function_patterns()
    sym.draw_codewords(_split_and_interleave(ver, codewords))
    best_mask, best_score = 0, None
    for mask in range(8):
        sym.apply_mask(mask)
        sym.draw_format_bits(mask)
        score = sym.penalty()
        if best_score is None or score < best_score:
            best_mask, best_score = mask, score
        sym.apply_mask(mask)  # XOR again undoes it
    sym.apply_mask(best_mask)
    sym.draw_format_bits(best_mask)
    return sym.modules


def to_terminal(modules: list[list[bool]], border: int = 2) -> str:
    """Render with half-block characters, two module rows per text line.

    Colors are set explicitly (white on black), so the code scans on light and dark terminals alike.
    """
    size = len(modules)

    def dark(x: int, y: int) -> bool:
        return 0 <= x < size and 0 <= y < size and modules[y][x]

    lines = []
    for y in range(-border, size + border, 2):
        chars = []
        for x in range(-border, size + border):
            top, bottom = not dark(x, y), not dark(x, y + 1)  # True = light
            chars.append("█" if top and bottom else "▀" if top else "▄" if bottom else " ")
        lines.append("\x1b[97;40m" + "".join(chars) + "\x1b[0m")
    return "\n".join(lines)


def to_svg(modules: list[list[bool]], border: int = 4) -> str:
    """Render as a standalone SVG (black on white), one path for all dark modules."""
    size = len(modules)
    dim = size + border * 2
    parts = []
    for y, row in enumerate(modules):
        for x, v in enumerate(row):
            if v:
                parts.append(f"M{x + border},{y + border}h1v1h-1z")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {dim} {dim}" shape-rendering="crispEdges">'
        f'<rect width="100%" height="100%" fill="#fff"/><path d="{"".join(parts)}" fill="#000"/></svg>'
    )
