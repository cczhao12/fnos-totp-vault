#!/usr/bin/env python3
"""生成应用图标（纯标准库，不依赖 Pillow）。

用法：python3 scripts/gen_icon.py
输出：fpk/ICON.PNG、fpk/ICON_256.PNG、fpk/app/ui/images/icon_64.png、icon_256.png
"""
import pathlib
import struct
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BG = (47, 111, 237)      # 背景蓝
FG = (255, 255, 255)     # 白色圆环与圆点
SS = 3                   # 超采样倍数，用于抗锯齿


def sample(x, y, size):
    """返回 (r,g,b,a)，x/y 为 0..1 的归一化坐标。"""
    r = 0.22  # 圆角半径
    # 圆角矩形判断
    dx = max(r - x, 0, x - (1 - r))
    dy = max(r - y, 0, y - (1 - r))
    if dx * dx + dy * dy > r * r:
        return (0, 0, 0, 0)
    cx, cy = 0.5, 0.5
    d = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
    if 0.22 <= d <= 0.31 or d <= 0.09:  # 圆环 + 圆心
        return FG + (255,)
    return BG + (255,)


def render(size):
    rows = []
    for py in range(size):
        row = bytearray([0])  # 每行的 filter 类型：None
        for px in range(size):
            acc = [0, 0, 0, 0]
            for sy in range(SS):
                for sx in range(SS):
                    r, g, b, a = sample((px + (sx + 0.5) / SS) / size,
                                        (py + (sy + 0.5) / SS) / size, size)
                    acc[0] += r * a
                    acc[1] += g * a
                    acc[2] += b * a
                    acc[3] += a
            n = SS * SS
            if acc[3] == 0:
                row += bytes((0, 0, 0, 0))
            else:
                row += bytes((acc[0] // acc[3], acc[1] // acc[3],
                              acc[2] // acc[3], acc[3] // n))
        rows.append(bytes(row))
    return b"".join(rows)


def chunk(tag, data):
    return (struct.pack(">I", len(data)) + tag + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


def write_png(path, size):
    raw = render(size)
    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 9))
           + chunk(b"IEND", b""))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(png)
    print(f"==> {path.relative_to(ROOT)} ({size}x{size}, {len(png)} bytes)")


def main():
    write_png(ROOT / "fpk" / "ICON.PNG", 64)
    write_png(ROOT / "fpk" / "ICON_256.PNG", 256)
    write_png(ROOT / "fpk" / "app" / "ui" / "images" / "icon_64.png", 64)
    write_png(ROOT / "fpk" / "app" / "ui" / "images" / "icon_256.png", 256)


if __name__ == "__main__":
    main()
