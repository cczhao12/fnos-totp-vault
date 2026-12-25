#!/usr/bin/env python3
"""把 src/index.html 转成 C 头文件 src/index_html.h，供 main.c 内嵌进二进制。

用法：python3 scripts/gen_html.py
"""
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
src = (ROOT / "src" / "index.html").read_bytes()
out = ROOT / "src" / "index_html.h"

lines = [
    "/* 由 scripts/gen_html.py 从 src/index.html 生成，请勿手改 */",
    "#ifndef INDEX_HTML_H",
    "#define INDEX_HTML_H",
    "static const unsigned char INDEX_HTML[] = {",
]
for i in range(0, len(src), 16):
    lines.append("    " + ",".join(f"0x{b:02x}" for b in src[i : i + 16]) + ",")
lines.append("};")
lines.append(f"#define INDEX_HTML_LEN {len(src)}")
lines.append("#endif")
out.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"==> {out.relative_to(ROOT)} ({len(src)} bytes)")