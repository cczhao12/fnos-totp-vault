#!/usr/bin/env bash
#
# 本地 / CI 通用打包脚本：用 musl-gcc 编译 x86_64 静态 C 二进制，生成图标，再打成 fpk
#   用法：./scripts/build.sh            生成未签名 fpk（本地调试用）
#         ./scripts/build.sh --sign     使用开发者证书签名（需 fnpack cert import 过）
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FNPACK_VERSION="${FNPACK_VERSION:-1.3.4}"
TOOLS_DIR="$ROOT/.tools"
DIST_DIR="$ROOT/dist"

SIGN_ARGS="--nosign"
if [ "${1:-}" = "--sign" ]; then
    SIGN_ARGS=""
fi

VERSION=$(sed -n 's/^version[[:space:]]*=[[:space:]]*//p' fpk/manifest | head -n 1 | tr -d '[:space:]')
APPNAME=$(sed -n 's/^appname[[:space:]]*=[[:space:]]*//p' fpk/manifest | head -n 1 | tr -d '[:space:]')
PLATFORM=$(sed -n 's/^platform[[:space:]]*=[[:space:]]*//p' fpk/manifest | head -n 1 | tr -d '[:space:]')

echo "==> 打包 $APPNAME $VERSION ($PLATFORM)"

# ---------- 准备 C 编译器（musl 静态链接，二进制约 80KB） ----------
if [ -n "${MUSL_CC:-}" ]; then
    CC_BIN="$MUSL_CC"
elif command -v musl-gcc >/dev/null 2>&1; then
    CC_BIN="musl-gcc"
elif command -v gcc >/dev/null 2>&1; then
    CC_BIN="gcc"
    echo "提示：未找到 musl-gcc，退回 gcc -static（二进制会大很多，建议安装 musl-tools）" >&2
else
    echo "未找到 C 编译器，请先安装 musl-tools（Debian/Ubuntu：apt-get install musl-tools）" >&2
    exit 1
fi
echo "==> 编译器：$CC_BIN ($("$CC_BIN" --version | head -n 1))"

# ---------- 准备 fnpack ----------
mkdir -p "$TOOLS_DIR"
FNPACK="$TOOLS_DIR/fnpack"
if [ ! -x "$FNPACK" ]; then
    case "$(uname -s)-$(uname -m)" in
        Linux-x86_64)  ARCH=linux-amd64 ;;
        Linux-aarch64) ARCH=linux-arm ;;
        Darwin-arm64)  ARCH=darwin-arm64 ;;
        Darwin-x86_64) ARCH=darwin-amd64 ;;
        *) echo "不支持的平台：$(uname -s) $(uname -m)" >&2; exit 1 ;;
    esac
    URL="https://static2.fnnas.com/fnpack/fnpack-${FNPACK_VERSION}-${ARCH}"
    echo "==> 下载 fnpack：$URL"
    curl -fsSL "$URL" -o "$FNPACK"
    chmod +x "$FNPACK"
fi

# ---------- 生成图标、fpk 所需 JSON 与内嵌 HTML 头 ----------
python3 scripts/gen_icon.py
python3 scripts/gen_fpk_json.py
python3 scripts/gen_html.py

# ---------- 清理垃圾文件 ----------
find fpk -name '__pycache__' -type d -prune -exec rm -rf {} + 2>/dev/null || true
find fpk -name '*.pyc' -delete 2>/dev/null || true
find fpk -name '.DS_Store' -delete 2>/dev/null || true
rm -f fpk/app/server/totpvault-linux-amd64

# ---------- 编译（只出 x86_64 / amd64 静态二进制） ----------
mkdir -p fpk/app/server
echo "==> 编译 linux/amd64（静态链接）"
"$CC_BIN" -std=c99 -Os -static -s -fno-ident \
    -ffunction-sections -fdata-sections \
    -fno-asynchronous-unwind-tables -fno-unwind-tables \
    -Wl,--gc-sections \
    -I src src/main.c -o fpk/app/server/totpvault-linux-amd64
chmod 755 fpk/app/server/totpvault-linux-amd64
ls -l fpk/app/server/totpvault-linux-amd64

# ---------- 打包前自检 ----------
python3 - <<'PY'
import json, pathlib, sys
bad = []
for p in pathlib.Path('fpk').rglob('*'):
    if p.is_file() and (p.name in ('privilege', 'resource', 'config') or p.parent.name == 'wizard'):
        try:
            json.loads(p.read_text(encoding='utf-8'))
        except Exception as e:
            bad.append(f'{p}: {e}')
if bad:
    print('\n'.join(bad)); sys.exit(1)
print('JSON 校验通过')
PY

for f in fpk/cmd/*; do
    [ -f "$f" ] || continue
    chmod +x "$f"
    bash -n "$f"
done
echo "生命周期脚本校验通过"

for f in fpk/ICON.PNG fpk/ICON_256.PNG fpk/app/ui/config fpk/app/ui/images/icon_64.png; do
    [ -f "$f" ] || { echo "缺少必需文件：$f" >&2; exit 1; }
done

# ---------- 打包 ----------
rm -rf "$DIST_DIR"
mkdir -p "$DIST_DIR"

if [ -n "$SIGN_ARGS" ]; then
    "$FNPACK" build $SIGN_ARGS --directory fpk
else
    echo "==> 使用已导入的开发者证书签名"
    "$FNPACK" build --directory fpk
fi

OUT="$DIST_DIR/${APPNAME}-${VERSION}-${PLATFORM}.fpk"
mv -f "${APPNAME}.fpk" "$OUT"
cp -f fpk/app/server/totpvault-linux-amd64 "$DIST_DIR/totpvault"
echo "==> 完成：$OUT"
ls -lh "$OUT" "$DIST_DIR/totpvault"