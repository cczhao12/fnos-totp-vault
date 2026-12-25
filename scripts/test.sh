#!/usr/bin/env bash
#
# 测试脚本：单元测试（ASan/UBSan）+ 真实二进制经 Unix Socket 的冒烟测试
#   用法：./scripts/test.sh [二进制路径，默认 dist 或 /tmp/totpvault]
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
SRC="$ROOT/src"

if [ ! -f "$SRC/index_html.h" ]; then
    python3 scripts/gen_html.py
fi

TMP="$(mktemp -d)"
PID=""
cleanup() {
    [ -n "$PID" ] && kill "$PID" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

echo "==> 单元测试（ASan + UBSan）"
CC_BIN="${CC:-cc}"
if ! "$CC_BIN" -fsanitize=address,undefined -x c - -o "$TMP/sancheck" <<<'int main(){return 0;}' 2>/dev/null; then
    echo "当前编译器不支持 sanitizer，改用普通编译运行单元测试"
    "$CC_BIN" -std=c99 -Wall -Wextra -Werror -O1 -I"$SRC" "$SRC/test.c" -o "$TMP/tpv_test"
    "$TMP/tpv_test"
else
    "$CC_BIN" -std=c99 -Wall -Wextra -Werror -O1 -g -fsanitize=address,undefined -I"$SRC" \
        "$SRC/test.c" -o "$TMP/tpv_test"
    ASAN_OPTIONS=detect_leaks=1 "$TMP/tpv_test"
fi

BIN="${1:-}"
if [ -z "$BIN" ]; then
    for cand in "$ROOT/dist/totpvault" /tmp/totpvault "$ROOT/fpk/app/server/totpvault-linux-amd64"; do
        if [ -x "$cand" ]; then BIN="$cand"; break; fi
    done
fi
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
    echo "未找到可执行文件，先运行 scripts/build.sh 或传入路径" >&2
    exit 1
fi
echo "==> 冒烟测试：$BIN ($(wc -c < "$BIN") 字节)"

SOCK="$TMP/app.sock"
TOTPVAULT_SOCKET="$SOCK" TOTPVAULT_DATA="$TMP/data" "$BIN" 2>"$TMP/app.log" &
PID=$!
for _ in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
if [ ! -S "$SOCK" ]; then
    echo "服务未创建 Socket：" >&2
    cat "$TMP/app.log" >&2
    exit 1
fi

BASE="http://localhost/app/totpvault"
c() { curl -s --unix-socket "$SOCK" "$@"; }
code() { c -o /dev/null -w '%{http_code}' "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

[ "$(code "$BASE/api/codes")" = 401 ] || fail "缺少网关身份头应返回 401"
[ "$(code -H 'X-Trim-Userid: ../x' "$BASE/api/codes")" = 401 ] || fail "非法身份头应返回 401"
[ "$(code -H 'X-Trim-Userid: 1000' "$BASE")" = 200 ] || fail "首页应返回 200"
[ "$(code -H 'X-Trim-Userid: 1000' "http://localhost/api/codes")" = 200 ] || fail "无前缀路径应兼容"
[ "$(code -H 'X-Trim-Userid: 1000' "$BASE/api/codes")" = 200 ] || fail "codes 应返回 200"
[ "$(code -H 'X-Trim-Userid: 1000' "$BASE/nope")" = 404 ] || fail "未知路径应返回 404"
[ "$(code -H 'X-Trim-Userid: 1000' -X POST "$BASE/api/codes")" = 405 ] || fail "错误方法应返回 405"

cat > "$TMP/backup.2fas" <<'JSON'
{"schemaVersion":1,"appVersionName":"5.0.0","services":[
 {"name":"GitHub","secret":"JBSWY3DPEHPK3PXP","otp":{"label":"github.com","account":"me","issuer":"GitHub","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}},
 {"name":"VW","secret":"KRSXG5CTMVRXEZLU","otp":{"label":"vw","account":"u","issuer":"VW","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}}
]}
JSON
# 不带自定义头的导入必须被拒（CSRF 防护）
[ "$(code -H 'X-Trim-Userid: 1000' -F "file=@$TMP/backup.2fas" "$BASE/api/import")" = 403 ] || fail "CSRF 防护应返回 403"

R="$(c -H 'X-Trim-Userid: 1000' -H 'X-Requested-With: totpvault' -F "file=@$TMP/backup.2fas" "$BASE/api/import")"
echo "$R" | grep -q '"imported":2' || fail "首次导入应导入 2 条：$R"
R="$(c -H 'X-Trim-Userid: 1000' -H 'X-Requested-With: totpvault' -F "file=@$TMP/backup.2fas" "$BASE/api/import")"
echo "$R" | grep -q '"imported":0' || fail "重复导入应去重：$R"

C1="$(c -H 'X-Trim-Userid: 1000' "$BASE/api/codes")"
echo "$C1" | grep -q '"count":2' || fail "账号 1000 应有 2 条：$C1"
echo "$C1" | grep -Eq '"code":"[0-9]{6}"' || fail "缺少当前动态码：$C1"
echo "$C1" | grep -Eq '"nextCode":"[0-9]{6}"' || fail "缺少下一个动态码：$C1"
echo "$C1" | grep -q '"issuer":"GitHub"' || fail "缺少 GitHub 条目：$C1"

C2="$(c -H 'X-Trim-Userid: 1001' "$BASE/api/codes")"
echo "$C2" | grep -q '"count":0' || fail "账号 1001 应为空（隔离失败）：$C2"

E="$(c -H 'X-Trim-Userid: 1000' "$BASE/api/export")"
echo "$E" | grep -q '"services"' || fail "导出缺少 services"
echo "$E" | grep -q 'GitHub' || fail "导出缺少条目"
echo "$E" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d["services"])==2' || fail "导出 JSON 校验失败"

# 导出再导入到另一个账号应能还原
echo "$E" > "$TMP/export.2fas"
R="$(c -H 'X-Trim-Userid: 1002' -H 'X-Requested-With: totpvault' -F "file=@$TMP/export.2fas" "$BASE/api/import")"
echo "$R" | grep -q '"imported":2' || fail "导出文件应可重新导入：$R"

# 删除条目
[ "$(code -H 'X-Trim-Userid: 1000' "$BASE/api/delete")" = 405 ] || fail "GET delete 应返回 405"
[ "$(code -H 'X-Trim-Userid: 1000' -H 'Content-Type: application/json' -d '{"index":0}' "$BASE/api/delete")" = 403 ] || fail "delete CSRF 防护应返回 403"
[ "$(code -H 'X-Trim-Userid: 1000' -H 'X-Requested-With: totpvault' -H 'Content-Type: application/json' -d 'oops' "$BASE/api/delete")" = 400 ] || fail "delete 非法请求体应返回 400"
[ "$(code -H 'X-Trim-Userid: 1000' -H 'X-Requested-With: totpvault' -H 'Content-Type: application/json' -d '{"index":9}' "$BASE/api/delete")" = 400 ] || fail "delete 越界下标应返回 400"
R="$(c -H 'X-Trim-Userid: 1000' -H 'X-Requested-With: totpvault' -H 'Content-Type: application/json' -d '{"index":1}' "$BASE/api/delete")"
echo "$R" | grep -q '"deleted":1' || fail "删除应返回 deleted:1：$R"
echo "$R" | grep -q '"total":1' || fail "删除后应剩 1 条：$R"
C1="$(c -H 'X-Trim-Userid: 1000' "$BASE/api/codes")"
echo "$C1" | grep -q '"count":1' || fail "删除后账号 1000 应剩 1 条：$C1"
echo "$C1" | grep -q 'GitHub' || fail "应保留 GitHub：$C1"
if echo "$C1" | grep -q '"issuer":"VW"'; then fail "VW 应已删除：$C1"; fi
E1="$(c -H 'X-Trim-Userid: 1000' "$BASE/api/export")"
echo "$E1" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert len(d["services"])==1 and "VW" not in json.dumps(d, ensure_ascii=False)' || fail "导出应只剩 1 条且不含 VW"
C5="$(c -H 'X-Trim-Userid: 1002' "$BASE/api/codes")"
echo "$C5" | grep -q '"count":2' || fail "删除不应影响账号 1002：$C5"
C4="$(c -H 'X-Trim-Userid: 1001' "$BASE/api/codes")"
echo "$C4" | grep -q '"count":0' || fail "账号 1001 应仍为空：$C4"

# 旧版全局 vault.json 迁移给首个访问账号
kill "$PID" 2>/dev/null || true
wait "$PID" 2>/dev/null || true
rm -rf "$TMP/data2"
mkdir -p "$TMP/data2"
cp "$TMP/backup.2fas" "$TMP/data2/vault.json"
TOTPVAULT_SOCKET="$SOCK" TOTPVAULT_DATA="$TMP/data2" "$BIN" 2>>"$TMP/app.log" &
PID=$!
for _ in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
C3="$(c -H 'X-Trim-Userid: 1000' "$BASE/api/codes")"
echo "$C3" | grep -q '"count":2' || fail "旧版 vault.json 未迁移：$C3"
C4="$(c -H 'X-Trim-Userid: 1001' "$BASE/api/codes")"
echo "$C4" | grep -q '"count":0' || fail "迁移后不应被其他账号看到：$C4"

# 确认没有监听任何 TCP 端口
if command -v ss >/dev/null 2>&1 && ss -ltnH 2>/dev/null | grep -q ':'"$( [ -n "${TOTPVAULT_PORT:-}" ] && echo "$TOTPVAULT_PORT" || echo 8320 )"' '; then
    fail "不应监听 TCP 端口"
fi

echo "==> 进程资源占用"
grep -E 'VmRSS|VmHWM|VmSize' "/proc/$PID/status" 2>/dev/null | sed 's/^/    /' || true
grep -E '^Rss:' "/proc/$PID/smaps_rollup" 2>/dev/null | sed 's/^/    smaps /' || true

echo "==> 全部通过"