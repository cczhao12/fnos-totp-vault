# TOTP 备份箱（fnOS）

极简的飞牛 fnOS 动态码应用：**导入未加密的 2FAS（`.2fas`）备份后，直接显示动态码；支持删除条目和导出备份。**

- 平台：x86_64（amd64）
- 实现：**单文件 C99（`src/main.c`），零第三方依赖**，musl 静态链接，二进制约 **84 KB**；无运行时、无 GC、无前端框架、无数据库
- 访问：**仅走飞牛统一网关**（`gatewayPrefix=/app/totpvault` + Unix Socket `app.sock`），**不监听任何 TCP 端口**，复用飞牛 5666/5667 访问入口与 NAS 登录态
- 隔离：从网关注入的 `X-Trim-Userid` 取当前飞牛账号，每个账号的数据独立保存在 `vault/users/<uid>/vault.json`（0600），互相不可见
- 存储：合并后的 `.2fas` 数据；导出即标准 `.2fas`

## 资源占用（Ubuntu 22.04 x86_64 实测）

| 项目 | 数值 |
|---|---|
| 静态二进制大小 | 约 84 KB（Go 版 1.3.0 为 6.7 MB） |
| 虚拟地址空间 VmSize | 约 268 KB（Go 版 1.2 GB） |
| 常驻内存 Rss（`smaps_rollup`） | 约 50–140 KB（沙箱内两次测量；真实 NAS 上以实际为准） |
| fpk 安装包 | 约 54 KB（Go 版 1.3.0 为 2.9 MB） |
| 线程数 | 1 |

## 功能

- **导入**：选 `.2fas` 文件上传，自动合并（同一条目重复导入不会重复出现）。
- **看码**：手机式纵向单列卡片（桌面窗口同样居中限制 460px 宽，可拉小窗口），同时显示**当前动态码**和**下一个 30 秒动态码**，带倒计时进度条，到期自动刷新。
- **复制**：单击动态码即可复制到剪贴板（兼容 http 内网地址与飞牛 iframe 环境）。
- **删除**：卡片右上角「删除」，确认后删除该条目（仅当前账号数据，删除后需重新导入备份才能恢复）。
- **导出**：一键下载 `.2fas` 备份，可导回 2FAS 或其他支持该格式的应用。

支持 2FAS 中 TOTP 条目的 `SHA1 / SHA256 / SHA512`、6–10 位、自定义周期。

## 限制（请务必知道）

- 只支持**未加密**的 `.2fas` 备份（`services` 为明文数组）。带 `servicesEncrypted` 的加密备份会被拒绝。
- 不支持 HOTP（计数器型）条目，会在卡片上提示。
- 必须通过飞牛桌面图标（统一网关）打开；接口要求网关转发的 `X-Trim-Userid`，直接访问 Socket 不带身份头会返回 401。

## 安装 / 升级

1. 到 [Actions](../../actions) 打开最近一次成功的 **Build FPK**，下载产物里的 `totpvault-2.1.0-x86.fpk`（或到 Releases 下 `v2.1.0` 取）。
2. 飞牛桌面 → 应用中心 → 左下角「手动安装」→ 上传该 `.fpk`（已装 1.2.x / 1.3.0 / 2.0.0 可直接覆盖升级）。
3. 安装/升级都不需要填写端口。
4. 桌面出现「TOTP 备份箱」图标，打开即可。升级后首次打开时，旧版 `vault/vault.json` 会自动迁移给当前飞牛账号。

> 从 1.2.x 升级后不再监听 8320 端口；如果之前在防火墙放行过 8320，可以撤掉。

## 本地开发

```bash
python3 scripts/gen_html.py          # 生成内嵌网页头 src/index_html.h
./scripts/test.sh dist/totpvault     # 单元测试（ASan/UBSan）+ Unix Socket 冒烟测试
```

手动调试：

```bash
musl-gcc -std=c99 -Os -static -s -Isrc src/main.c -o /tmp/totpvault
TOTPVAULT_SOCKET=/tmp/totpvault.sock TOTPVAULT_DATA=./vault /tmp/totpvault
curl --unix-socket /tmp/totpvault.sock -H 'X-Trim-Userid: 1000' http://localhost/app/totpvault/api/codes
```

打包（需要 gcc/musl-tools、python3、curl）：

```bash
./scripts/build.sh            # 未签名 fpk，产物在 dist/
./scripts/build.sh --sign     # 用已导入的开发者证书签名
```

## 目录结构

```
src/main.c        全部后端（SHA1/256/512、HMAC、base32、极简 JSON 解析、.2fas 解析、导入/导出/删除、Unix Socket HTTP 服务）
src/test.c        单元测试（哈希向量、RFC 6238 向量、解析、账号隔离与迁移、导入去重、删除）
src/index.html    全部前端（单页、原生 JS、无依赖）
src/index_html.h  由 scripts/gen_html.py 生成的内嵌网页头（不提交）
fpk/              飞牛应用包工程（manifest / cmd 生命周期脚本）
scripts/          build.sh 打包脚本，test.sh 测试脚本，gen_icon.py 图标，gen_fpk_json.py 生成 fpk JSON，gen_html.py 内嵌网页
.github/workflows/build.yml   CI：安装 musl-tools + 测试 + 编译打包 + 上传 fpk
```

仓库里不提交二进制与生成文件：`src/index_html.h`、`fpk/ICON*.PNG`、`fpk/app/ui/`、`fpk/config/`、`fpk/wizard/` 全部在打包时由 `scripts/` 下的脚本生成。