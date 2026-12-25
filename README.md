# TOTP 备份箱（fnOS）

极简的飞牛 fnOS 动态码应用：**导入未加密的 2FAS（`.2fas`）备份后，直接显示动态码；支持把备份导出。**

- 平台：x86_64（amd64）
- 实现：单个 Go 静态二进制，仅标准库，无任何第三方依赖、无前端框架、无数据库
- 存储：合并后的 `.2fas` 存在应用数据目录的 `vault.json` 里；导出即标准 `.2fas`

## 功能

- **导入**：选 `.2fas` 文件上传，自动合并（同一条目重复导入不会重复出现）。
- **看码**：手机式纵向单列卡片（桌面窗口同样居中限制 460px 宽，可拉小窗口），同时显示**当前动态码**和**下一个 30 秒动态码**，带倒计时进度条，到期自动刷新。
- **复制**：单击动态码即可复制到剪贴板（兼容 http 内网地址与飞牛 iframe 环境）。
- **导出**：一键下载 `.2fas` 备份，可导回 2FAS 或其他支持该格式的应用。

支持 2FAS 中 TOTP 条目的 `SHA1 / SHA256 / SHA512`、6–10 位、自定义周期。

## 限制（请务必知道）

- 只支持**未加密**的 `.2fas` 备份（`services` 为明文数组）。带 `servicesEncrypted` 的加密备份会被拒绝。
- 不支持 HOTP（计数器型）条目，会在卡片上提示。
- 应用**没有登录鉴权**。请只在可信内网访问，或自行限制端口暴露。

## 安装

1. 到 [Actions](../../actions) 打开最近一次成功的 **Build FPK**，下载产物里的 `totpvault-1.2.1-x86.fpk`（或到 Releases 下 `v1.2.1` 取）。
2. 飞牛桌面 → 应用中心 → 左下角「手动安装」→ 上传该 `.fpk`。
3. 直接确认安装即可（端口固定为 `8320`，不需要填写）。
4. 桌面出现「TOTP 备份箱」图标，打开后导入备份即可。

## 本地开发

```bash
cd src
go test ./...         # 含 RFC 6238 向量测试
go run .              # 默认端口 8320，数据写到 ./vault
TRIM_SERVICE_PORT=9000 TOTPVAULT_DATA=./vault go run .
```

打包（需要 Go 1.22+、python3）：

```bash
./scripts/build.sh            # 未签名 fpk，产物在 dist/
./scripts/build.sh --sign     # 用已导入的开发者证书签名
```

## 目录结构

```
src/main.go       全部后端（.2fas 解析、TOTP 计算、导入/导出接口）
src/main_test.go  RFC 6238 测试向量与解析测试
src/index.html    全部前端（单页、原生 JS、无依赖）
fpk/              飞牛应用包工程（manifest / cmd 生命周期脚本）
scripts/          build.sh 打包脚本，gen_icon.py 生成图标，gen_fpk_json.py 生成 fpk 所需的 JSON
.github/workflows/build.yml   CI：测试 + 编译 + 打包 + 上传 fpk
```

仓库里不提交二进制与 JSON 配置文件：`fpk/ICON*.PNG`、`fpk/app/ui/`、`fpk/config/`、`fpk/wizard/` 全部在打包时由 `scripts/` 下的脚本生成。