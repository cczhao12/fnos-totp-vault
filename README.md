# TOTP 备份箱（fnOS）

一个极简的飞牛 fnOS 应用：**只做 2FAS（`.2fas`）备份的导入和导出，不生成验证码。**

用途：极端情况下（手机丢失 / 2FAS 不可用）能从 NAS 上取回 TOTP 备份文件。

- 平台：x86_64（amd64）
- 运行时：单个 Go 静态二进制，无任何第三方依赖
- 存储：导入的 `.2fas` **原样**保存在 `/var/apps/totpvault/var/vault/`，导出即原文件

## 限制（请务必知道）

- 只支持**未加密**的 `.2fas` 备份（`services` 为明文数组）。带 `servicesEncrypted` 的加密备份会被拒绝。
- 应用**没有登录鉴权**，且密钥在页面上可点开查看。请只在可信内网访问，或自行限制端口暴露。
- 不生成 TOTP 验证码，不做备份合并，只做原样存取。

## 安装

1. 到 [Actions](../../actions) 打开最近一次成功的 **Build FPK**，下载产物里的 `totpvault-1.0.0-x86.fpk`。
2. 飞牛桌面 → 应用中心 → 左下角「手动安装」→ 上传该 `.fpk`。
3. 安装向导里填服务端口（默认 `8320`）。
4. 桌面出现「TOTP 备份箱」图标，点开即用。

打 `v*` tag（例如 `v1.0.0`）会自动发 Release，fpk 挂在 Release 里。

## 使用

- **导入**：选 `.2fas` 文件 → 点「导入 .2fas」，文件原样落盘，页面列出其中的条目（发行方 / 账号 / 密钥 / 参数）。
- **导出**：点文件名下方的「导出下载」，拿到与导入时完全一致的原文件。
- **删除**：点「删除」（建议先导出）。

## 本地开发

```bash
cd src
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
src/main.go      全部后端逻辑（仅标准库）
src/index.html   全部前端（单页，原生 JS）
fpk/             飞牛应用包工程（manifest / cmd 生命周期脚本）
scripts/         build.sh 打包脚本，gen_icon.py 生成图标，gen_fpk_json.py 生成 fpk 所需的 JSON
.github/workflows/build.yml   CI：编译 + 打包 + 上传 fpk
```

仓库里不提交二进制与 JSON 配置文件：`fpk/ICON*.PNG`、`fpk/app/ui/`、`fpk/config/`、`fpk/wizard/` 全部在打包时由 `scripts/` 下的脚本生成。
