#!/usr/bin/env python3
"""生成 fpk 里需要的 JSON 文件（privilege / resource / ui config / wizard）。

这些文件内容固定，由脚本生成，仓库里不直接提交 JSON 文件。
用法：python3 scripts/gen_fpk_json.py
"""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
FPK = ROOT / "fpk"

PRIVILEGE = {
    "defaults": {
        "run-as": "package"
    }
}

RESOURCE = {}

UI_CONFIG = {
    ".url": {
        "totpvault.Application": {
            "title": "TOTP 备份箱",
            "icon": "images/icon_{0}.png",
            "type": "iframe",
            "protocol": "http",
            "port": "8320",
            "url": "/",
            "allUsers": False,
            "control": {
                "accessPerm": "readonly"
            }
        }
    }
}

WIZARD_INSTALL = [
    {
        "stepTitle": "TOTP 备份箱",
        "items": [
            {
                "type": "tips",
                "helpText": "安装后桌面会出现「TOTP 备份箱」图标。打开并导入未加密的 <b>.2fas</b> 备份后即可看到当前和下一个动态码，点击即可复制，也可随时导出备份。应用固定使用端口 <b>8320</b>，无需填写。"
            }
        ]
    }
]

WIZARD_UNINSTALL = [
    {
        "stepTitle": "卸载 TOTP 备份箱",
        "items": [
            {
                "type": "tips",
                "helpText": "卸载前请先导出需要的 .2fas 备份。已导入的备份文件保留在应用数据目录中，重新安装后仍在。"
            }
        ]
    }
]


def write(rel, obj):
    path = FPK / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
    path.write_text(text, encoding="utf-8")
    print(f"==> {path.relative_to(ROOT)}")


def main():
    write("config/privilege", PRIVILEGE)
    write("config/resource", RESOURCE)
    write("app/ui/config", UI_CONFIG)
    write("wizard/install", WIZARD_INSTALL)
    write("wizard/uninstall", WIZARD_UNINSTALL)


if __name__ == "__main__":
    main()
