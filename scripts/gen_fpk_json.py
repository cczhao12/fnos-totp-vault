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
            "port": "${wizard_port}",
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
                "helpText": "安装后桌面会出现「TOTP 备份箱」图标。打开并导入未加密的 <b>.2fas</b> 备份后即可直接看到动态码，随时可把备份导出。本应用<b>只做看码与备份存取</b>，没有多余功能。"
            },
            {
                "type": "text",
                "field": "wizard_port",
                "label": "服务端口",
                "initValue": "8320",
                "rules": [
                    {"required": True, "message": "请填写服务端口，默认 8320"},
                    {"pattern": "^[0-9]+$", "message": "端口只能由数字组成"}
                ]
            },
            {
                "type": "tips",
                "helpText": "端口被占用时才需要改，范围 1024–65535。装好后想换端口需要重新安装。"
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
