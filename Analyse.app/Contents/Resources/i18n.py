"""命令行、原生菜单和离线报告共用的翻译资源。"""
import json
import os
from pathlib import Path

MESSAGES = json.loads(Path(__file__).with_name("locales.json").read_text(encoding="utf8"))


def resolve(tag):
    parts = tag.split(".")[0].split("@")[0].lower().replace("_", "-").split("-")
    if parts[0] == "zh":
        # 显式指定的文字体系优先于地区，例如 zh-Hans-HK。
        if "hans" in parts:
            return "zh-Hans"
        if set(parts) & {"hant", "tw", "hk", "mo"}:
            return "zh-Hant"
        return "zh-Hans"
    if parts[0] in MESSAGES:
        return parts[0]
    return None


def system_language():
    tag = os.getenv("LC_ALL") or os.getenv("LC_MESSAGES") or os.getenv("LANG", "")
    return resolve(tag) or "en"


language = system_language()


def tr(key, *args):
    return MESSAGES[language].get(key, MESSAGES["en"][key]).format(*args)


def set_warnings(report, messages):
    # 工具的原始诊断保留为字符串，应用生成的提示另存键和参数，供离线切换语言。
    parts = [part for part in messages if part]
    report["warnings"] = "\n".join(tr(*part) if isinstance(part, tuple) else part for part in parts)
    if any(isinstance(part, tuple) for part in parts):
        report["warningParts"] = parts


def template(desktop=False):
    html = Path(__file__).with_name("report.html").read_text(encoding="utf8")
    # 报告可独立打开，只嵌入对应界面会用到的翻译。
    excluded = ("cli.",) if desktop else ("cli.", "app.", "err.")
    labels = {code: {k: v for k, v in table.items() if not k.startswith(excluded)}
              for code, table in MESSAGES.items()}
    payload = json.dumps(labels, ensure_ascii=False, separators=(",", ":")).replace("<", r"\u003c")
    return html.replace("<!--LOCALES-->", payload, 1)
