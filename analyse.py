#!/usr/bin/env python3
"""本地 Mach-O 静态分析入口。"""
import argparse
import json
import plistlib
import sys
from pathlib import Path
from xml.parsers.expat import ExpatError

from analysis import analyze


def render_html(data):
    template = Path(__file__).with_name("report.html").read_text(encoding="utf8")
    # 二进制中的字符串不可信。避免 </script> 结束嵌入的数据块。
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", r"\u003c")
    return template.replace("<!--DATA-->", payload, 1)


def listing(data, query, pseudo):
    lines = ["%s   Mach-O / %s   %d 个函数   %d 个字符串" %
             (data["file"], data["arch"], len(data["functions"]), len(data["strings"]))]
    if data["warnings"]:
        lines.append(data["warnings"])
    matched = False
    for fn in data["functions"]:
        if query and query not in (fn["name"], hex(fn["address"]), "%x" % fn["address"],
                                   *fn.get("aliases", [])):
            continue
        matched = True
        lines.append("\n%s  %s" % (hex(fn["address"]), fn["name"]))
        heads = {b["address"] for b in fn["blocks"]}
        for i in fn["instructions"]:
            if i["address"] in heads and (pseudo or i["address"] != fn["address"]):
                lines.append("loc_%x:" % i["address"])
            if pseudo:
                lines.append("    "+i["pseudo"])
            else:
                note = i["note"] or i.get("symbol", "")
                lines.append("  %012x   %-24s %-8s %s%s" %
                             (i["address"], i["bytes"], i["op"], i["args"], "  ; "+note if note else ""))
    if not matched:
        raise ValueError("没有匹配的函数，请用完整符号或十六进制起始地址")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Mach-O 离线静态分析，默认输出反汇编")
    parser.add_argument("file", help="Mach-O 文件或 .app 包路径")
    parser.add_argument("--arch", help="指定通用二进制切片，如 arm64、arm64e、arm64e.x1、x86_64")
    parser.add_argument("--desktop", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--focus", action="append", metavar="关键词或0x地址",
                        help="按函数名、原始符号、汇编关键词或指令地址局部分析，可重复使用")
    parser.add_argument("-o", "--output", type=Path, help="按后缀导出 .html、.json 或 .txt")
    parser.add_argument("-f", "--function", help="按符号名或起始地址查看单个函数（文本）")
    parser.add_argument("--pseudo", action="store_true", help="输出寄存器级伪代码（文本）")
    args = parser.parse_args()
    if args.desktop:
        from desktop_backend import serve
        return serve(args.file, args.arch)
    suffix = args.output.suffix.lower() if args.output else ".txt"
    if suffix not in (".html", ".json", ".txt"):
        parser.error("输出扩展名应为 .html、.json 或 .txt")
    if suffix != ".txt" and (args.function or args.pseudo):
        parser.error("HTML 和 JSON 已包含全部函数和伪代码，筛选选项仅用于文本")
    try:
        data = analyze(args.file, args.arch, args.focus)
        if suffix == ".html":
            result = render_html(data)
        elif suffix == ".json":
            result = json.dumps(data, ensure_ascii=False, indent=2)
        else:
            result = listing(data, args.function, args.pseudo)
        if args.output:
            # 独占创建，避免意外覆盖分析目标或已有报告。
            with args.output.open("x", encoding="utf8") as f:
                f.write(result)
            print("已生成 %s  ·  %s  ·  %d 个函数  ·  %d 个字符串" %
                  (args.output, data["arch"], len(data["functions"]), len(data["strings"])))
        else:
            print(result)
    except BrokenPipeError:
        return 0
    except (ValueError, OSError, plistlib.InvalidFileException, ExpatError) as exc:
        print("分析失败：", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
