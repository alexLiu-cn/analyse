#!/usr/bin/env python3
"""本地 Mach-O 静态分析入口。"""
import argparse
import json
import plistlib
import re
import sys
from pathlib import Path
from xml.parsers.expat import ExpatError

import i18n
from analysis import analyze
from i18n import tr


def render_html(data, lang=None):
    template = i18n.template()
    if lang:
        code = i18n.resolve(lang) or "en"
        template = template.replace('lang="en" data-language="auto"', f'lang="{code}" data-language="{code}"', 1)
    # 二进制中的字符串不可信。避免 </script> 结束嵌入的数据块。
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("<", r"\u003c")
    return template.replace("<!--DATA-->", payload, 1)


def listing(data, query, pseudo):
    summary = tr("summary", len(data["functions"]), len(data["strings"]))
    lines = [f'{data["file"]}   Mach-O / {data["arch"]}   {summary}']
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
        raise ValueError(tr("cli.match"))
    return "\n".join(lines)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # 只处理 argparse 的通用诊断，保留用户输入的选项和值。
        for prefix, key in [("the following arguments are required: ", "cli.required"),
                            ("unrecognized arguments: ", "cli.unknown")]:
            if message.startswith(prefix):
                message = tr(key) + ": " + message[len(prefix):]
        missing = re.fullmatch(r"argument (.+): expected one argument", message)
        if missing:
            message = tr("cli.value", missing[1])
        self.print_usage(sys.stderr)
        self.exit(2, f'{self.prog}: {tr("cli.error")}: {message}\n')


class HelpFormatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, prefix or tr("cli.usage") + ": ")


def main():
    # 先读语言，使 --help 和参数校验都遵循 --lang，且与选项顺序无关。
    pre = Parser(add_help=False, allow_abbrev=False, formatter_class=HelpFormatter)
    codes = ", ".join(i18n.MESSAGES)
    pre.add_argument("--lang", metavar="LANG")
    tag = pre.parse_known_args()[0].lang
    i18n.language = i18n.system_language()
    if tag is not None:
        code = i18n.resolve(tag)
        if not code:
            pre.error(tr("cli.badLang", tag, codes))
        i18n.language = code

    parser = Parser(description=tr("cli.description"), add_help=False, allow_abbrev=False,
                    formatter_class=HelpFormatter)
    parser._positionals.title = tr("cli.args")
    parser._optionals.title = tr("cli.options")
    parser.add_argument("-h", "--help", action="help", help=tr("cli.help"))
    parser.add_argument("--lang", metavar="LANG", help=tr("cli.lang") + " — " + codes)
    parser.add_argument("file", help=tr("cli.file"))
    parser.add_argument("--arch", help=tr("cli.arch"))
    parser.add_argument("--desktop", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--focus", action="append", metavar="QUERY", help=tr("cli.focus"))
    parser.add_argument("-o", "--output", type=Path, help=tr("cli.output"))
    parser.add_argument("-f", "--function", help=tr("cli.function"))
    parser.add_argument("--pseudo", action="store_true", help=tr("cli.pseudo"))
    args = parser.parse_args()
    if args.desktop:
        from desktop_backend import serve
        return serve(args.file, args.arch)
    suffix = args.output.suffix.lower() if args.output else ".txt"
    if suffix not in (".html", ".json", ".txt"):
        parser.error(tr("cli.extension"))
    if suffix != ".txt" and (args.function or args.pseudo):
        parser.error(tr("cli.textOnly"))
    try:
        data = analyze(args.file, args.arch, args.focus)
        if suffix == ".html":
            result = render_html(data, args.lang)
        elif suffix == ".json":
            data.pop("warningParts", None)  # JSON 导出保持原有字段结构。
            result = json.dumps(data, ensure_ascii=False, indent=2)
        else:
            result = listing(data, args.function, args.pseudo)
        if args.output:
            # 独占创建，避免意外覆盖分析目标或已有报告。
            with args.output.open("x", encoding="utf8") as f:
                f.write(result)
            print("  ·  ".join([tr("cli.generated", args.output), data["arch"],
                               tr("summary", len(data["functions"]), len(data["strings"]))]))
        else:
            print(result)
    except BrokenPipeError:
        return 0
    except (ValueError, OSError, plistlib.InvalidFileException, ExpatError) as exc:
        detail = f'{tr("cli.exists")} — {exc.filename}' if isinstance(exc, FileExistsError) else str(exc)
        print(tr("cli.failed"), "—", detail or tr("err.invalid"), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
