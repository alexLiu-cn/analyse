"""为完整反汇编和按需加载共用同一份 Mach-O 函数目录。"""
import re
import subprocess
from collections import defaultdict

from i18n import tr
from macho import read_metadata


SWIFT = re.compile(r"^(?:_?\$[sS]|_?__T|_T)")
METHOD = re.compile(r"^\s*0x([0-9a-fA-F]+)\s+([+-]\[.+? .+\])\s*$")
SYMBOL = re.compile(r"^([0-9a-fA-F]{16})\s+([lgw])\s+([FO])\s+(\S+)\s+(.+)")


def tool_output(args, warnings, stdin=None):
    # 可选工具缺失时保留已有符号和函数边界。文件中的名称只经标准输入传递。
    try:
        result = subprocess.run(["/usr/bin/xcrun", *args], input=stdin, capture_output=True,
                                text=True, errors="replace", timeout=60, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        message = getattr(exc, "stderr", None) or str(exc)
        warnings.append(("toolFailed", args[0], message.strip()[:250]))
        return ""
    if result.stderr.strip():
        warnings.append(result.stderr.strip()[:250])
    return result.stdout


def demangle(names, warnings):
    # 每个输入符号对应一行输出，避免对数万个函数逐个启动子进程。
    raw = sorted({n for n in names if SWIFT.match(n) and n.isprintable()})
    if not raw:
        return {}
    output = tool_output(["swift-demangle", "--compact"], warnings, "\n".join(raw) + "\n")
    decoded = output.splitlines()
    if len(decoded) != len(raw):
        if output:
            warnings.append(("swiftMismatch",))
        return {}
    return {n: d for n, d in zip(raw, decoded) if d and d != n}


class FunctionCatalog:
    def __init__(self, path, report):
        text = next((s for s in report["sections"] if s["segment"] == "__TEXT"
                     and s["name"] == "__text" and s["size"]), None)
        if not text:
            raise ValueError(tr("err.noText"))
        self.text = text
        self.entry = report["entry"]
        self.starts, self.exports, self.imports = set(), set(), set()
        self.symbols, self.indirect = {}, {}
        self.libraries, self.warnings = [], []
        self.labels = {}
        self.trie, self.methods = defaultdict(list), defaultdict(list)
        arch = report["arch"]
        metadata, warning = read_metadata(path, arch)
        if warning:
            self.warnings.append(warning)
        self._parse_metadata(metadata)
        objc = {"__objc_classlist", "__objc_catlist", "__objc_catlist2",
                "__objc_nlclslist", "__objc_nlcatlist"}
        if not report["object"] and any(s["name"] in objc for s in report["sections"]):
            # dyld_info 会解析类、元类、分类和相对方法表，直接给出 IMP 与选择子的对应关系。
            output = tool_output(["dyld_info", "-arch", arch, "-objc", str(path)], self.warnings)
            for line in output.splitlines():
                match = METHOD.match(line)
                if match:
                    addr, name = int(match[1], 16), match[2]
                    if self._in_text(addr):
                        self.methods[addr].append(name)
        # 普通符号可能指向函数内部，已有起点表时只让明确的实现地址和导出入口补充边界。
        self.heads = self.starts.union(self.methods, self.trie)
        if not self.starts:
            self.heads.update(self.labels)
        if self.entry is not None and self._in_text(self.entry):
            self.heads.add(self.entry)
        self.pretty = demangle([*self.labels.values(), *(n for group in self.trie.values() for n in group)],
                               self.warnings)

    def _in_text(self, addr):
        base = self.text["address"]
        return base <= addr < base + self.text["size"]

    def _parse_metadata(self, output):
        in_trie = False
        for line in output.splitlines():
            if line == "Exports trie:":
                in_trie = True
            elif line.startswith(("Indirect symbols", "SYMBOL TABLE:")):
                in_trie = False
            elif re.fullmatch(r"[0-9a-fA-F]{16}", line):
                addr = int(line, 16)
                if self._in_text(addr):
                    self.starts.add(addr)
            elif line.startswith("0x"):
                fields = line.split(None, 2)
                if not re.fullmatch(r"0x[0-9a-fA-F]+", fields[0]):
                    continue
                addr = int(fields[0], 16)
                if in_trie and len(fields) >= 2:
                    # LLVM 已将导出偏移转换为虚拟地址。排除数据、重导出及其他节区。
                    if self._in_text(addr):
                        self.trie[addr].append(fields[1])
                        self.symbols[fields[1]] = addr
                        self.exports.add(addr)
                elif len(fields) == 3 and fields[1].isdigit():
                    self.indirect[addr] = fields[2]
            elif " (compatibility version" in line:
                self.libraries.append(line.split(" (compatibility version")[0].strip())
            elif re.match(r"^[0-9a-fA-F]{16}\s", line):
                if "*UND*" in line:
                    name = line.split("*UND*", 1)[1].strip()
                    if not name.startswith(".hidden radr://"):
                        self.imports.add(name)
                    continue
                match = SYMBOL.match(line)
                if match:
                    value, visibility, kind, section, name = match.groups()
                    name = name.removeprefix(".hidden ")
                    addr = int(value, 16)
                    self.symbols[name] = addr
                    if (kind == "F" and section == "__TEXT,__text" and self._in_text(addr)
                            and not name.startswith("ltmp")):
                        self.labels.setdefault(addr, name)
                        if visibility == "g":
                            self.exports.add(addr)

    def function(self, addr):
        # 同一实现可被多个方法或符号共用。优先显示运行时方法名，其余名称保留供搜索。
        methods = self.methods.get(addr, ())
        label = self.labels.get(addr)
        exported = self.trie.get(addr, ())
        raw = ([label] if label else []) + list(exported)
        names = dict.fromkeys([*methods, *(self.pretty.get(n, n) for n in raw), *raw])
        name = next(iter(names), "sub_%x" % addr)
        if methods:
            source = "objc"
        elif raw:
            source = "swift" if raw[0] in self.pretty else "symbol" if label else "export"
        else:
            source = "table" if addr in self.starts else "entry" if addr == self.entry else "inferred"
        fn = dict(address=addr, name=name, source=source, exported=addr in self.exports)
        if len(names) > 1:
            fn["aliases"] = list(names)[1:]
        return fn

    def matches(self, terms):
        words = [t.casefold() for t in terms if not re.fullmatch(r"0[xX][\da-fA-F]+", t)]
        hits = set()
        if words:
            for address in self.heads:
                fn = self.function(address)
                if any(word in name.casefold() for name in [fn["name"], *fn.get("aliases", [])]
                       for word in words):
                    hits.add(address)
        return hits
