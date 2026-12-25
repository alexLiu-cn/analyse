"""从 LLVM 的 Mach-O 输出建立函数、基本块与交叉引用。"""
import codecs
import re
from collections import defaultdict

from function_names import FunctionCatalog
from macho import disassemble, executable, layout
from pseudo import lift

LINE = re.compile(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)(\S+)\s*(.*)$")
FLOW_END = {"return", "jump", "branch", "stop"}


def classify(op, arm):
    if op in ("ret", "retq", "retab", "retaa", "eret", "iretq"):
        return "return"
    if op in ("ud2", "brk", "hlt", "int3", "udf"):
        return "stop"
    if arm:
        if op == "bl" or op.startswith("blr"):
            return "call"
        if op in ("b", "br", "braa", "brab", "braaz", "brabz"):
            return "jump"
        if op.startswith(("b.", "bc.")) or op in ("cbz", "cbnz", "tbz", "tbnz"):
            return "branch"
    else:
        if op.startswith("call"):
            return "call"
        if op.startswith("jmp"):
            return "jump"
        if op.startswith(("j", "loop")):
            return "branch"
    return "normal"


def parse_code(output, arm):
    instructions, labels = [], {}
    pending = None
    code = False
    for line in output.splitlines():
        if line.startswith("(__TEXT,__text)"):
            code = True
            continue
        if line.startswith(("Indirect symbols", "SYMBOL TABLE:")):
            code = False
        match = LINE.match(line) if code else None
        if match:
            addr, raw, op, tail = match.groups()
            addr = int(addr, 16)
            if pending:
                labels[addr] = pending
                pending = None
            parts = re.split(r"\s*(?:;|##)\s*", tail, maxsplit=1)
            instructions.append(dict(address=addr, bytes=raw.strip(), op=op, args=parts[0],
                                     note=parts[1] if len(parts)>1 else "", kind=classify(op, arm)))
        elif code and line.endswith(":"):
            pending = line[:-1]
    if not instructions:
        raise ValueError("未从 __TEXT,__text 读取到指令")
    return instructions, labels


def resolve_control(ins, symbols, indirect):
    operand = ins["args"].rsplit(",", 1)[-1].strip()
    target = symbols.get(operand)
    if re.fullmatch(r"0x[\da-fA-F]+", operand):
        target = int(operand, 16)
    if target is not None:
        ins["target"] = target
    if "symbol stub for: " in ins["note"]:
        ins["symbol"] = ins["note"].split("symbol stub for: ", 1)[1]
    elif target in indirect:
        ins["symbol"] = indirect[target]
    elif operand.startswith("_") and target is None:
        ins["symbol"] = operand


def string_target(ins, strings, values, symbols, previous=None):
    args = ins["args"]
    if "@PAGEOFF" in args:
        return symbols.get(args.rsplit(",", 1)[-1].strip().split("@")[0])
    # 优先从相邻的 ADRP + ADD 或 RIP 相对寻址还原精确地址。
    if ins["op"] == "add" and previous and previous["op"] == "adrp":
        match = re.fullmatch(r"x\d+,\s*(x\d+),\s*#(0x[\da-f]+|\d+)", args)
        page = previous["note"]
        if (match and match[1] == previous["args"].split(",")[0]
                and re.fullmatch(r"0x[\da-f]+", page)):
            address = int(page, 16) + int(match[2], 0)
            if address in strings:
                return address
    m = re.search(r"(-?(?:0x[\da-f]+|\d+))\(%rip\)", args)
    if m:
        address = ins["address"] + len(ins["bytes"].split()) + int(m[1], 0)
        if address in strings:
            return address
    if ins["op"] == "adr":
        operand = args.rsplit(",", 1)[-1].strip()
        if re.fullmatch(r"0x[\da-f]+", operand) and int(operand, 16) in strings:
            return int(operand, 16)
    note = ins["note"]
    if note.startswith('literal pool for: "') and note.endswith('"'):
        # LLVM 把中文 UTF-8 字节打印成八进制转义。仅当文本唯一时按内容匹配。
        raw = note[len('literal pool for: "'):-1]
        try:
            value = codecs.escape_decode(raw.encode("utf8"))[0].decode("utf8")
            if len(values.get(value, [])) == 1:
                return values[value][0]
        except ValueError:
            pass
    return None


def blocks(rows):
    # 跳转目标和终结指令后的下一条指令都构成块首，调用正常返回时继续本块。
    addresses = {i["address"] for i in rows}
    heads = {rows[0]["address"]}
    for index, ins in enumerate(rows):
        if ins["kind"] in FLOW_END:
            if index+1 < len(rows):
                heads.add(rows[index+1]["address"])
            if ins.get("target") in addresses:
                heads.add(ins["target"])
    result = []
    for index, ins in enumerate(rows):
        if ins["address"] in heads:
            result.append(dict(address=ins["address"], start=index, edges=[]))
        result[-1]["end"] = index+1
    for block in result:
        end = block["end"]
        ins = rows[end-1]
        kind = ins["kind"]
        if kind in ("branch", "jump") and ins.get("target") in heads:
            block["edges"].append(dict(to=ins["target"], kind="true" if kind == "branch" else "jump"))
        if kind not in ("jump", "return", "stop") and end < len(rows):
            block["edges"].append(dict(to=rows[end]["address"], kind="false" if kind == "branch" else "next"))
    return result


def analyze(path, arch=None, focus=None):
    path = executable(path)
    report = layout(path, arch)
    arm = report["arch"].startswith("arm")
    catalog = FunctionCatalog(path, report)
    if focus:
        report["focus"] = focus
        if not catalog.starts:
            raise ValueError("--focus 需要 Mach-O 的函数起点表")
    output, warning = disassemble(path, report["arch"], focus, catalog.heads,
                                  catalog.matches(focus) if focus else None)
    rows, labels = parse_code(output, arm)
    for addr, label in labels.items():
        catalog.labels.setdefault(addr, label)
        catalog.symbols.setdefault(label, addr)
    symbols = catalog.symbols
    strings = {s["address"]: s["value"] for s in report["strings"]}
    values = defaultdict(list)
    for addr, value in strings.items():
        values[value].append(addr)
    # 剥离符号时优先依赖 LC_FUNCTION_STARTS。缺失该表才用直接调用目标推断边界。
    addresses = {row["address"] for row in rows}
    heads = catalog.heads & addresses
    has_table = bool(catalog.starts)
    if not has_table:
        heads.update(labels.keys() & addresses)
    heads.add(rows[0]["address"])
    for row in rows:
        if row["kind"] in ("call", "jump", "branch"):
            resolve_control(row, symbols, catalog.indirect)
            if not has_table and row["kind"] == "call" and row.get("target") in addresses:
                heads.add(row["target"])
    # 局部报告也显示未展开的被调函数名，但不为它们生成指令或引用列表。
    directory = {a: catalog.function(a) for a in heads | catalog.heads}
    functions, refs = [], []
    for row in rows:
        addr = row["address"]
        if addr in heads:
            fn = directory[addr]
            fn["instructions"] = []
            functions.append(fn)
        fn["instructions"].append(row)
        target = row.get("target")
        if target in directory:
            row["symbol"] = directory[target]["name"]
        if row["kind"] in ("call", "jump", "branch"):
            refs.append(dict(function=fn["address"], at=addr, kind=row["kind"],
                             to=target, name=row.get("symbol")))
        else:
            code = fn["instructions"]
            string = string_target(row, strings, values, symbols, code[-2] if len(code) > 1 else None)
            if string in strings:
                row["string"] = string
                refs.append(dict(function=fn["address"], at=addr, kind="string", to=string,
                                 name=strings[string]))
    for fn in functions:
        fn["blocks"] = blocks(fn["instructions"])
        lift(fn, arm, strings)
    report.update(functions=functions, references=refs, libraries=catalog.libraries,
                  imports=sorted(catalog.imports),
                  warnings="\n".join(filter(None, [*catalog.warnings, warning])))
    return report
