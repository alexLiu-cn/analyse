"""保守的指令级伪代码。寄存器名与原指令一致，不猜测函数签名。"""
import json
import re

OPERATORS = {"add": "+", "sub": "-", "mul": "*", "imul": "*", "and": "&", "orr": "|",
             "or": "|", "eor": "^", "xor": "^", "lsl": "<<", "lsr": ">>u", "asr": ">>s",
             "shl": "<<", "shr": ">>u", "sar": ">>s", "sdiv": "/s", "udiv": "/u"}


def operand(s):
    if s in ("xzr", "wzr"):
        return "0"
    return s.lstrip("#$%")


def condition(op, args, arm):
    if op in ("cbz", "cbnz"):
        return args[0] + (" == 0" if op == "cbz" else " != 0")
    if op in ("tbz", "tbnz"):
        return "bit(%s, %s) %s 0" % (args[0], args[1], "==" if op == "tbz" else "!=")
    code = op.split(".")[-1] if arm else op[1:]
    return "flags." + code


def translate(i, arm, strings, local):
    op, text, kind = i["op"], i["args"], i["kind"]
    # 避免在内存操作数内部切分，如 [sp, #16] 和 (%rax,%rcx,4)。
    a = [operand(x.strip()) for x in re.split(r",(?![^\[\(]*[\]\)])", text)] if text else []
    fallback = "asm(%s);" % json.dumps((op+" "+text).strip(), ensure_ascii=False)
    result = "x0" if arm else "rax"
    if kind == "return":
        return "return %s;" % result
    if kind == "stop":
        return "trap();"
    if kind in ("branch", "call", "jump"):
        target = i.get("target")
        dest = i.get("symbol") or (hex(target) if target is not None else text)
        if kind == "call":
            return "%s = %s(…);" % (result, dest)
        if target in local:
            dest = "loc_%x" % target
        if kind == "branch":
            return "if (%s) goto %s;" % (condition(op, a, arm), dest)
        return "goto %s;" % dest
    if "string" in i and (op in ("adr", "add") or op.startswith("lea")):
        return "%s = %s;" % (a[0] if arm else a[-1], json.dumps(strings[i["string"]], ensure_ascii=False))
    if op.startswith("nop"):
        return "/* nop */"
    if arm:
        if op == "adrp" and i["note"].startswith("0x"):
            return "%s = %s;" % (a[0], i["note"])
        if len(a) == 2:
            d, s = a
            if op in ("mov", "adr", "movz"):
                return "%s = %s;" % (d, s)
            if op in ("cmp", "cmn", "tst"):
                return "flags = %s(%s, %s);" % (op, d, s)
            if op == "cset":
                return "%s = flags.%s;" % (d, s)
            if s.endswith("]") and op.startswith(("ldr", "str", "ldur", "stur")):
                if op.startswith("ld"):
                    return "%s = %s(%s);" % (d, op, s)
                return "%s(%s, %s);" % (op, s, d)
        if op in OPERATORS and len(a) in (3, 4):
            d, x, y = a[:3]
            if len(a) == 4:
                shift = re.fullmatch(r"(lsl|lsr|asr) #(\S+)", a[3])
                if not shift:
                    return fallback
                y = "(%s %s %s)" % (y, OPERATORS[shift[1]], shift[2])
            return "%s = %s %s %s;" % (d, x, OPERATORS[op], y)
        if len(a) == 4 and op in ("csel", "csinc"):
            d, x, y, cond = a
            return "%s = flags.%s ? %s : %s%s;" % (d, cond, x, y, " + 1" if op == "csinc" else "")
    else:
        # LLVM 的 AT&T 语法把目的操作数写在末尾。
        base = re.sub(r"[bwlq]$", "", op)
        if len(a) == 2:
            s, d = a
            if base in ("cmp", "test"):
                return "flags = %s(%s, %s);" % (base, d, s)
            if base == "mov":
                return "%s = %s;" % (d, s)
            if base == "lea":
                match = re.fullmatch(r"(-?\w+)?\(%(\w+),%(\w+),([1248])\)", s)
                if match:
                    off, x, y, scale = match.groups()
                    return "%s = %s + %s * %s%s;" % (d, x, y, scale, " + "+off if off else "")
                return "%s = address(%s);" % (d, s)
            if base == "xor" and s == d and "(" not in s:
                return "%s = 0;" % d
            if base in OPERATORS:
                return "%s = %s %s %s;" % (d, d, OPERATORS[base], s)
        if len(a) == 1 and base in ("inc", "dec", "push", "pop"):
            if base in ("inc", "dec"):
                return a[0] + ("++;" if base == "inc" else "--;")
            return "%s(%s);" % (base, a[0])
    return fallback


def lift(fn, arm, strings):
    local = {block["address"] for block in fn["blocks"]}
    for i in fn["instructions"]:
        try:
            i["pseudo"] = translate(i, arm, strings, local)
        except IndexError:
            i["pseudo"] = "asm(%s);" % json.dumps(i["op"]+" "+i["args"])
