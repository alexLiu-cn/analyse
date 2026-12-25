"""桌面进程的本地分析会话，使用标准输入输出传递 JSON。"""
import bisect
import json
import re
import signal
import subprocess
import sys
import tempfile
from array import array
from collections import defaultdict

import i18n
from analysis import analyze, blocks, parse_code, resolve_control, string_target
from function_names import FunctionCatalog
from i18n import set_warnings, tr
from macho import arm64_range, executable, layout, llvm_command, read_at, slices
from pseudo import lift


ARM64_RANGE_THRESHOLD = 4 * 1024 * 1024


def send(**fields):
    print(json.dumps(fields, ensure_ascii=True, separators=(",", ":")), flush=True)


class IndexedImage:
    """先建立函数和引用索引，选中函数后再解析指令。"""

    def __init__(self, path, report, progress):
        self.data = report
        self.arm = report["arch"].startswith("arm")
        self.strings = {s["address"]: s["value"] for s in report["strings"]}
        self.values = defaultdict(list)
        for address, value in self.strings.items():
            self.values[value].append(address)
        progress("app.boundaries")
        catalog = FunctionCatalog(path, report)
        text = catalog.text
        self.base = text["address"]
        self.end = self.base + text["size"]
        self.symbols, self.indirect = catalog.symbols, catalog.indirect
        heads = catalog.heads.copy()
        self.incoming = defaultdict(list)
        self.named = defaultdict(list)
        self.addresses, self.functions = [], []
        self.ranged = self.arm and not report["object"] and text["size"] > ARM64_RANGE_THRESHOLD
        if self.ranged:
            progress("app.arm")
            self._index_arm64(path, text, heads, bool(catalog.starts))
        else:
            self.stream = tempfile.TemporaryFile()
            progress("app.disassemble")
            err = self._disassemble(path, report["arch"])
            if err:
                catalog.warnings.append(err)
            progress("app.index")
            self._index_text(heads, catalog.labels, bool(catalog.starts))
        if not self.addresses:
            raise ValueError(tr("err.instructions"))
        self.functions = [catalog.function(addr) for addr in self.addresses]
        self.names = {f["address"]: f["name"] for f in self.functions}
        report.update(indexed=True, functions=self.functions, references=[], imports=sorted(catalog.imports),
                      libraries=catalog.libraries)
        set_warnings(report, catalog.warnings)

    def _index_arm64(self, path, text, heads, has_table):
        # 通用反汇编器只对单架构文件支持范围参数。仅在通用包中临时提取所选切片。
        with path.open("rb") as f:
            size = path.stat().st_size
            base, length = slices(f, size)[self.data["arch"]]
            if base:
                self.stream = tempfile.NamedTemporaryFile()
                for offset in range(0, length, 1024*1024):
                    self.stream.write(read_at(f, base + offset, min(1024*1024, length-offset), size))
                self.stream.flush()
            else:
                self.stream = path.open("rb")
            code = read_at(f, text["offset"], text["size"], base + length)
        heads.add(self.base)
        # ARM64 指令固定四字节。只保留分支位置，查询时再据函数目录还原调用者。
        words = memoryview(code)[:len(code)//4*4].cast("I")
        self.branches = defaultdict(lambda: array("Q"))
        for i, word in enumerate(words):
            if word & 0x7c000000 == 0x14000000:  # B / BL，低 26 位为带符号的字偏移
                at = self.base + i*4
                target = at + ((word & 0x1ffffff) - (word & 0x2000000))*4
                call = bool(word & 0x80000000)
                if call and not has_table and self.base <= target < self.end:
                    heads.add(target)
                if target in heads or target in self.indirect or (
                        not has_table and self.base <= target < self.end):
                    # 地址低位恒为零，可用最低位区分调用与跳转。
                    self.branches[target].append(at | call)
            elif self.strings and word & 0x1f000000 == 0x10000000:  # ADR / ADRP + ADD
                at = self.base + i*4
                imm = ((word >> 3) & 0x1ffffc) | ((word >> 29) & 3)
                imm = (imm ^ 0x100000) - 0x100000
                target = at + imm
                if word & 0x80000000:
                    if i+1 == len(words):
                        continue
                    add = words[i+1]
                    if add & 0xffc00000 != 0x91000000 or (add >> 5) & 31 != word & 31:
                        continue
                    target = (at & ~4095) + (imm << 12) + ((add >> 10) & 4095)
                    at += 4
                if target in self.strings:
                    self.incoming[target].append(dict(at=at, kind="string", to=target))
        self.addresses = sorted(heads)
        for refs in self.incoming.values():
            for ref in refs:
                ref["function"] = self._owner(ref["at"])
        for target, name in self.indirect.items():
            if target in self.branches:
                self.named[name].extend(self._callers(target))

    def _owner(self, address):
        return self.addresses[bisect.bisect_right(self.addresses, address) - 1]

    def _callers(self, address):
        if not self.ranged:
            return self.incoming.get(address, [])
        return [dict(function=self._owner(site & ~1), at=site & ~1,
                     kind="call" if site & 1 else "jump", to=address)
                for site in self.branches.get(address, ())]

    def _disassemble(self, path, arch):
        proc = subprocess.Popen(llvm_command(path, arch, metadata=False), stdout=self.stream,
                                stderr=subprocess.PIPE)
        try:
            err = proc.communicate(timeout=300)[1].decode("utf8", "replace").strip()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        if proc.returncode:
            raise ValueError(err[:500] or tr("err.llvm"))
        return err

    def _index_text(self, heads, labels, has_table):
        stream = self.stream
        stream.seek(0)
        self.offsets = []
        if not has_table:
            # 没有起点表时先收集调用目标，确保向后调用也能切分已扫描过的函数。
            call = re.compile(rb"\t(?:bl|callq?)\t(0x[\da-fA-F]+)\b")
            for line in stream:
                match = call.search(line)
                if match:
                    target = int(match[1], 16)
                    if self.base <= target < self.end:
                        heads.add(target)
            stream.seek(0)
        pos, current, pending = 0, None, None
        # 仅保存跨函数调用和可识别的字面量引用，不为整段汇编创建指令对象。
        direct = re.compile(rb"\t(bl|b|callq?|jmpq?)\t([^;#\n]+)")
        for line in stream:
            here, pos = pos, pos + len(line)
            if line.startswith(b"(__TEXT,__text)"):
                pending = None
                continue
            if here and line.endswith(b":\n"):
                pending = line[:-2].decode("utf8", "replace")
                continue
            if b":\t" not in line:
                continue
            try:
                addr = int(line.partition(b":")[0], 16)
            except ValueError:
                continue
            if not self.base <= addr < self.end:
                continue
            if addr in heads or current is None or (pending and not has_table):
                current = addr
                self.addresses.append(addr)
                self.offsets.append(here)
                if pending:
                    labels.setdefault(addr, pending)
                    self.symbols.setdefault(pending, addr)
            pending = None
            if b"literal pool for: " in line:
                note = "literal pool for: " + line.split(b"literal pool for: ", 1)[1].decode("utf8","replace").strip()
                target = string_target(dict(note=note, op="", args=""), self.strings, self.values, self.symbols)
                if target is not None:
                    self.incoming[target].append(dict(function=current, at=addr, kind="string", to=target))
            elif b"\tbl\t" in line or b"\tb\t" in line or (not self.arm and (b"\tcall" in line or b"\tjmp" in line)):
                match = direct.search(line)
                if not match:
                    continue
                operand = match[2].strip().decode("utf8", "replace")
                target = self.symbols.get(operand)
                if operand.startswith("0x"):
                    try:
                        target = int(operand, 16)
                    except ValueError:
                        continue
                ref = dict(function=current, at=addr, kind="call" if match[1] in (b"bl",b"call",b"callq") else "jump", to=target)
                if target in heads:
                    self.incoming[target].append(ref)
                symbol = self.indirect.get(target) or (operand if operand.startswith("_") else None)
                if b"symbol stub for: " in line:
                    symbol = line.split(b"symbol stub for: ")[1].decode("utf8","replace").strip()
                if symbol:
                    self.named[symbol].append(ref)
        self.offsets.append(pos)

    def function(self, address):
        index = bisect.bisect_right(self.addresses, address) - 1
        if index < 0 or address >= self.end:
            raise ValueError(tr("err.address"))
        if self.ranged:
            end = self.addresses[index+1] if index+1 < len(self.addresses) else self.end
            output = arm64_range(self.stream.name, self.addresses[index], end)
        else:
            self.stream.seek(self.offsets[index])
            raw = self.stream.read(self.offsets[index+1] - self.offsets[index])
            output = "(__TEXT,__text) section\n" + raw.decode("utf8", "replace")
        rows = parse_code(output, self.arm)[0]
        fn = self.functions[index].copy()
        refs = []
        for j, row in enumerate(rows):
            if row["kind"] in ("branch", "call", "jump"):
                resolve_control(row, self.symbols, self.indirect)
                target = row.get("target")
                if target in self.names:
                    row["symbol"] = self.names[target]
                refs.append(dict(function=fn["address"], at=row["address"], kind=row["kind"],
                                 to=target, name=row.get("symbol")))
            else:
                target = string_target(row, self.strings, self.values, self.symbols, rows[j-1] if j else None)
                if target in self.strings:
                    row["string"] = target
                    refs.append(dict(function=fn["address"], at=row["address"], kind="string",
                                     to=target, name=self.strings[target]))
        fn.update(instructions=rows, blocks=blocks(rows))
        lift(fn, self.arm, self.strings)
        return dict(fn=fn, outgoing=refs, incoming=self._callers(fn["address"]))


def serve(path, arch):
    # 取消分析时确保关闭临时文件，并让正在运行的子进程退出。
    def stop(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    try:
        target = executable(path)
        info = layout(target, arch)
        size = sum(s["size"] for s in info["sections"] if s["name"] == "__text")
        if size > 256 * 1024:
            image = IndexedImage(target, info, lambda key: send(progress=tr(key), progressKey=key))
            send(data=image.data)
        else:
            send(progress=tr("app.flow"), progressKey="app.flow")
            send(data=analyze(target, info["arch"]))
            return
        for line in sys.stdin:
            try:
                request = json.loads(line)
                # 切换语言时保留索引进程，后续查询的错误也使用新语言。
                if request.get("language") in i18n.MESSAGES:
                    i18n.language = request["language"]
                if "fn" in request:
                    send(**image.function(int(request["fn"])))
                elif "string" in request:
                    send(refs=image.incoming.get(int(request["string"]), []))
                elif "name" in request:
                    send(refs=image.named.get(request["name"], []))
                else:
                    send(error=tr("err.query"))
            except (TypeError, ValueError, KeyError, OSError, subprocess.TimeoutExpired) as exc:
                send(error=str(exc))
    except Exception as exc:
        send(error=str(exc)[:600] or tr("err.invalid"))
        return 1
    return 0
