"""只读解析 Mach-O 的文件布局，指令解码交给 Xcode 的 LLVM。"""
import platform
import plistlib
import re
import struct
import subprocess
import tempfile
from pathlib import Path

FAT = {b"\xca\xfe\xba\xbe": ">IIIII", b"\xca\xfe\xba\xbf": ">IIQQII",
       b"\xbe\xba\xfe\xca": "<IIIII", b"\xbf\xba\xfe\xca": "<IIQQII"}


def executable(path):
    path = Path(path).expanduser().resolve()
    if path.is_dir():
        # macOS 和 iOS 的应用包使用不同目录结构，只读取包内的主程序。
        for meta, folder in [("Contents/Info.plist", "Contents/MacOS"), ("Info.plist", ".")]:
            if not (path / meta).is_file():
                continue
            with (path / meta).open("rb") as f:
                info = plistlib.load(f)
            name = info.get("CFBundleExecutable") if isinstance(info, dict) else None
            if not isinstance(name, str) or Path(name).name != name or not name:
                raise ValueError("应用包的 CFBundleExecutable 无效")
            binary = (path / folder / name).resolve()
            if path not in binary.parents or not binary.is_file():
                raise ValueError("找不到包内主程序")
            return binary
        raise ValueError("目录中未找到应用包的 Info.plist")
    if not path.is_file():
        raise ValueError("请输入 Mach-O 文件或 .app 路径")
    return path


def read_at(f, pos, size, end):
    if pos < 0 or size < 0 or pos + size > end:
        raise ValueError("Mach-O 数据越界")
    f.seek(pos)
    data = f.read(size)
    if len(data) != size:
        raise ValueError("Mach-O 数据不完整")
    return data


def architecture(cpu, subtype):
    if cpu == 0x100000c:
        # 高字节含 ABI 标志。x1 必须原样交给 LLVM，否则反汇编与元数据可能来自不同切片。
        return {2: "arm64e", 12: "arm64e.x1"}.get(subtype & 0xffffff, "arm64")
    if cpu == 0x1000007:
        return "x86_64h" if subtype & 0xff == 8 else "x86_64"
    return None


def slices(f, size):
    magic = read_at(f, 0, 4, size)
    if magic == b"\xcf\xfa\xed\xfe":
        arch = architecture(*struct.unpack("<II", read_at(f, 4, 8, size)))
        return {arch: (0, size)} if arch else {}
    if magic not in FAT:
        raise ValueError("无法识别文件，请选择 64 位 Mach-O 或通用二进制")
    fmt = FAT[magic]
    count, = struct.unpack(fmt[0] + "I", read_at(f, 4, 4, size))
    step = struct.calcsize(fmt)
    if count > 128:
        raise ValueError("架构数量异常")
    result = {}
    for i in range(count):
        cpu, subtype, start, length, *_ = struct.unpack(fmt, read_at(f, 8 + step*i, step, size))
        arch = architecture(cpu, subtype)
        if start < 8 + count*step or length < 32 or start + length > size:
            raise ValueError("通用二进制切片越界")
        if arch:
            result[arch] = start, length
    return result


def layout(path, requested=None):
    with path.open("rb") as f:
        choices = slices(f, path.stat().st_size)
        if not choices:
            raise ValueError("没有支持的 ARM64 或 x86_64 切片")
        host = platform.machine()
        # 在仅有两个 arm64e 变体的系统程序中，默认展示 x1，仍可显式切换。
        arch = requested or next((a for a in (host, "arm64e.x1", "arm64e") if a in choices),
                                 next(iter(choices)))
        if arch not in choices:
            raise ValueError("可选架构为 " + ", ".join(choices))
        base, size = choices[arch]
        end = base + size
        magic, cpu, sub, kind, count, length, _, _ = struct.unpack("<8I", read_at(f, base, 32, end))
        if magic != 0xfeedfacf or architecture(cpu, sub) != arch:
            raise ValueError("Mach-O 头与切片架构不一致")
        if kind not in (1, 2, 6, 8):
            raise ValueError("仅支持目标文件、可执行文件、动态库和插件")
        sections, strings = [], []
        pos, limit = base + 32, base + 32 + length
        if limit > end or count > length // 8:
            raise ValueError("加载命令表损坏")
        entry_offset = text_base = None
        for _ in range(count):
            cmd, n = struct.unpack("<II", read_at(f, pos, 8, limit))
            if n < 8 or pos + n > limit:
                raise ValueError("加载命令长度无效")
            if cmd == 0x80000028:  # LC_MAIN
                entry_offset, = struct.unpack("<Q", read_at(f, pos+8, 8, pos+n))
            if cmd == 0x2c:
                if struct.unpack("<I", read_at(f, pos+16, 4, pos+n))[0]:
                    raise ValueError("此切片含加密代码，无法静态反汇编")
            if cmd == 0x19:  # LC_SEGMENT_64
                seg, vm, _, offset, _, _, _, total, _ = struct.unpack(
                    "<16s4Q4I", read_at(f, pos+8, 64, pos+n))
                if seg.rstrip(b"\0") == b"__TEXT":
                    text_base = vm - offset
                if total * 80 + 72 > n:
                    raise ValueError("节表超出加载命令")
                for i in range(total):
                    raw = read_at(f, pos+72+i*80, 80, pos+n)
                    name, segment, addr, length, off, _, _, _, flags = struct.unpack_from("<16s16s2Q5I", raw)
                    name, segment = (s.rstrip(b"\0").decode("utf8", "replace") for s in (name, segment))
                    sections.append(dict(segment=segment, name=name, address=addr, size=length, offset=base+off))
                    # 字符串地址使用虚拟地址，文件偏移则必须包含通用二进制切片的起点。
                    if flags & 255 == 2 or name in ("__cstring", "__objc_methname", "__objc_classname"):
                        data = read_at(f, base+off, length, end)
                        for match in re.finditer(rb"[^\0]+", data):
                            value = match.group().decode("utf8", "replace")
                            if value.isprintable() or all(c.isprintable() or c in "\r\n\t" for c in value):
                                strings.append(dict(address=addr+match.start(), value=value, section=name))
            pos += n
        entry = text_base + entry_offset if None not in (text_base, entry_offset) else None
        return dict(file=path.name, arch=arch, architectures=list(choices), entry=entry,
                    sections=sections, strings=strings, object=kind == 1)


def _focus_output(stream, terms, starts, matched):
    # 复用函数目录，按完整函数匹配，避免把数百万条指令都建成 Python 对象。
    if not starts:
        raise ValueError("--focus 需要 Mach-O 的函数起点表")
    stream.seek(0)
    keywords = [term.encode().lower() for term in terms if not re.fullmatch(r"0[xX][\da-fA-F]+", term)]
    addresses = {int(term, 16) for term in terms if re.fullmatch(r"0[xX][\da-fA-F]+", term)}
    parts, chunk, hits = [], [], set()
    current = None

    def flush():
        if current is not None:
            body = b"".join(chunk)
            lower = body.lower()
            if current in matched or hits or any(word in lower for word in keywords):
                parts.append(body)
        chunk.clear()
        hits.clear()

    in_text = False
    pending = b""
    for line in stream:
        if line.startswith(b"(__TEXT,__text)"):
            in_text = True
            parts.append(line)
            continue
        if in_text and (line.startswith((b"Indirect symbols", b"SYMBOL TABLE:")) or
                        re.fullmatch(rb"[\da-fA-F]{16}\s*", line)):
            flush()
            in_text = False
            current = None
        if not in_text:
            parts.append(line)
            continue
        if line.rstrip().endswith(b":"):
            pending = line
            continue
        prefix = line.partition(b":")[0].strip()
        if re.fullmatch(rb"[0-9a-fA-F]+", prefix):
            address = int(prefix, 16)
            if address in starts:
                flush()
                current = address
            if address in addresses:
                hits.add(address)
        if pending:
            chunk.append(pending)
            pending = b""
        chunk.append(line)
    flush()
    return b"".join(parts).decode("utf8", "replace"), len(starts)


def llvm_command(path, arch, *, code=True, metadata=True):
    command = ["/usr/bin/xcrun", "llvm-objdump", "--macho", "--arch="+arch]
    if code:
        command.append("--disassemble")
    if metadata:
        command.extend(["--function-starts=addrs", "--indirect-symbols", "--syms", "--dylibs-used",
                        "--exports-trie"])
    return command + [str(path)]


def read_metadata(path, arch):
    # 独立读取元数据，避免依赖 LLVM 在长篇反汇编末尾打印特定表头。
    proc = subprocess.run(llvm_command(path, arch, code=False), capture_output=True,
                          text=True, errors="replace", timeout=60)
    # 有些版本的 llvm-objdump 在切片不存在时仍返回 0。
    if proc.returncode or "does not contain architecture:" in proc.stderr:
        raise ValueError(proc.stderr.strip()[:500] or "LLVM 读取 Mach-O 元数据失败")
    return proc.stdout, proc.stderr.strip()


def arm64_range(path, start, end):
    # LLVM 的 Mach-O 专用模式忽略起止地址，因此使用通用模式读取单个切片。
    command = ["/usr/bin/xcrun", "llvm-objdump", "-d", "-z", "-j", "__text",
               "--start-address="+hex(start), "--stop-address="+hex(end), str(path)]
    proc = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=30)
    if proc.returncode:
        raise ValueError(proc.stderr.strip()[:500] or "LLVM 读取函数失败")
    lines = ["(__TEXT,__text) section"]
    for line in proc.stdout.splitlines():
        match = re.match(r"^\s*([\da-fA-F]+):\s+([\da-fA-F]{8}|(?:[\da-fA-F]{2} ){3}[\da-fA-F]{2})\s+(.+)", line)
        if not match:
            continue
        address, word, text = match.groups()
        if not start <= int(address, 16) < end:
            continue
        # 通用模式输出指令字和带符号注释的绝对地址，统一为原解析器的格式。
        raw = bytes.fromhex(word)[::-1].hex(" ") if len(word) == 8 else word
        text = re.sub(r"\s+<.*>$", "", text.rstrip())
        if text.startswith("adrp"):
            text += " ; " + text.split(",")[-1].strip()
        lines.append(f"{address}:\t{raw}\t{text}")
    return "\n".join(lines)


def disassemble(path, arch, focus=None, starts=None, matched=None):
    command = llvm_command(path, arch, metadata=False)
    try:
        if focus:
            with tempfile.TemporaryFile() as stream:
                proc = subprocess.run(command, stdout=stream, stderr=subprocess.PIPE,
                                      text=True, errors="replace", timeout=180)
                if not proc.returncode:
                    output, total = _focus_output(stream, focus, starts, matched or set())
                    return output, ("局部分析，仅显示匹配函数及其中的引用。起点表共 %d 项。%s" %
                                    (total, proc.stderr.strip()))
        else:
            proc = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=180)
    except FileNotFoundError as exc:
        raise ValueError("需要安装 Xcode 命令行工具") from exc
    except subprocess.TimeoutExpired as exc:
        raise ValueError("反汇编超时（180 秒）") from exc
    if proc.returncode:
        raise ValueError("LLVM 反汇编失败 " + proc.stderr.strip()[:500])
    return proc.stdout, proc.stderr.strip()
