# Analyse

[English](README.en.md)

macOS 下的 Mach-O 静态逆向分析工具。使用 Python 3.9+ 标准库与 Xcode 工具链。分析时只读取所选文件，不启动目标程序。HTML 报告可离线打开。

## 语言

支持简体中文（`zh-Hans`）、繁體中文（`zh-Hant`）、English（`en`）、日本語（`ja`）、한국어（`ko`）和 Русский（`ru`）。未匹配到支持的语言时默认使用英语。

- 桌面版默认跟随 macOS。可在欢迎页右上角、分析页工具栏或“语言”菜单切换，重启后保留选择。选择“跟随系统”可恢复自动选择。
- 命令行依次读取 `LC_ALL`、`LC_MESSAGES` 和 `LANG`。使用 `--lang` 指定本次语言，也可使用 `zh-CN`、`zh-TW`、`ja-JP` 等地区代码。
- 新生成的 HTML 报告内置六种语言。首次打开时使用导出时的桌面语言或命令行指定的语言。未指定时跟随浏览器。工具栏可离线切换，浏览器允许本地存储时会记住该报告的选择。旧报告需要重新导出。
- 指令、寄存器、符号、目标文件中的字符串、JSON 字段名和外部工具的原始诊断保持原样。翻译资源集中在 `locales.json`，修改后需重建桌面版。

```sh
python3 analyse.py --lang zh-Hans --help
python3 analyse.py ./build/demo --lang ja -o demo-ja.html
```

## 桌面版

桌面版使用 AppKit 和 WebKit，需要系统 Python 3 与 Xcode 工具链。在项目根目录运行以下命令，构建并启动桌面版。

```sh
python3 -B desktop/build.py
open ./Analyse.app
```

构建后，可在 Finder 中双击项目根目录下的 **Analyse.app** 启动。修改 Python 代码、界面或翻译资源后，请重新构建。

点击“查看示例程序”可体验函数跳转。要分析自己的文件，可以按 **⌘O**、点击“打开文件”或将单个文件拖入窗口。选中应用包后会自动定位其主程序，整个过程在本机完成。

- 左栏可切换函数、字符串、导入符号和节区。按 **⌘F** 搜索函数名、原始符号、别名或十六进制指令地址，按回车跳转。按 Esc 返回。
- 函数列表按地址排列，三列依次为地址、类型和名称。类型中的 P 表示有明确入口依据的函数，推断边界留空。悬停可查看完整名称和导出标记。
- 中间切换反汇编、寄存器级伪代码和控制流。右栏查看引用和依赖库。通用二进制可在顶部切换架构，切换时会重新分析。
- 大于 256 KiB 的 `__text` 代码段使用按需加载。桌面版独立读取函数目录，缺少起点表时根据符号、入口和直接调用目标推断边界。间接调用的函数可能无法单独识别。
- ARM64 已链接程序的代码段超过 4 MiB 时，直接扫描机器码建立调用、跳转和常见字符串引用索引，选中函数后才反汇编该地址范围。通用二进制会临时提取选中的切片。其他按需加载的文件使用临时反汇编文本。切换文件或退出后释放临时文件。
- **⌘S** 导出离线 HTML。小文件包含完整分析，按需加载模式仅包含当前函数和全局元数据。打开新文件会替换当前会话。

## 命令行

在项目目录运行以下命令，将路径换成自己的文件。输出文件需要使用新名称，避免覆盖已有文件。

```sh
python3 analyse.py "/path/to/Example.app" -o report.html
open report.html
```

支持 macOS / iOS 应用包的主程序、Mach-O 可执行文件、动态库、插件和目标文件。通用二进制默认优先使用本机架构。仅有 `arm64e` 和 `arm64e.x1` 两种变体时，默认选择 `arm64e.x1`。不同切片的同一方法可能对应不同地址。

```sh
# 查看 ARM64 汇编和指定函数的伪代码
python3 analyse.py ./build/demo --arch arm64
python3 analyse.py ./build/demo -f _score --pseudo

# 导出其他格式
python3 analyse.py ./build/demo --arch x86_64 -o intel.json
python3 analyse.py ./build/demo -f _main -o main.txt

# 大型程序中仅展开包含给定指令地址或关键词的函数
python3 analyse.py ./build/demo --focus _puts --focus _printf -o focus.html

# 在包含该切片的 Books 版本中查找 Objective-C 方法
python3 analyse.py /System/Applications/Books.app --arch arm64e.x1 --focus readerShowStatusBar
```

`--focus` 需要函数起点表。可重复指定，按“或”匹配。以 0x 开头的十六进制数匹配指令地址，其余词按函数名、别名、汇编文本和注释做不区分英文大小写的子串搜索。分析器会临时写入完整反汇编文本，退出时自动关闭临时文件。报告只计算选中函数内的交叉引用，字符串、依赖和导入列表仍覆盖整个切片。未选中的调用者不会出现在引用列表中。

## 函数名称

- `llvm-objdump` 提供函数起点表、符号表和导出表。只将代码段内的导出地址用于函数命名。起点表本身不含名称。
- 对已链接的程序，使用 `dyld_info -objc` 将类、分类的实例方法和类方法映射到实现地址。多个名称指向相同实现时，优先显示 Objective-C 方法名，其余名称保存在 JSON 的 `aliases` 中，并显示在右侧面板。
- 使用 `swift-demangle` 批量还原 Swift 名称。原始符号仍可用于搜索和 `-f` 查询。可选工具不可用时，报告会保留现有名称并显示提示。

## 浏览报告

- 左侧选择函数、字符串、导入符号或节区。按 `/` 搜索，输入指令的虚拟地址并按回车可直接跳转。
- 点击蓝色操作数查看目标指令。右侧显示引用来源和调用位置，点击可定位。按 Esc 返回。
- 控制流图按基本块展示伪代码，绿色代表条件成立，橙色代表条件不成立，蓝色代表跳转或顺序执行。点击块地址查看对应汇编。
- JSON 中的 `functions` 包含指令和基本块。每个块的 `start`、`end` 是函数内的指令下标，包含起点且不包含终点。`references` 中的 `at` 是引用指令地址，`to` 是目标地址，无法解析时为 null。地址均为未加运行时偏移的虚拟地址，节区的 `offset` 从整个文件开头计算。

## 复现示例与测试

```sh
mkdir -p build
xcrun clang -arch arm64 -arch x86_64 -O1 examples/demo.c -o build/demo
python3 analyse.py build/demo -o build/example.html
open build/example.html
python3 -B -m unittest -v test_analyse
```

测试临时编译样本，不执行样本。若安装了 Google Chrome，测试还会用独立的临时配置检查离线报告交互。

## 分析范围

- 主要验证了 ARM64 和 x86_64 的 `__TEXT,__text`。函数边界优先采用 Mach-O 函数起点表，缺少该表时参考符号、入口和直接调用。生成的 `sub_地址` 名称用于定位，不代表原函数名。
- 伪代码逐条转换常见指令，保留寄存器、标志位、跳转和未知指令。返回值按常见整数返回寄存器近似表示。无法还原完整源码、变量类型、参数或全部标志位副作用。
- 字符串主要来自 C 字符串节和 Objective-C 名称节。间接调用、跳转表、动态派发和跨基本块的数据引用可能缺失。导出标志依据全局函数符号和导出表。
- 不支持加密代码、ELF 或 PE。分析和 HTML 报告会在内存中保存指令，大文件需要较多内存。报告含有目标程序的符号和字符串，分享前请检查内容。
