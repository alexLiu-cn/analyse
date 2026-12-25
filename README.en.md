# Analyse

[简体中文](README.md)

Analyse is an offline Mach-O static analysis tool for macOS. It reads the selected file without launching it. It uses Python 3.9 or later, the standard library and Xcode command line tools. Reports open in a browser without a network connection.

## Languages

Choose 简体中文 (`zh-Hans`), 繁體中文 (`zh-Hant`), English (`en`), 日本語 (`ja`), 한국어 (`ko`) or Русский (`ru`). English is the fallback.

- The desktop app follows macOS by default. Change the language on the welcome screen, in the toolbar or through the Language menu. The app remembers your choice. Select System default to reset it.
- The CLI checks `LC_ALL`, `LC_MESSAGES` and `LANG` in that order. Use `--lang` to override them for a single run. Regional tags such as `zh-TW` and `ja-JP` also work.
- HTML reports include all six languages. A new report opens in the language selected in the app or specified by `--lang`. Otherwise it follows the browser. You can switch offline using the toolbar. The browser remembers the choice for that report if local storage is available. Regenerate older reports to add the language selector.
- Instructions, registers, symbols, embedded strings, JSON field names and raw tool diagnostics retain their original text. Edit `locales.json` to update translations and rebuild the desktop app.

## Desktop

The desktop app uses AppKit and WebKit and requires system Python 3 and the Xcode tools. Run these commands from the project root to build and launch it.

```sh
python3 -B desktop/build.py
open ./Analyse.app
```

After building, you can double-click **Analyse.app** in the project root in Finder. Rebuild after changing the Python code, UI or translation resources.

Try **Open Example**, press **⌘O** or drop a file onto the window. When opening an app bundle, Analyse locates the main executable.

- Press **⌘F** to search by name, symbol, alias or hexadecimal instruction address. Press Return to navigate and Esc to go back.
- Browse functions, strings, imports and sections on the left. The function list is ordered by address. A P in the Type column marks a known function start. An empty cell indicates an inferred boundary. Hover to see the full name and export status.
- Use the center pane for disassembly, register-level pseudocode and control flow. The right pane shows references and linked libraries. Switching architecture starts a new analysis.
- For code sections larger than 256 KiB the app loads functions on demand. For linked ARM64 images above 4 MiB, the app indexes calls, jumps and common string references directly from machine code. Other on-demand sessions use a temporary disassembly file. Temporary files are released when the session ends.
- Press **⌘S** to save a standalone HTML report. On-demand sessions export the current function and global metadata. Smaller files export the full analysis.

## Command line

Run from the project root. Use a new filename for each export. Existing files are protected from overwrites.

```sh
python3 analyse.py --lang en --help
python3 analyse.py "/path/to/Example.app" --lang en -o example.html
python3 analyse.py ./build/demo --arch arm64
python3 analyse.py ./build/demo -f _score --pseudo
python3 analyse.py ./build/demo --arch x86_64 -o intel.json
python3 analyse.py ./build/demo -f _main -o main.txt
python3 analyse.py ./build/demo --focus _puts --focus _printf -o focus.html
```

Analyse supports macOS and iOS app bundles, Mach-O executables, dynamic libraries, plug-ins and object files. Universal binaries default to the host architecture when available. Use `--arch` to choose another slice. Addresses may differ across slices.

Use `--focus` when the binary has a function starts table. Repeat the flag to match any of several terms. A hexadecimal value starting with `0x` matches an instruction address. Other terms match substrings in names, aliases, assembly and comments. This mode writes the full disassembly to a temporary file. References cover only the selected functions. Strings, libraries and imports still cover the entire slice.

## Reading reports

- Press `/` to search. Enter an instruction address and press Return to jump. Blue operands and references are clickable. Press Esc to return.
- The control flow graph displays pseudocode by basic block. Green and orange edges indicate true and false branches. Blue edges indicate jumps or sequential execution. Click a block address to see the corresponding assembly.
- In JSON, each function contains instructions and basic blocks. Block indices include `start` and exclude `end`. A reference records the instruction address in `at` and the destination in `to`, which may be null. Virtual addresses exclude the runtime slide. Section offsets are relative to the start of the file.

## Example and tests

```sh
mkdir -p build
xcrun clang -arch arm64 -arch x86_64 -O1 examples/demo.c -o build/demo
python3 analyse.py build/demo --lang en -o build/example.html
open build/example.html
python3 -B -m unittest -v test_analyse
```

Tests compile temporary samples without executing them. When Google Chrome is installed, the tests also exercise the offline report and bundled desktop UI with isolated temporary profiles.

## Scope and limitations

The primary targets are ARM64 and x86_64 code in `__TEXT,__text`. Analyse uses function starts, symbols, exports, the entry point and direct call targets. Generated names such as `sub_100004000` identify addresses. When available, `dyld_info` and `swift-demangle` recover Objective-C and Swift names. Original symbols remain searchable through aliases.

Pseudocode approximates common instructions and register use. It cannot recover complete source code, types or all flag effects. Indirect calls, dynamic dispatch, jump tables and references across blocks may be missing. Encrypted code, ELF and PE are unsupported. Full analysis and large reports may use substantial memory. Check symbols and strings before sharing reports.
