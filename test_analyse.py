import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import i18n
from analyse import listing, render_html
from analysis import analyze, blocks, classify, string_target
from function_names import FunctionCatalog, demangle
from macho import architecture, executable, layout
from desktop_backend import IndexedImage

ROOT = Path(__file__).resolve().parent
CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")


class MachOTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.folder = Path(cls.tmp.name)
        cls.fat = cls.folder / "demo sample"
        cls.cc = ["xcrun", "clang", "-O1", str(ROOT / "examples/demo.c")]
        # 测试只编译和读取样本，绝不运行样本。
        subprocess.run(cls.cc + ["-arch", "arm64", "-arch", "x86_64", "-o", cls.fat], check=True)
        cls.report = analyze(cls.fat, "arm64")

    def test_architectures(self):
        for arch in ("arm64", "x86_64"):
            with self.subTest(arch=arch):
                data = analyze(self.fat, arch)
                self.assertEqual(data["arch"], arch)
                score, main = data["functions"]
                self.assertEqual((score["name"], main["name"]), ("_score", "_main"))
                self.assertEqual(main["address"], data["entry"])
                self.assertIn("_printf", data["imports"])
                self.assertTrue(any("libSystem" in lib for lib in data["libraries"]))
                self.assertIn((main["address"], score["address"]), [
                    (r["function"], r["to"]) for r in data["references"] if r["kind"] == "call"])
                self.assertEqual({r["name"] for r in data["references"] if r["kind"] == "string"},
                                 {"negative input", "score = %d\n"})
                self.assertEqual({e["kind"] for e in score["blocks"][0]["edges"]}, {"true", "false"})
                self.assertIn("goto loc_", listing(data, "_score", True))
                self.assertIn("_score(…)", listing(data, hex(data["entry"]), True))
                self.assertNotIn("_main", listing(data, "_score", False))

    def test_arm64e_variants(self):
        self.assertEqual(architecture(0x100000c, 0x80000002), "arm64e")
        self.assertEqual(architecture(0x100000c, 0x8000000c), "arm64e.x1")
        self.assertEqual(architecture(0x100000c, 0), "arm64")

    def test_objc_methods(self):
        # 剥离本地符号后仍应通过运行时信息识别实例方法、类方法和外部类的分类。
        source = self.folder / "Guide.m"
        source.write_text("""
            #import <Foundation/NSObject.h>
            @interface Guide : NSObject
            + (int)answer;
            - (int)add:(int)n;
            @end
            @implementation Guide
            + (int)answer { return 42; }
            - (int)add:(int)n { return n+10; }
            @end
            @implementation NSObject (GuideExtras)
            - (int)demoCategory { return 3; }
            @end
            int main(void) { return 0; }
        """)
        dest = self.folder / "Guide"
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-arch", "x86_64",
                        "-framework", "Foundation", source, "-o", dest], check=True)
        subprocess.run(["xcrun", "strip", "-x", dest], check=True)
        for arch in ("arm64", "x86_64"):
            report = analyze(dest, arch)
            methods = {f["name"]: f for f in report["functions"] if f["source"] == "objc"}
            self.assertEqual(set(methods), {"+[Guide answer]", "-[Guide add:]", "-[NSObject demoCategory]"})
            category = methods["-[NSObject demoCategory]"]
            self.assertEqual(analyze(dest, arch, ["demoCategory"])["functions"], [category])
            image = IndexedImage(dest, layout(dest, arch), lambda _: None)
            self.addCleanup(image.stream.close)
            self.assertEqual(image.function(category["address"])["fn"], category)

    def test_export_trie_and_swift(self):
        # 模拟只有导出表保留 Swift 名称的切片，排除非代码导出，验证共享入口和别名。
        raw = "_$s5Books22BookOrientationTrackerCfd"
        pretty = "Books.BookOrientationTracker.deinit"
        report = layout(self.fat, "arm64")
        score, main = [f["address"] for f in self.report["functions"]]
        meta = (f"{score:016x}\n{main:016x}\nExports trie:\n0x{score:X}  {raw}\n"
                f"0x{main:X}  _entry\n0x100000000  __mh_execute_header\n")
        with patch("function_names.read_metadata", return_value=(meta, "")):
            catalog = FunctionCatalog(self.fat, report)
        self.assertEqual(catalog.heads, {score, main})
        self.assertEqual(catalog.function(score), dict(address=score, name=pretty, source="swift",
                                                       exported=True, aliases=[raw]))
        self.assertEqual(catalog.function(main)["source"], "export")
        self.assertEqual(catalog.matches([raw]), {score})
        self.assertEqual(catalog.matches(["orientationtracker"]), {score})
        catalog.methods[score].extend(["-[Guide answer]", "-[Guide value]"])
        self.assertEqual(catalog.function(score)["aliases"], ["-[Guide value]", pretty, raw])
        with patch("function_names.subprocess.run", side_effect=FileNotFoundError("swift-demangle")):
            warnings = []
            self.assertEqual(demangle([raw], warnings), {})
            self.assertTrue(warnings)

    def test_swift_calls(self):
        # 用固定 Swift 符号编译小样本，检查三种分析路径都保留调用目标和原始名称。
        dest = self.folder / "SwiftName"
        source = """
            int demo(void) __asm__("_$s4Demo5scoreSiyF");
            __attribute__((noinline)) int demo(void) { return 42; }
            int main(void) { return demo(); }
        """
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-x", "c", "-", "-o", dest],
                       input=source, text=True, check=True)
        report = analyze(dest)
        score, main = report["functions"]
        self.assertEqual(score["name"], "Demo.score() -> Swift.Int")
        self.assertIn(score["name"], listing(report, score["aliases"][0], False))
        self.assertIn(score["name"], listing(report, "_main", True))
        self.assertEqual(analyze(dest, focus=["Demo.score"])["functions"], [score])
        with patch("desktop_backend.ARM64_RANGE_THRESHOLD", 0):
            image = IndexedImage(dest, layout(dest), lambda _: None)
            self.addCleanup(image.stream.close)
            self.assertEqual(image.names[score["address"]], score["name"])
            self.assertEqual(image.function(main["address"])["outgoing"][0]["name"], score["name"])

    def test_desktop_index(self):
        for arch in ("arm64", "x86_64"):
            image = IndexedImage(self.fat, layout(self.fat, arch), lambda message: None)
            self.addCleanup(image.stream.close)
            full = analyze(self.fat, arch)
            self.assertEqual([f["name"] for f in image.functions], ["_score", "_main"])
            score, main = full["functions"]
            loaded = image.function(score["instructions"][1]["address"])
            self.assertEqual(loaded["fn"], score)
            self.assertEqual(loaded["incoming"][0]["function"], main["address"])
            self.assertEqual(image.named["_puts"][0]["function"], score["address"])
            self.assertEqual(image.incoming[full["strings"][0]["address"]][0]["function"], score["address"])
            self.assertEqual(image.function(main["address"])["fn"], main)

    def test_desktop_protocol(self):
        cmd = [sys.executable, "-B", ROOT/"analyse.py", "--desktop"]
        result = subprocess.run(cmd + [self.fat, "--arch", "arm64"], capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout.splitlines()[-1])["data"], self.report)
        bad = subprocess.run(cmd + [ROOT/"README.md"], capture_output=True)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("error", json.loads(bad.stdout))

    def test_index_without_metadata(self):
        # 去掉起点表和符号。中间函数既不是代码段首地址，也不是程序入口。
        source = self.folder / "no-table.c"
        source.write_text("""
            __attribute__((noinline)) int first(int x) { return x + 1; }
            __attribute__((noinline)) int second(int x) { return first(x) + 1; }
            int main(int argc, char **argv) { return second(argc) + 1; }
        """)
        binary = self.folder / "no-table"
        subprocess.run(["xcrun", "clang", "-O1", "-Wl,-no_function_starts", "-arch", "arm64",
                        "-arch", "x86_64", source, "-o", binary], check=True)
        stripped = self.folder / "no-metadata"
        subprocess.run(["xcrun", "strip", "-o", stripped, binary], check=True)
        for arch, threshold in (("arm64", 0), ("arm64", 1024), ("x86_64", 1024)):
            with self.subTest(arch=arch, threshold=threshold), patch("desktop_backend.ARM64_RANGE_THRESHOLD", threshold):
                image = IndexedImage(stripped, layout(stripped, arch), lambda _: None)
                self.addCleanup(image.stream.close)
                first, second, main = image.functions
                self.assertEqual(second["source"], "inferred")
                self.assertEqual(main["source"], "entry")
                self.assertEqual(image.function(first["address"])["incoming"][0]["function"], second["address"])
                self.assertEqual(image.function(second["address"])["incoming"][0]["function"], main["address"])

    def test_arm64_range_index(self):
        # 强制小样本走大文件分支，检查切片选择、反向调用、字符串与按地址读取。
        with patch("desktop_backend.ARM64_RANGE_THRESHOLD", 0):
            image = IndexedImage(self.fat, layout(self.fat, "arm64"), lambda _: None)
            self.addCleanup(image.stream.close)
            score, main = self.report["functions"]
            result = image.function(score["address"] + 4)
            self.assertEqual(result["fn"]["name"], "_score")
            self.assertEqual(result["incoming"][0]["function"], main["address"])
            self.assertEqual(result["fn"]["blocks"], score["blocks"])
            for fn in (score, main):
                loaded = image.function(fn["address"])
                self.assertEqual([(i["address"], i["bytes"], i["op"]) for i in loaded["fn"]["instructions"]],
                                 [(i["address"], i["bytes"], i["op"]) for i in fn["instructions"]])
                self.assertEqual(loaded["outgoing"], [r for r in self.report["references"]
                                                     if r["function"] == fn["address"]])
            self.assertEqual(image.named["_puts"][0]["function"], score["address"])
            self.assertEqual(image.incoming[self.report["strings"][0]["address"]][0]["function"], score["address"])

    def test_focus(self):
        score, main = self.report["functions"]
        # 关键词与函数内部指令地址都应命中完整函数，且不能拼入相邻函数。
        for term in ["_PUTS", hex(score["instructions"][1]["address"])]:
            result = analyze(self.fat, "arm64", [term])
            self.assertEqual(result["functions"], [score])
            self.assertEqual({r["function"] for r in result["references"]}, {score["address"]})
        both = analyze(self.fat, "arm64", ["_puts", hex(main["address"])])
        self.assertEqual(both["functions"], self.report["functions"])
        with self.assertRaises(ValueError):
            analyze(self.fat, "arm64", ["0xdeadbeef"])

    def test_stripped(self):
        dest = self.folder / "stripped"
        subprocess.run(["xcrun", "strip", "-o", dest, self.fat], check=True)
        data = analyze(dest, "arm64")
        score, main = data["functions"]
        self.assertTrue(score["name"].startswith("sub_"))
        self.assertEqual(score["source"], "table")
        self.assertEqual(main["address"], data["entry"])
        self.assertIn(score["address"], [r["to"] for r in data["references"] if r["kind"] == "call"])

    def test_chinese_strings(self):
        dest = self.folder / "utf8"
        source = '#include <stdio.h>\nint main(void){ return puts("你好，世界"); }'
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-x", "c", "-", "-o", dest],
                       input=source.encode(), check=True)
        data = analyze(dest)
        self.assertIn("你好，世界", [r["name"] for r in data["references"] if r["kind"] == "string"])
        # 单独验证缺少页地址时的八进制解析，以及同文多地址的歧义处理。
        row = dict(op="add", args="", note=r'literal pool for: "\344\275\240"')
        self.assertEqual(string_target(row, {}, {"你": [42]}, {}), 42)
        self.assertIsNone(string_target(row, {}, {"你": [42, 45]}, {}))

    def test_object_and_dylib(self):
        for flag in ("-c", "-dynamiclib"):
            dest = self.folder / ("example" + flag)
            subprocess.run(self.cc + [flag, "-arch", "arm64", "-o", dest], check=True)
            data = analyze(dest)
            self.assertIsNone(data["entry"])
            self.assertIn("_score", [r["name"] for r in data["references"] if r["kind"] == "call"])
            self.assertIn("_puts", data["imports"])
            self.assertEqual(data["object"], flag == "-c")

    def test_bundles(self):
        for plist, folder in [("Info.plist", "."), ("Contents/Info.plist", "Contents/MacOS")]:
            app = self.folder / ("Mac.app" if folder != "." else "Mobile.app")
            (app / folder).mkdir(parents=True)
            shutil.copyfile(self.fat, app / folder / "demo")
            (app / plist).write_bytes(plistlib.dumps({"CFBundleExecutable": "demo"}))
            self.assertEqual(analyze(app, "arm64")["entry"], self.report["entry"])
            (app / plist).write_bytes(plistlib.dumps({"CFBundleExecutable": "../demo"}))
            with self.assertRaises(ValueError):
                executable(app)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            layout(self.fat, "mips")
        bad = self.folder / "truncated"
        for chunk in (b"", b"invalid", self.fat.read_bytes()[:70], b"\xcf\xfa\xed\xfe"):
            bad.write_bytes(chunk)
            with self.assertRaises(ValueError):
                analyze(bad)

    def test_loop(self):
        rows = [dict(address=a,kind=classify(op,True),target=target)
                for a,op,target in [(0,"mov",None),(4,"sub",None),(8,"cbnz",4),(12,"ret",None)]]
        graph = blocks(rows)
        self.assertEqual([e["to"] for e in graph[1]["edges"]], [4, 12])
        self.assertFalse(graph[-1]["edges"])

    def test_export(self):
        dest = self.folder / "out.json"
        cmd = [sys.executable, "-B", ROOT/"analyse.py", self.fat, "--arch", "arm64", "-o", dest]
        subprocess.run(cmd, check=True, capture_output=True)
        self.assertEqual(json.loads(dest.read_text()), self.report)
        dest.write_text("keep")
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        self.assertEqual(dest.read_text(), "keep")
        payload = "</script><script>alert(1)</script>"
        self.assertNotIn(payload, render_html(dict(self.report, file=payload)))

    def test_locales(self):
        self.assertEqual(set(i18n.MESSAGES), {"zh-Hans", "zh-Hant", "en", "ja", "ko", "ru"})
        for tag, code in [("zh_CN.UTF-8", "zh-Hans"), ("zh-Hans-HK", "zh-Hans"), ("zh_TW", "zh-Hant"),
                          ("zh-HK", "zh-Hant"), ("ko_KR", "ko"), ("ja-JP", "ja"), ("ru", "ru"),
                          ("en-US", "en"), ("fr_FR", "en"), ("C", "en")]:
            with patch.dict(os.environ, {"LC_ALL": tag}):
                self.assertEqual(i18n.system_language(), code)
        # 每种语言的参数编号必须相同，允许翻译调整顺序。
        base = i18n.MESSAGES["en"]
        for code, table in i18n.MESSAGES.items():
            self.assertEqual(table.keys(), base.keys(), code)
            for key, value in table.items():
                self.assertTrue(value.strip(), (code, key))
                self.assertCountEqual(re.findall(r"{\d+}", value), re.findall(r"{\d+}", base[key]), (code, key))

    def test_cli_languages(self):
        cmd = [sys.executable, "-B", ROOT/"analyse.py"]
        def run(*args):
            return subprocess.run([*cmd, *args], capture_output=True, text=True)
        for code, table in i18n.MESSAGES.items():
            with self.subTest(code=code):
                self.assertIn(table["cli.description"], run("--help", "--lang", code).stdout)
                self.assertIn(table["err.format"], run("--lang", code, ROOT/"README.md").stderr)
                self.assertIn(table["cli.required"], run("--lang", code).stderr)
                result = run(self.fat, "--lang="+code, "--arch", "arm64", "--focus", "_score")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(table["focused"].format(2), result.stdout)
                self.assertIn("_score", result.stdout)
        self.assertEqual(run("--lang", "bad", self.fat).returncode, 2)
        dest = self.folder / "localized.json"
        address = hex(self.report["functions"][0]["address"])
        result = run(self.fat, "--arch", "arm64", "--lang", "zh-TW", "--focus", address, "-o", dest)
        self.assertEqual(result.returncode, 0, result.stderr)
        content = json.loads(dest.read_text())
        self.assertNotIn("warningParts", content)
        self.assertEqual(content["functions"], [self.report["functions"][0]])
        self.assertIn(i18n.MESSAGES["zh-Hant"]["focused"].format(2), content["warnings"])

    @unittest.skipUnless(CHROME.is_file(), "未安装 Chrome，跳过浏览器交互测试")
    def test_browser(self):
        # 在临时页面中模拟点击，使用隔离配置的无头浏览器，不访问用户浏览记录。
        checks = """
        <script>
        const modes=document.querySelectorAll(".bar button"),tabs=document.querySelectorAll("#tabs button");
        function check(ok,msg){if(!ok)throw new Error(msg)}
        check($("name").textContent==="_main","entry");
        const columns=[...$("columns").children], cells=[...$("list").querySelector(".active").children];
        check(columns.map(c=>c.textContent).join(",")==="Address,Type,Name","column titles");
        check(cells.map(c=>c.textContent).join(",")==="0x"+dataForTest().entry.toString(16)+",P,_main","row");
        check(cells.every((c,i)=>c.getBoundingClientRect().left===columns[i].getBoundingClientRect().left),"alignment");
        document.querySelector("#code .line button").click();
        check($("name").textContent==="_score","call");
        modes[2].click();
        check(document.querySelectorAll(".node").length===3,"nodes");
        check(document.querySelectorAll("svg path").length===2,"edges");
        check(document.querySelector(".node").offsetHeight>50,"layout");
        // 切换语言不应丢失函数、控制流、历史或目标字符串。
        for(const [code,tab] of Object.entries({"zh-Hant":"函式",ja:"関数",ko:"함수",ru:"Функции",en:"Functions","zh-Hans":"函数"})){
          $("language").value=code;$("language").dispatchEvent(new Event("change"));
          check(document.documentElement.lang===code&&tabs[0].textContent===tab,"language "+code);
          check(document.querySelector(".node div").textContent.includes(labels[code]["kind.true"]),"edge label");
          check($("name").textContent==="_score"&&$("refs").textContent.includes("negative input"),"original text");
          check($("refs").textContent.includes(labels[code].focused.replace("{0}",2)),"warning");
          check($("search").placeholder.includes(labels[code].search),"search");
        }
        modes[1].click();
        check($("code").textContent.includes("goto loc_"),"pseudo");
        $("back").click();
        check($("name").textContent==="_main","back");
        $("search").value="scoreAlias";$("search").dispatchEvent(new Event("input"));
        $("search").dispatchEvent(new KeyboardEvent("keydown",{key:"Enter"}));
        check($("name").textContent==="_score" && $("refs").textContent.includes("scoreAlias"),"alias");
        check($("code").querySelector(".label").textContent==="_score:","function label");
        const inner=dataForTest().functions[0].instructions[1].address;
        function dataForTest(){return JSON.parse($("data").textContent)}
        $("search").value="0x"+inner.toString(16);$("search").dispatchEvent(new Event("input"));
        check($("count").textContent==="1 项","address result");
        $("list").firstChild.click();
        check($("code").querySelector(".focus .addr").textContent===$("search").value,"address jump");
        tabs[1].click();
        check($("columns").hidden,"hide columns");
        $("search").value="negative";$("search").dispatchEvent(new Event("input"));
        $("list").firstChild.click();$("refs").querySelector("button").click();
        check($("name").textContent==="_score" && $("code").querySelector(".focus"),"xref");
        // 大型函数目录要能直接定位到中间、滚动到底部并保留长名称。
        const large=dataForTest(),list=$("list"),longName="Books."+"VeryLongName".repeat(10);
        large.functions=Array.from({length:39067},(_,i)=>{
          const address=0x100000000+i*4;
          return {address,name:longName+i,source:i===39066?"inferred":"table",
                  instructions:[{address,op:"ret",args:"",bytes:""}],blocks:[{address}]};
        });
        large.references=[];large.entry=large.functions[23000].address;
        $("search").value="";mount(large);
        const active=list.querySelector(".active");
        check(active&&active.title.includes(longName+"23000")&&list.childElementCount<200,"virtual list");
        check(active.getBoundingClientRect().top>=list.getBoundingClientRect().top
          &&active.getBoundingClientRect().bottom<=list.getBoundingClientRect().bottom,"reveal");
        check(active.lastChild.scrollWidth>active.lastChild.clientWidth&&active.offsetHeight===22,"ellipsis");
        list.scrollTop=list.scrollHeight;list.dispatchEvent(new Event("scroll"));
        check(list.lastChild.children[1].textContent===""&&list.lastChild.title.includes(longName+"39066"),"last row");
        list.lastChild.click();
        check($("name").textContent===longName+"39066","last jump");
        document.body.replaceChildren("BROWSER_PASS");
        </script>
        """
        score, main = self.report["functions"]
        sample = dict(self.report, functions=[dict(score, aliases=["scoreAlias"]), main],
                      warningParts=[["focused", 2]])
        self.check_page(render_html(sample, "en"), checks)

    @unittest.skipUnless(CHROME.is_file(), "未安装 Chrome，跳过桌面界面测试")
    def test_desktop_languages(self):
        # 直接验证应用包中的页面，用消息替身模拟原生偏好设置和文件选择。
        resources = ROOT/"Analyse.app/Contents/Resources"
        self.assertEqual(json.loads((resources/"locales.json").read_text()), i18n.MESSAGES)
        checks = """
        <script>
        function check(ok,msg){if(!ok)throw new Error(msg)}
        let saved=null;
        window.webkit={messageHandlers:{host:{postMessage(msg){
          if(msg.op==="language")applyDesktopLanguage({choice:msg.choice,system:"zh-Hant"});
          if(msg.op==="save")saved=JSON.parse(msg.json);
        }}}};
        applyDesktopLanguage({choice:"auto",system:"zh-Hant"});
        check(getComputedStyle($("welcome")).display==="flex"&&$("welcome").checkVisibility(),"welcome");
        check(document.querySelector(".lead").textContent==="Mach-O 靜態分析","system");
        $("welcomeLanguage").value="ja";$("welcomeLanguage").dispatchEvent(new Event("change"));
        check($("language").value==="ja"&&$("sample").textContent.includes("サンプル"),"welcome switch");
        start("demo");
        check($("phase").textContent===labels.ja["app.read"],"progress");
        receive(document.getElementById("fixture").textContent);
        $("search").value="score";$("search").dispatchEvent(new Event("input"));
        for(const code of Object.keys(labels)){
          $("language").value=code;$("language").dispatchEvent(new Event("change"));
          check($("welcomeLanguage").value===code&&$("export").textContent===labels[code]["app.exportReport"],"controls");
          check($("search").value==="score"&&$("list").textContent.includes("_score"),"search");
          check($("name").textContent==="_main"&&$("welcome").hidden,"function");
          check(document.querySelector("header").scrollWidth<=innerWidth,"toolbar");
        }
        saveReport();
        check(saved.functions[0].name==="_score","save");
        document.body.replaceChildren("BROWSER_PASS");
        </script>
        """
        payload = json.dumps({"data": self.report}).replace("<", r"\u003c")
        fixture = f'<script type="application/json" id="fixture">{payload}</script>'
        self.check_page((resources/"index.html").read_text(), fixture+checks)

    def check_page(self, html, checks):
        page = self.folder / (self._testMethodName+".html")
        page.write_text(html.replace("</body>", checks+"</body>"))
        result = subprocess.run([CHROME, "--headless", "--disable-background-networking",
                                 "--no-first-run", "--no-default-browser-check",
                                 "--window-size=920,640", "--user-data-dir="+str(page.with_suffix("")),
                                 "--dump-dom", page.as_uri()], capture_output=True, text=True, timeout=40)
        self.assertTrue("<body>BROWSER_PASS" in result.stdout, result.stderr[-500:])


if __name__ == "__main__":
    unittest.main()
