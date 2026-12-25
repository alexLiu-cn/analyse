"""在项目根目录构建可用 Finder 启动的 macOS 应用包。"""
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
import i18n

APP = ROOT / "Analyse.app" / "Contents"
RES = APP / "Resources"
MAC = APP / "MacOS"
BUILD = ROOT / "build"
for folder in [RES, MAC, BUILD]:
    folder.mkdir(parents=True, exist_ok=True)


def run(*cmd):
    subprocess.run(cmd, cwd=ROOT, check=True)


def read(name):
    return (HERE/name).read_text(encoding="utf8")


# 桌面窗口和独立 HTML 共用相同的反汇编、调用导航、控制流渲染器。
(RES/"report.html").write_text(i18n.template(), encoding="utf8")
html = i18n.template(desktop=True)
html = html.replace("</style>",read("style.css")+"</style>",1)
html = html.replace('<script type="application/json" id="data"><!--DATA--></script>',"")
html = html.replace("<body>", "<body>"+read("shell.html"), 1)
html = html.replace("<header><b>Analyse</b>", """<header>
<button id="open" onclick="send('open')" data-title="app.openFile" data-shortcut=" ⌘O">
<svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M2 16V5Q2 3 4 3H8L10 5H16Q18 5 18 7V9M2 16L5 9H19L16 16Z"/></svg><span data-i18n="app.open"></span></button>""")
html = html.replace('<span id="arch"></span>','<span id="arch"></span><select id="slice" data-aria="app.arch"></select>')
html = html.replace("</header>", """<button id="export" data-title="app.export" data-shortcut=" ⌘S" onclick="saveReport()"></button></header>""", 1)
html = html.replace("</body>", "<script>"+read("shell.js")+"</script></body>",1)
(RES/"index.html").write_text(html, encoding="utf8")

for filename in ["analyse.py","analysis.py","function_names.py","macho.py","pseudo.py","desktop_backend.py","i18n.py","locales.json"]:
    shutil.copyfile(ROOT/filename, RES/filename)

# 内置双架构示例，供用户直接体验函数跳转与切片切换。
run("xcrun","clang","-arch","arm64","-arch","x86_64","-O1",ROOT/"examples/demo.c","-o",RES/"demo")
run("xcrun","swiftc","-parse-as-library","-swift-version","5","-O","-module-cache-path",BUILD/"swift-cache",
    HERE/"main.swift","-o",MAC/"Analyse")
run("xcrun","swift","-module-cache-path",BUILD/"swift-cache",HERE/"icon.swift")
run("/usr/bin/iconutil","-c","icns",BUILD/"Analyse.iconset","-o",RES/"Analyse.icns")
info = {
    "CFBundleDevelopmentRegion":"en","CFBundleLocalizations":list(i18n.MESSAGES),
    "CFBundleName":"Analyse","CFBundleExecutable":"Analyse","CFBundlePackageType":"APPL",
    "CFBundleIdentifier":"local.starspulse.analyse","CFBundleShortVersionString":"1.0",
    "CFBundleVersion":"1","LSMinimumSystemVersion":"13.0","NSHighResolutionCapable":True,
    "CFBundleIconFile":"Analyse","NSPrincipalClass":"NSApplication",
    "CFBundleDocumentTypes":[{"CFBundleTypeName":"Mach-O","CFBundleTypeRole":"Viewer",
        "LSHandlerRank":"Alternate","LSItemContentTypes":["com.apple.application-bundle","public.unix-executable",
                                                        "com.apple.mach-o-binary","public.data"]}]
}
(APP/"Info.plist").write_bytes(plistlib.dumps(info))
run("/usr/bin/codesign","--force","--sign","-",APP.parent)
run("/usr/bin/codesign","--verify","--strict",APP.parent)
print(APP.parent)
