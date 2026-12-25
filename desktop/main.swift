import AppKit
import WebKit
import UniformTypeIdentifiers

// 文件只由原生选取器、Finder 或拖放提供。网页不能指定任意本机路径。
final class Viewer: WKWebView {
    var onDrop: ((URL) -> Void)?
    func item(_ sender: NSDraggingInfo) -> URL? {
        (sender.draggingPasteboard.readObjects(forClasses: [NSURL.self],
            options: [.urlReadingFileURLsOnly:true]) as? [URL])?.first
    }
    func highlight(_ on: Bool) {
        evaluateJavaScript("document.getElementById('drag').hidden = " + (on ? "false" : "true"))
    }
    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        guard item(sender) != nil else { return [] }
        highlight(true)
        return .copy
    }
    override func draggingUpdated(_ sender: NSDraggingInfo) -> NSDragOperation {
        item(sender) != nil ? .copy : []
    }
    override func draggingExited(_ sender: NSDraggingInfo?) { highlight(false) }
    override func prepareForDragOperation(_ sender: NSDraggingInfo) -> Bool { item(sender) != nil }
    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        highlight(false)
        guard let url = item(sender) else { return false }
        onDrop?(url)
        return true
    }
}

@main
final class App: NSObject, NSApplicationDelegate, WKScriptMessageHandler, WKNavigationDelegate {
    static let shared = App()
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.regular)
        app.delegate = shared
        app.run()
    }

    let assets = Bundle.main.resourceURL!
    var window: NSWindow!
    var web: Viewer!
    var current: URL?
    var process: Process?
    var input: FileHandle?
    var generation = 0
    var ready = false
    var received = false
    var pendingURL: URL?

    func applicationDidFinishLaunching(_ notification: Notification) {
        makeMenu()
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .nonPersistent()
        cfg.userContentController.add(self, name:"host")
        web = Viewer(frame: .zero, configuration:cfg)
        web.navigationDelegate = self
        web.registerForDraggedTypes([.fileURL])
        web.onDrop = { [weak self] url in self?.openFile(url) }
        let screen = NSScreen.main?.visibleFrame.size ?? CGSize(width:1280,height:800)
        let rect = NSRect(x:0,y:0,width:min(1380,screen.width*0.91),height:min(940,screen.height*0.86))
        window = NSWindow(contentRect:rect,styleMask:[.titled,.closable,.miniaturizable,.resizable],backing:.buffered,defer:false)
        window.title="Analyse"
        window.contentMinSize=NSSize(width:920,height:610)
        window.contentView=web
        window.center()
        window.setFrameAutosaveName("AnalyseWorkspace")
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps:true)
        web.loadFileURL(assets.appendingPathComponent("index.html"), allowingReadAccessTo:assets.appendingPathComponent("index.html"))
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if let url = urls.first { openFile(url) }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication) -> Bool { true }
    func applicationWillTerminate(_ notification:Notification) { stop() }
    func webView(_ view:WKWebView, decidePolicyFor action:WKNavigationAction,
                 decisionHandler:@escaping (WKNavigationActionPolicy)->Void) {
        let target = action.request.url?.standardizedFileURL
        let own = assets.appendingPathComponent("index.html").standardizedFileURL
        decisionHandler(target == own ? .allow : .cancel)
    }
    func webView(_ view:WKWebView, didFinish navigation:WKNavigation!) {
        ready = true
        if let url=pendingURL { pendingURL=nil;openFile(url) }
    }
    func webViewWebContentProcessDidTerminate(_ webView:WKWebView) {
        stop()
        ready = false
        webView.reload()
    }
    func makeMenu(){
        let bar=NSMenu()
        func menu(_ title:String) -> NSMenu {
            let m=NSMenu(title:title)
            bar.addItem(withTitle:title,action:nil,keyEquivalent:"").submenu=m
            return m
        }
        let app=menu("Analyse")
        app.addItem(withTitle:"关于 Analyse",action:#selector(NSApplication.orderFrontStandardAboutPanel(_:)),keyEquivalent:"")
        app.addItem(.separator())
        app.addItem(withTitle:"隐藏 Analyse",action:#selector(NSApplication.hide(_:)),keyEquivalent:"h")
        app.addItem(withTitle:"退出 Analyse",action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
        let file=menu("文件")
        file.addItem(withTitle:"打开…",action:#selector(choose),keyEquivalent:"o").target=self
        file.addItem(withTitle:"打开示例",action:#selector(sample),keyEquivalent:"").target=self
        file.addItem(withTitle:"导出 HTML…",action:#selector(exportReport),keyEquivalent:"s").target=self
        file.addItem(.separator())
        file.addItem(withTitle:"关闭窗口",action:#selector(NSWindow.performClose(_:)),keyEquivalent:"w")
        let edit=menu("编辑")
        for (label,sel,key) in [("剪切","cut:","x"),("拷贝","copy:","c"),("粘贴","paste:","v"),("全选","selectAll:","a")] {
            edit.addItem(withTitle:label,action:NSSelectorFromString(sel),keyEquivalent:key)
        }
        edit.addItem(withTitle:"查找函数或地址",action:#selector(find),keyEquivalent:"f").target=self
        let view=menu("视图")
        view.addItem(withTitle:"放大",action:#selector(zoomIn),keyEquivalent:"=").target=self
        view.addItem(withTitle:"缩小",action:#selector(zoomOut),keyEquivalent:"-").target=self
        view.addItem(withTitle:"实际大小",action:#selector(resetZoom),keyEquivalent:"0").target=self
        NSApp.mainMenu=bar
    }
    @objc func zoomIn(){web.pageZoom=min(1.45,web.pageZoom+0.1)}
    @objc func zoomOut(){web.pageZoom=max(0.75,web.pageZoom-0.1)}
    @objc func resetZoom(){web.pageZoom=1}
    @objc func find(){web.evaluateJavaScript("search()")}
    @objc func exportReport(){web.evaluateJavaScript("saveReport()")}
    @objc func sample(){openFile(assets.appendingPathComponent("demo"))}
    @objc func choose(){
        let panel=NSOpenPanel()
        panel.canChooseFiles=true
        panel.canChooseDirectories=false
        panel.treatsFilePackagesAsDirectories=false
        panel.allowsMultipleSelection=false
        panel.prompt="打开并分析"
        panel.message="选择 macOS / iOS 应用包、Mach-O 程序、动态库或目标文件"
        panel.beginSheetModal(for:window){ [weak self] result in
            if result == .OK,let url=panel.url {self?.openFile(url)}
        }
    }

    func invoke(_ function:String, _ value:String){
        // 参数通过 WebKit 的结构化接口传递，文件名与分析结果都不拼接为脚本。
        web.callAsyncJavaScript(function+"(value)",arguments:["value":value],in:nil,in:.page){ result in
            if case .failure(let error)=result { NSLog("Analyse UI: %@",error.localizedDescription) }
        }
    }
    func stop(){
        generation += 1
        try? input?.close()
        if let task=process,task.isRunning {task.terminate()}
        process=nil;input=nil
    }
    func openFile(_ url:URL,arch:String?=nil){
        guard url.isFileURL else{return}
        guard ready else {pendingURL=url;return}
        stop()
        current=url
        let token=generation
        received=false
        window.title=url.lastPathComponent+" — Analyse"
        invoke("start",url.lastPathComponent)
        let task=Process(), output=Pipe(), requests=Pipe()
        task.executableURL=URL(fileURLWithPath:"/usr/bin/python3")
        task.currentDirectoryURL=assets
        var args=["-E","-s","-B","-u",assets.appendingPathComponent("analyse.py").path,"--desktop",url.path]
        if let arch=arch {args += ["--arch",arch]}
        task.arguments=args
        task.standardOutput=output
        task.standardInput=requests
        do {try task.run()} catch {failed(error.localizedDescription);return}
        process=task
        input=requests.fileHandleForWriting
        // 分块读取，避免大文件索引堵塞管道。重新导入后丢弃旧任务的迟到消息。
        DispatchQueue.global(qos:.userInitiated).async { [weak self] in
            var buffer=Data()
            let reader=output.fileHandleForReading
            while true {
                let chunk=reader.availableData
                if chunk.isEmpty {break}
                buffer.append(chunk)
                var begin=buffer.startIndex
                for i in chunk.indices where chunk[i]==10 {
                    let end=buffer.endIndex-chunk.count+i
                    let line=String(decoding:buffer[begin..<end],as:UTF8.self)
                    begin=end+1
                    DispatchQueue.main.async {
                        guard let self=self,self.generation==token else{return}
                        if !line.hasPrefix("{\"progress\"") {self.received=true}
                        self.invoke("receive",line)
                    }
                }
                if begin>buffer.startIndex {buffer.removeSubrange(buffer.startIndex..<begin)}
            }
            task.waitUntilExit()
            DispatchQueue.main.async {
                guard let self=self,self.generation==token else{return}
                if !self.received {self.failed("未收到分析结果。请确认已安装 Xcode 命令行工具。")}
                else if task.terminationStatus != 0 && task.terminationReason == .uncaughtSignal {
                    self.failed("分析进程已停止，请重新打开文件。")
                }
            }
        }
    }
    func failed(_ message:String){
        stop()
        web.evaluateJavaScript("document.getElementById('busy').hidden=true")
        invoke("errorMessage",message)
    }
    func save(_ json:String){
        guard let url=current else{return}
        let save=NSSavePanel()
        save.allowedContentTypes=[.html]
        save.nameFieldStringValue=url.deletingPathExtension().lastPathComponent+"-Analyse.html"
        save.beginSheetModal(for:window){ [weak self] response in
            guard response == .OK,let self=self, let target=save.url else{return}
            do {
                let template=try String(contentsOf:self.assets.appendingPathComponent("report.html"),encoding:.utf8)
                let safe=json.replacingOccurrences(of:"<",with:"\\u003c")
                try template.replacingOccurrences(of:"<!--DATA-->",with:safe).write(to:target,atomically:true,encoding:.utf8)
            }catch{self.invoke("errorMessage",error.localizedDescription)}
        }
    }
    func userContentController(_ userContentController:WKUserContentController,didReceive message:WKScriptMessage){
        guard message.frameInfo.isMainFrame,let body=message.body as? [String:Any],let action=body["op"] as? String else{return}
        switch action {
        case "open":choose()
        case "demo":sample()
        case "cancel":
            stop();window.title="Analyse"
            web.evaluateJavaScript("document.getElementById('busy').hidden=true")
        case "arch":
            if let url=current,let arch=body["arch"] as? String {openFile(url,arch:arch)}
        case "save":
            if let json=body["json"] as? String {save(json)}
        case "query":
            guard let request=body["request"] as? [String:Any],let handle=input,process?.isRunning==true else{
                failed("分析会话已结束，请重新打开文件。");return
            }
            do{
                var data=try JSONSerialization.data(withJSONObject:request)
                data.append(10)
                try handle.write(contentsOf:data)
            }catch{failed(error.localizedDescription)}
        default:break
        }
    }
}
