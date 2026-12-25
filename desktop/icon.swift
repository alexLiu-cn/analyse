import AppKit
let folder=URL(fileURLWithPath:"build/Analyse.iconset",isDirectory:true)
try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true)
// 使用矢量路径逐个绘制图标尺寸，保持小尺寸下的边缘清晰。
for base in [16,32,128,256,512] {
    for scale in 1...2 {
        let n=base*scale
        let bitmap=NSBitmapImageRep(bitmapDataPlanes:nil,pixelsWide:n,pixelsHigh:n,bitsPerSample:8,
            samplesPerPixel:4,hasAlpha:true,isPlanar:false,colorSpaceName:.deviceRGB,bytesPerRow:0,bitsPerPixel:0)!
        NSGraphicsContext.saveGraphicsState()
        let ctx=NSGraphicsContext(bitmapImageRep:bitmap)!
        NSGraphicsContext.current=ctx
        let c=ctx.cgContext
        c.scaleBy(x:CGFloat(n)/120,y:CGFloat(n)/120)
        let rect=NSRect(x:10,y:10,width:100,height:100)
        let tile=NSBezierPath(roundedRect:rect,xRadius:23,yRadius:23)
        let navy=NSColor(srgbRed:0.09,green:0.23,blue:0.71,alpha:1)
        NSGradient(starting:navy,ending:NSColor(srgbRed:0.26,green:0.59,blue:1,alpha:1))!.draw(in:tile,angle:75)
        let path=NSBezierPath()
        path.move(to:NSPoint(x:29,y:35))
        path.line(to:NSPoint(x:60,y:90))
        path.line(to:NSPoint(x:91,y:35))
        path.move(to:NSPoint(x:42,y:48))
        path.line(to:NSPoint(x:60,y:48))
        path.line(to:NSPoint(x:72,y:68))
        path.lineCapStyle = .round;path.lineJoinStyle = .round;path.lineWidth=8
        NSColor.white.setStroke();path.stroke()
        let dot=NSBezierPath(ovalIn:NSRect(x:52,y:40,width:16,height:16))
        NSColor(srgbRed:0.45,green:0.99,blue:0.92,alpha:1).setFill()
        dot.fill();navy.setStroke();dot.lineWidth=3;dot.stroke()
        NSGraphicsContext.restoreGraphicsState()
        let name="icon_\(base)x\(base)"+(scale==2 ? "@2x":"")+".png"
        try bitmap.representation(using:.png,properties:[:])!.write(to:folder.appendingPathComponent(name))
    }
}
