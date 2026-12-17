import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: render-icon.swift <output.iconset>\n", stderr)
    exit(2)
}

let outDir = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

let specs: [(String, Int)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

func renderIcon(px: Int) -> Data? {
    let size = CGFloat(px)
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else { return nil }
    rep.size = NSSize(width: size, height: size)

    NSGraphicsContext.saveGraphicsState()
    defer { NSGraphicsContext.restoreGraphicsState() }
    guard let gctx = NSGraphicsContext(bitmapImageRep: rep) else { return nil }
    NSGraphicsContext.current = gctx
    let ctx = gctx.cgContext
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)

    let inset = size * 0.08
    let rect = CGRect(x: inset, y: inset, width: size - inset * 2, height: size - inset * 2)
    let radius = rect.width * 0.225
    let squircle = CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)

    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    let cs = CGColorSpaceCreateDeviceRGB()
    let colors = [
        CGColor(red: 0.05, green: 0.10, blue: 0.22, alpha: 1.0),
        CGColor(red: 0.09, green: 0.22, blue: 0.48, alpha: 1.0),
        CGColor(red: 0.04, green: 0.46, blue: 0.72, alpha: 1.0),
    ] as CFArray
    if let grad = CGGradient(colorsSpace: cs, colors: colors, locations: [0.0, 0.55, 1.0]) {
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: rect.minX, y: rect.minY),
            end: CGPoint(x: rect.maxX, y: rect.maxY),
            options: []
        )
    }

    let glowColors = [
        CGColor(red: 0.45, green: 0.84, blue: 1.0, alpha: 0.30),
        CGColor(red: 0.45, green: 0.84, blue: 1.0, alpha: 0.0),
    ] as CFArray
    if let glow = CGGradient(colorsSpace: cs, colors: glowColors, locations: [0.0, 1.0]) {
        let center = CGPoint(x: rect.midX, y: rect.maxY - rect.height * 0.18)
        ctx.drawRadialGradient(glow, startCenter: center, startRadius: 0, endCenter: center, endRadius: rect.width * 0.65, options: [])
    }
    ctx.restoreGState()

    ctx.addPath(squircle)
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.20))
    ctx.setLineWidth(max(1.0, size * 0.012))
    ctx.strokePath()

    let cx = size * 0.50
    let topY = size * 0.78
    let shoulderY = size * 0.69
    let midY = size * 0.47
    let botY = size * 0.22
    let halfW = size * 0.23

    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: cx, y: topY))
    shield.addLine(to: CGPoint(x: cx + halfW, y: shoulderY))
    shield.addLine(to: CGPoint(x: cx + halfW, y: midY))
    shield.addQuadCurve(to: CGPoint(x: cx, y: botY), control: CGPoint(x: cx + halfW * 0.86, y: size * 0.30))
    shield.addQuadCurve(to: CGPoint(x: cx - halfW, y: midY), control: CGPoint(x: cx - halfW * 0.86, y: size * 0.30))
    shield.addLine(to: CGPoint(x: cx - halfW, y: shoulderY))
    shield.closeSubpath()

    ctx.saveGState()
    ctx.addPath(shield)
    ctx.setFillColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.94))
    ctx.fillPath()
    ctx.restoreGState()

    let bolt = CGMutablePath()
    bolt.move(to: CGPoint(x: cx + size * 0.025, y: size * 0.65))
    bolt.addLine(to: CGPoint(x: cx - size * 0.085, y: size * 0.49))
    bolt.addLine(to: CGPoint(x: cx - size * 0.005, y: size * 0.49))
    bolt.addLine(to: CGPoint(x: cx - size * 0.035, y: size * 0.34))
    bolt.addLine(to: CGPoint(x: cx + size * 0.088, y: size * 0.515))
    bolt.addLine(to: CGPoint(x: cx + size * 0.008, y: size * 0.515))
    bolt.closeSubpath()

    ctx.addPath(bolt)
    ctx.setFillColor(CGColor(red: 0.07, green: 0.27, blue: 0.56, alpha: 1.0))
    ctx.fillPath()

    return rep.representation(using: .png, properties: [:])
}

for (name, px) in specs {
    guard let data = renderIcon(px: px) else {
        fputs("Failed to render \(name)\n", stderr)
        exit(1)
    }
    try data.write(to: outDir.appendingPathComponent(name))
}
