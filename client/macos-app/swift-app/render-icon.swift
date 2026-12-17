import AppKit
import CoreGraphics
import Foundation

guard CommandLine.arguments.count >= 2 else {
    fputs("Usage: render-icon.swift <output.iconset> [logo.png] [menubar-out-dir]\n", stderr)
    exit(2)
}

let outDir = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
try FileManager.default.createDirectory(at: outDir, withIntermediateDirectories: true)

let scriptDir = URL(fileURLWithPath: CommandLine.arguments[0])
    .standardizedFileURL
    .deletingLastPathComponent()
let defaultLogoURL = URL(fileURLWithPath: "../../../assets/logo.png", relativeTo: scriptDir)
    .standardizedFileURL
let logoURL: URL = CommandLine.arguments.count >= 3
    ? URL(fileURLWithPath: CommandLine.arguments[2]).standardizedFileURL
    : defaultLogoURL
let sourceImage: NSImage? = FileManager.default.fileExists(atPath: logoURL.path)
    ? NSImage(contentsOf: logoURL)
    : nil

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
    gctx.imageInterpolation = .high
    let ctx = gctx.cgContext
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high
    ctx.clear(CGRect(x: 0, y: 0, width: size, height: size))

    if let img = sourceImage {
        let dest = NSRect(x: 0, y: 0, width: size, height: size)
        img.draw(
            in: dest,
            from: .zero,
            operation: .sourceOver,
            fraction: 1.0,
            respectFlipped: true,
            hints: [.interpolation: NSNumber(value: NSImageInterpolation.high.rawValue)]
        )
        return rep.representation(using: .png, properties: [:])
    }

    // Fallback vector shield icon when assets/logo.png is absent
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
    ctx.restoreGState()
    return rep.representation(using: .png, properties: [:])
}

if sourceImage != nil {
    fputs("[render-icon] Rendering iconset from \(logoURL.path)\n", stderr)
} else {
    fputs("[render-icon] WARNING: logo.png not found at \(logoURL.path), using fallback vector icon\n", stderr)
}

for (name, px) in specs {
    guard let data = renderIcon(px: px) else {
        fputs("Failed to render \(name)\n", stderr)
        exit(1)
    }
    try data.write(to: outDir.appendingPathComponent(name))
}

func renderStatusBarPng(px: Int) -> Data? {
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
    gctx.imageInterpolation = .high
    let ctx = gctx.cgContext
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high
    ctx.clear(CGRect(x: 0, y: 0, width: size, height: size))

    if let img = sourceImage {
        let inset = min(img.size.width, img.size.height) * (41.0 / 512.0)
        let cropRect = NSRect(
            x: inset,
            y: inset,
            width: img.size.width - inset * 2.0,
            height: img.size.height - inset * 2.0
        )
        img.draw(
            in: NSRect(x: 0, y: 0, width: size, height: size),
            from: cropRect,
            operation: .sourceOver,
            fraction: 1.0,
            respectFlipped: true,
            hints: [.interpolation: NSNumber(value: NSImageInterpolation.high.rawValue)]
        )
        return rep.representation(using: .png, properties: [:])
    }

    let inset = size * 0.04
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
    ctx.restoreGState()
    return rep.representation(using: .png, properties: [:])
}

if CommandLine.arguments.count >= 4 {
    let menuDir = URL(fileURLWithPath: CommandLine.arguments[3], isDirectory: true)
    try FileManager.default.createDirectory(at: menuDir, withIntermediateDirectories: true)
    for (name, px) in [("StatusBarIcon.png", 18), ("StatusBarIcon@2x.png", 36)] {
        guard let data = renderStatusBarPng(px: px) else {
            fputs("Failed to render \(name)\n", stderr)
            exit(1)
        }
        try data.write(to: menuDir.appendingPathComponent(name))
    }
}
