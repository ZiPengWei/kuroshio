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

func buildWaveTemplateMask512(from img: NSImage) -> (NSImage, CGRect)? {
    let dim = 512
    guard let srcRep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: dim,
        pixelsHigh: dim,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: dim * 4,
        bitsPerPixel: 32
    ), let maskRep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: dim,
        pixelsHigh: dim,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: dim * 4,
        bitsPerPixel: 32
    ) else { return nil }
    srcRep.size = NSSize(width: dim, height: dim)
    maskRep.size = NSSize(width: dim, height: dim)

    NSGraphicsContext.saveGraphicsState()
    guard let gctx = NSGraphicsContext(bitmapImageRep: srcRep) else {
        NSGraphicsContext.restoreGraphicsState()
        return nil
    }
    NSGraphicsContext.current = gctx
    gctx.imageInterpolation = .high
    gctx.cgContext.clear(CGRect(x: 0, y: 0, width: dim, height: dim))
    img.draw(
        in: NSRect(x: 0, y: 0, width: dim, height: dim),
        from: .zero,
        operation: .sourceOver,
        fraction: 1.0,
        respectFlipped: true,
        hints: [.interpolation: NSNumber(value: NSImageInterpolation.high.rawValue)]
    )
    NSGraphicsContext.restoreGraphicsState()

    guard let srcPtr = srcRep.bitmapData, let maskPtr = maskRep.bitmapData else { return nil }
    let srcBpr = srcRep.bytesPerRow
    let maskBpr = maskRep.bytesPerRow
    memset(maskPtr, 0, maskBpr * dim)

    var minX = dim
    var maxX = -1
    var minY = dim
    var maxY = -1

    let cx = 256.0
    let cy = 258.0
    let hx = 184.0
    let hy = 180.0
    let rad = 86.0

    for y in 0..<dim {
        let dy = max(abs(Double(y) - cy) - (hy - rad), 0.0)
        let srcRow = y * srcBpr
        let maskRow = y * maskBpr
        for x in 0..<dim {
            let dx = max(abs(Double(x) - cx) - (hx - rad), 0.0)
            let dist = hypot(dx, dy) - rad
            if dist >= 0.0 { continue }
            let m = dist > -12.0 ? (-dist / 12.0) : 1.0

            let so = srcRow + x * 4
            let a = srcPtr[so + 3]
            if a < 128 { continue }
            let r = Int(srcPtr[so])
            let g = Int(srcPtr[so + 1])
            let b = Int(srcPtr[so + 2])

            if (x + y) < 285 && (b - r) < 95 && g < 150 { continue }

            let lum = 0.2126 * Double(r) + 0.7152 * Double(g) + 0.0722 * Double(b)
            let cyanEnergy = max(0.0, Double(g) - 0.55 * Double(r) - 36.0) * 1.65
            let foamEnergy = max(0.0, lum - 115.0) * 2.2
            let val = max(cyanEnergy, foamEnergy) * m
            let alpha = Int(max(0.0, min(255.0, (val - 18.0) * 2.4)))
            if alpha <= 0 { continue }

            let mo = maskRow + x * 4
            maskPtr[mo] = 0
            maskPtr[mo + 1] = 0
            maskPtr[mo + 2] = 0
            maskPtr[mo + 3] = UInt8(alpha)

            if alpha > 128 {
                if x < minX { minX = x }
                if x > maxX { maxX = x }
                if y < minY { minY = y }
                if y > maxY { maxY = y }
            }
        }
    }

    if maxX <= minX || maxY <= minY {
        minX = 75; maxX = 438; minY = 93; maxY = 432
    }

    let side = Double(max(maxX - minX + 1, maxY - minY + 1) + 16)
    let boxCx = Double(minX + maxX + 1) / 2.0
    let boxCyTop = Double(minY + maxY + 1) / 2.0
    let fromRect = CGRect(
        x: boxCx - side / 2.0,
        y: Double(dim) - boxCyTop - side / 2.0,
        width: side,
        height: side
    )

    let maskImg = NSImage(size: NSSize(width: dim, height: dim))
    maskImg.addRepresentation(maskRep)
    return (maskImg, fromRect)
}

let cachedWaveMask512: (NSImage, CGRect)? = sourceImage.flatMap { buildWaveTemplateMask512(from: $0) }

func renderStatusBarPng(px: Int) -> Data? {
    let size = CGFloat(px)
    guard let outRep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: px * 4,
        bitsPerPixel: 32
    ) else { return nil }
    outRep.size = NSSize(width: size, height: size)

    NSGraphicsContext.saveGraphicsState()
    guard let gctx = NSGraphicsContext(bitmapImageRep: outRep) else {
        NSGraphicsContext.restoreGraphicsState()
        return nil
    }
    NSGraphicsContext.current = gctx
    gctx.imageInterpolation = .high
    let ctx = gctx.cgContext
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high
    ctx.clear(CGRect(x: 0, y: 0, width: size, height: size))

    if let (maskImg, fromRect) = cachedWaveMask512 {
        maskImg.draw(
            in: NSRect(x: 0, y: 0, width: size, height: size),
            from: fromRect,
            operation: .sourceOver,
            fraction: 1.0,
            respectFlipped: false,
            hints: [.interpolation: NSNumber(value: NSImageInterpolation.high.rawValue)]
        )
        NSGraphicsContext.restoreGraphicsState()

        if let ptr = outRep.bitmapData {
            let bpr = outRep.bytesPerRow
            for y in 0..<px {
                let row = y * bpr
                for x in 0..<px {
                    let o = row + x * 4
                    let rawA = Int(ptr[o + 3])
                    let boosted = min(255, max(0, Int(Double(rawA - 26) * 1.48)))
                    ptr[o] = 0
                    ptr[o + 1] = 0
                    ptr[o + 2] = 0
                    ptr[o + 3] = UInt8(boosted)
                }
            }
        }
        return outRep.representation(using: .png, properties: [:])
    }

    // Fallback monochrome wave-crest stencil when logo.png is unavailable
    ctx.setStrokeColor(CGColor(red: 0, green: 0, blue: 0, alpha: 1))
    ctx.setLineCap(.round)
    ctx.setLineWidth(size * 0.14)
    ctx.addArc(center: CGPoint(x: size * 0.50, y: size * 0.46), radius: size * 0.34, startAngle: 0.25, endAngle: 2.85, clockwise: false)
    ctx.strokePath()
    ctx.setLineWidth(size * 0.11)
    ctx.addArc(center: CGPoint(x: size * 0.48, y: size * 0.26), radius: size * 0.30, startAngle: 0.35, endAngle: 2.55, clockwise: false)
    ctx.strokePath()
    NSGraphicsContext.restoreGraphicsState()
    return outRep.representation(using: .png, properties: [:])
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
