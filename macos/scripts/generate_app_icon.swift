#!/usr/bin/env swift
// Generates the OkProxy Go macOS .icns icon using pure CoreGraphics + ImageIO
// so it works identically in headless SSH shells without an Aqua GUI session.
// Uses a teal/shield motif distinct from the legacy blue globe app icon.
import CoreGraphics
import Foundation
import ImageIO
import UniformTypeIdentifiers

let args = CommandLine.arguments
guard args.count >= 2 else {
    FileHandle.standardError.write(Data("usage: generate_app_icon.swift <output.icns> [dev|prod]\n".utf8))
    exit(2)
}

let outputURL = URL(fileURLWithPath: args[1])
let env = args.count >= 3 ? args[2] : "prod"
let isDev = (env == "dev")

let fileManager = FileManager.default
let iconsetURL = outputURL.deletingPathExtension().appendingPathExtension("iconset")

try? fileManager.removeItem(at: iconsetURL)
try? fileManager.removeItem(at: outputURL)
try fileManager.createDirectory(at: iconsetURL, withIntermediateDirectories: true)

let sizes: [(String, Int)] = [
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

func roundedRectPath(_ rect: CGRect, radius: CGFloat) -> CGPath {
    CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
}

func renderIcon(side: Int) throws -> CGImage {
    let fSide = CGFloat(side)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue
    guard let ctx = CGContext(
        data: nil,
        width: side,
        height: side,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: colorSpace,
        bitmapInfo: bitmapInfo
    ) else {
        throw NSError(domain: "OkProxyIcon", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to allocate CGContext"])
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.clear(CGRect(x: 0, y: 0, width: fSide, height: fSide))

    // Deep emerald-slate rounded tile distinct from the legacy navy/blue icon.
    let inset = fSide * 0.035
    let tile = CGRect(x: inset, y: inset, width: fSide - inset * 2, height: fSide - inset * 2)
    let tilePath = roundedRectPath(tile, radius: fSide * 0.21)

    ctx.saveGState()
    ctx.addPath(tilePath)
    ctx.clip()

    let topColor = CGColor(colorSpace: colorSpace, components: isDev ? [0.16, 0.12, 0.08, 1.0] : [0.04, 0.19, 0.20, 1.0])!
    let bottomColor = CGColor(colorSpace: colorSpace, components: isDev ? [0.06, 0.04, 0.02, 1.0] : [0.01, 0.07, 0.09, 1.0])!
    if let gradient = CGGradient(colorsSpace: colorSpace, colors: [topColor, bottomColor] as CFArray, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            gradient,
            start: CGPoint(x: fSide * 0.5, y: tile.maxY),
            end: CGPoint(x: fSide * 0.5, y: tile.minY),
            options: []
        )
    }

    // Soft teal (prod) or amber (dev) radial glow behind the shield glyph.
    let accent: [CGFloat] = isDev ? [0.98, 0.55, 0.12, 0.34] : [0.08, 0.78, 0.68, 0.34]
    let clearAccent: [CGFloat] = isDev ? [0.98, 0.55, 0.12, 0.0] : [0.08, 0.78, 0.68, 0.0]
    if let glow = CGGradient(
        colorsSpace: colorSpace,
        colors: [
            CGColor(colorSpace: colorSpace, components: accent)!,
            CGColor(colorSpace: colorSpace, components: clearAccent)!,
        ] as CFArray,
        locations: [0.0, 1.0]
    ) {
        let center = CGPoint(x: fSide * 0.5, y: fSide * 0.5)
        ctx.drawRadialGradient(glow, startCenter: center, startRadius: 0, endCenter: center, endRadius: fSide * 0.46, options: [])
    }
    ctx.restoreGState()

    // Subtle tile border.
    ctx.setStrokeColor(CGColor(colorSpace: colorSpace, components: [1.0, 1.0, 1.0, 0.14])!)
    ctx.setLineWidth(max(1.0, fSide * 0.014))
    ctx.addPath(tilePath)
    ctx.strokePath()

    // Shield outline representing PQ-encrypted Go tunnel.
    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: fSide * 0.50, y: fSide * 0.80))
    shield.addLine(to: CGPoint(x: fSide * 0.74, y: fSide * 0.71))
    shield.addLine(to: CGPoint(x: fSide * 0.74, y: fSide * 0.49))
    shield.addCurve(
        to: CGPoint(x: fSide * 0.50, y: fSide * 0.21),
        control1: CGPoint(x: fSide * 0.74, y: fSide * 0.35),
        control2: CGPoint(x: fSide * 0.63, y: fSide * 0.25)
    )
    shield.addCurve(
        to: CGPoint(x: fSide * 0.26, y: fSide * 0.49),
        control1: CGPoint(x: fSide * 0.37, y: fSide * 0.25),
        control2: CGPoint(x: fSide * 0.26, y: fSide * 0.35)
    )
    shield.addLine(to: CGPoint(x: fSide * 0.26, y: fSide * 0.71))
    shield.closeSubpath()

    ctx.setFillColor(CGColor(colorSpace: colorSpace, components: isDev ? [0.98, 0.55, 0.12, 0.18] : [0.08, 0.78, 0.68, 0.18])!)
    ctx.addPath(shield)
    ctx.fillPath()

    ctx.setStrokeColor(CGColor(colorSpace: colorSpace, components: [1.0, 1.0, 1.0, 0.96])!)
    ctx.setLineWidth(max(1.2, fSide * 0.044))
    ctx.setLineJoin(.round)
    ctx.setLineCap(.round)
    ctx.addPath(shield)
    ctx.strokePath()

    // Crisp lightning bolt inside the shield.
    let bolt = CGMutablePath()
    bolt.move(to: CGPoint(x: fSide * 0.54, y: fSide * 0.66))
    bolt.addLine(to: CGPoint(x: fSide * 0.41, y: fSide * 0.50))
    bolt.addLine(to: CGPoint(x: fSide * 0.50, y: fSide * 0.50))
    bolt.addLine(to: CGPoint(x: fSide * 0.46, y: fSide * 0.34))
    bolt.addLine(to: CGPoint(x: fSide * 0.59, y: fSide * 0.51))
    bolt.addLine(to: CGPoint(x: fSide * 0.50, y: fSide * 0.51))
    bolt.closeSubpath()

    ctx.setFillColor(CGColor(colorSpace: colorSpace, components: isDev ? [1.0, 0.76, 0.30, 1.0] : [0.35, 0.96, 0.86, 1.0])!)
    ctx.addPath(bolt)
    ctx.fillPath()

    // Distinct orange corner badge on dev builds.
    if isDev {
        let badgeSize = fSide * 0.24
        let badgeRect = CGRect(x: fSide * 0.65, y: fSide * 0.65, width: badgeSize, height: badgeSize)
        ctx.setFillColor(CGColor(colorSpace: colorSpace, components: [0.98, 0.52, 0.08, 1.0])!)
        ctx.fillEllipse(in: badgeRect)

        let dotRect = badgeRect.insetBy(dx: badgeSize * 0.30, dy: badgeSize * 0.30)
        ctx.setFillColor(CGColor(colorSpace: colorSpace, components: [1.0, 1.0, 1.0, 1.0])!)
        ctx.fillEllipse(in: dotRect)
    }

    guard let cgImage = ctx.makeImage() else {
        throw NSError(domain: "OkProxyIcon", code: 2, userInfo: [NSLocalizedDescriptionKey: "Failed to create CGImage"])
    }
    return cgImage
}

func writePNG(_ image: CGImage, to url: URL) throws {
    guard let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        throw NSError(domain: "OkProxyIcon", code: 3, userInfo: [NSLocalizedDescriptionKey: "Failed to create PNG destination"])
    }
    CGImageDestinationAddImage(dest, image, nil)
    if !CGImageDestinationFinalize(dest) {
        throw NSError(domain: "OkProxyIcon", code: 4, userInfo: [NSLocalizedDescriptionKey: "Failed to finalize PNG"])
    }
}

for (filename, side) in sizes {
    let img = try renderIcon(side: side)
    try writePNG(img, to: iconsetURL.appendingPathComponent(filename))
}

let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconsetURL.path, "-o", outputURL.path]
try iconutil.run()
iconutil.waitUntilExit()
if iconutil.terminationStatus != 0 {
    throw NSError(domain: "OkProxyIcon", code: Int(iconutil.terminationStatus), userInfo: [
        NSLocalizedDescriptionKey: "iconutil failed with status \(iconutil.terminationStatus)"
    ])
}

try? fileManager.removeItem(at: iconsetURL)
