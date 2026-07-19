import AppKit

let size = 512
let image = NSImage(size: NSSize(width: size, height: size))
image.lockFocus()

let background = NSColor(calibratedRed: 0.16, green: 0.13, blue: 0.11, alpha: 1)
background.setFill()
NSBezierPath(ovalIn: NSRect(x: 20, y: 20, width: 472, height: 472)).fill()

let ring = NSColor(calibratedRed: 0.64, green: 0.89, blue: 0.21, alpha: 1)
ring.setStroke()
let outer = NSBezierPath(ovalIn: NSRect(x: 60, y: 60, width: 392, height: 392))
outer.lineWidth = 10
outer.stroke()

let inner = NSBezierPath(ovalIn: NSRect(x: 150, y: 150, width: 212, height: 212))
inner.lineWidth = 8
inner.stroke()

let text = "E" as NSString
let attributes: [NSAttributedString.Key: Any] = [
    .font: NSFont.monospacedSystemFont(ofSize: 180, weight: .bold),
    .foregroundColor: ring
]
let textSize = text.size(withAttributes: attributes)
text.draw(
    at: NSPoint(x: (CGFloat(size) - textSize.width) / 2, y: (CGFloat(size) - textSize.height) / 2 - 10),
    withAttributes: attributes
)

image.unlockFocus()

guard let tiff = image.tiffRepresentation,
      let bitmap = NSBitmapImageRep(data: tiff),
      let png = bitmap.representation(using: .png, properties: [:]) else {
    fputs("Failed to create icon\n", stderr)
    exit(1)
}

let output = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.png"
try png.write(to: URL(fileURLWithPath: output))
print("Wrote \(output)")