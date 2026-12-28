import AppKit
import CoreGraphics
import Foundation
import ScreenCaptureKit

var errorPath: String?

func fail(_ message: String) -> Never {
    fputs(message + "\n", stderr)
    if let errorPath {
        try? message.write(toFile: errorPath, atomically: true, encoding: .utf8)
    }
    exit(1)
}

let args = CommandLine.arguments
guard args.count >= 3, args[1] == "peek" else {
    fail("usage: peek <jpg-path>")
}
let path = args[2]
guard path.hasPrefix("/"), path.hasSuffix(".jpg"), !path.contains("..") else {
    fail("invalid path")
}
errorPath = path + ".err"

if !CGPreflightScreenCaptureAccess() {
    _ = CGRequestScreenCaptureAccess()
}
if !CGPreflightScreenCaptureAccess() {
    fail("Screen Recording permission required")
}

let lock = DispatchSemaphore(value: 0)
var captured: CGImage?
var captureError = "could not create image from display"

Task {
    do {
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        guard let display = content.displays.first else {
            captureError = "could not create image from display"
            lock.signal()
            return
        }
        let filter = SCContentFilter(display: display, excludingWindows: [])
        let config = SCStreamConfiguration()
        config.width = display.width
        config.height = display.height
        captured = try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
    } catch {
        captureError = error.localizedDescription
    }
    lock.signal()
}
lock.wait()

guard let image = captured else {
    fail(captureError)
}
let bitmap = NSBitmapImageRep(cgImage: image)
guard let data = bitmap.representation(using: .jpeg, properties: [.compressionFactor: 0.72]) else {
    fail("no image")
}
do {
    try data.write(to: URL(fileURLWithPath: path), options: .atomic)
} catch {
    fail("no image")
}
