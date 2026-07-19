import Foundation

struct FolderFileCandidate {
    let safeRelativePath: String
    let fileURL: URL
    let fileSize: Int
}

typealias ContainerProgressHandler = (_ current: Int, _ total: Int, _ path: String) -> Void
typealias ByteProgressHandler = (_ completed: Int64, _ total: Int64) -> Void

/// Throttles byte progress callbacks to roughly 1% steps.
final class ByteProgressTracker {
    private var lastReported: Int64 = -1

    func report(_ completed: Int64, total: Int64, handler: ByteProgressHandler?) {
        guard let handler, total > 0 else { return }
        let clamped = min(max(0, completed), total)
        let pct = (clamped * 100) / total
        let lastPct = lastReported < 0 ? -1 : (lastReported * 100) / total
        guard pct != lastPct || clamped >= total else { return }
        lastReported = clamped
        handler(clamped, total)
    }
}

enum ByteProgress {
    static func report(
        _ completed: Int64,
        total: Int64,
        handler: ByteProgressHandler?,
        tracker: ByteProgressTracker
    ) {
        tracker.report(completed, total: total, handler: handler)
    }
}

enum FolderContainerScan {
    static func collect(from root: URL) throws -> (candidates: [FolderFileCandidate], skippedPaths: Int) {
        let fm = FileManager.default
        let standardized = root.standardizedFileURL
        guard let enumerator = fm.enumerator(
            at: standardized,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else {
            throw EnigmaFileCodecError.unreadableFile(standardized.lastPathComponent)
        }

        var candidates: [FolderFileCandidate] = []
        var skippedPaths = 0
        for case let url as URL in enumerator {
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
            if values.isSymbolicLink == true { continue }
            guard values.isRegularFile == true else { continue }

            let rel = relativePath(of: url, under: standardized)
            guard let safeRel = EnigmaContainerCodec.sanitizedRelativePath(rel) else {
                skippedPaths += 1
                continue
            }
            let fileSize = values.fileSize ?? 0
            try EnigmaValidation.validateStreamPayloadMetadata(originalBytes: fileSize, storedBytes: fileSize)
            candidates.append(FolderFileCandidate(
                safeRelativePath: safeRel,
                fileURL: url,
                fileSize: fileSize
            ))
        }
        return (candidates, skippedPaths)
    }

    private static func relativePath(of url: URL, under root: URL) -> String {
        let rootComponents = root.standardizedFileURL.pathComponents
        let urlComponents = url.standardizedFileURL.pathComponents
        guard urlComponents.count > rootComponents.count,
              Array(urlComponents.prefix(rootComponents.count)) == rootComponents else {
            return url.lastPathComponent
        }
        return urlComponents.dropFirst(rootComponents.count).joined(separator: "/")
    }
}