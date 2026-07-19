import Foundation

/// Phase 3 hybrid layout: `ENIGMAVAULT vN\\n` + single-line JSON + `\\n` + binary payloads.
enum EnigmaHybridArchive {
    struct Layout {
        let version: Int
        let json: Data
        let binaryOffset: UInt64
    }

    static func peekVersion(at url: URL) throws -> Int {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard let line = try readLine(from: handle) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        return try parseHeaderLine(line)
    }

    static func peekVersion(_ data: Data) throws -> Int {
        try parseLayout(data).version
    }

    static func parseLayout(at url: URL) throws -> Layout {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard let headerLine = try readLine(from: handle),
              let jsonLine = try readLine(from: handle) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let version = try parseHeaderLine(headerLine)
        guard let json = jsonLine.data(using: .utf8) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let offset = handle.offsetInFile
        return Layout(version: version, json: json, binaryOffset: offset)
    }

    static func parseLayout(_ data: Data) throws -> Layout {
        var start = 0
        if data.starts(with: [0xEF, 0xBB, 0xBF]) { start = 3 }
        guard start < data.count else { throw EnigmaFileCodecError.invalidFormat }

        guard let firstNewline = data[start...].firstIndex(of: UInt8(ascii: "\n")) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let headerData = data[start..<firstNewline]
        guard let headerLine = String(data: headerData, encoding: .utf8) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let version = try parseHeaderLine(headerLine)

        let jsonStart = data.index(after: firstNewline)
        guard jsonStart < data.endIndex else { throw EnigmaFileCodecError.invalidFormat }
        guard let secondNewline = data[jsonStart...].firstIndex(of: UInt8(ascii: "\n")) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let json = Data(data[jsonStart..<secondNewline])
        let consumed = data.distance(from: data.startIndex, to: secondNewline) + 1
        guard consumed <= data.count else { throw EnigmaFileCodecError.invalidFormat }
        return Layout(version: version, json: json, binaryOffset: UInt64(consumed))
    }

    static func readBinarySlice(at url: URL, baseOffset: UInt64, offset: Int, length: Int) throws -> Data {
        guard offset >= 0, length >= 0 else { throw EnigmaFileCodecError.invalidFormat }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let start = baseOffset + UInt64(offset)
        try handle.seek(toOffset: start)
        guard let chunk = try handle.read(upToCount: length), chunk.count == length else {
            throw EnigmaFileCodecError.corruptPayload
        }
        return chunk
    }

    static func copyBinarySliceToFile(
        at url: URL,
        baseOffset: UInt64,
        offset: Int,
        length: Int,
        to destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        guard offset >= 0, length >= 0 else { throw EnigmaFileCodecError.invalidFormat }
        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: destination.path) {
            try FileManager.default.removeItem(at: destination)
        }
        FileManager.default.createFile(atPath: destination.path, contents: nil)

        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }

        try input.seek(toOffset: baseOffset + UInt64(offset))
        var copied: Int64 = 0
        let total = Int64(length)
        let tracker = ByteProgressTracker()
        while copied < total {
            try OperationCancel.check(cancellation)
            let toRead = min(2_097_152, Int(total - copied))
            guard let chunk = try input.read(upToCount: toRead), !chunk.isEmpty else {
                throw EnigmaFileCodecError.corruptPayload
            }
            output.write(chunk)
            copied += Int64(chunk.count)
            ByteProgress.report(copied, total: total, handler: onProgress, tracker: tracker)
        }
        guard copied == total else { throw EnigmaFileCodecError.corruptPayload }
    }

    static func archiveFileSize(at url: URL) throws -> UInt64 {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attrs[.size] as? NSNumber else {
            throw EnigmaFileCodecError.unreadableFile(url.lastPathComponent)
        }
        return size.uint64Value
    }

    final class Writer {
        private let destination: URL
        private let tempURL: URL
        private var binaryLength: Int = 0
        private let binaryHandle: FileHandle

        init(destination: URL) throws {
            self.destination = destination
            let parent = destination.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
            tempURL = parent.appendingPathComponent(".enigmavault-\(UUID().uuidString).tmp")
            FileManager.default.createFile(atPath: tempURL.path, contents: nil)
            binaryHandle = try FileHandle(forWritingTo: tempURL)
        }

        deinit {
            try? binaryHandle.close()
        }

        @discardableResult
        func appendBinary(_ data: Data) throws -> (offset: Int, length: Int) {
            let offset = binaryLength
            if !data.isEmpty {
                binaryHandle.write(data)
                binaryLength += data.count
            }
            return (offset, data.count)
        }

        @discardableResult
        func appendBinary(fromFile url: URL) throws -> (offset: Int, length: Int) {
            let offset = binaryLength
            let input = try FileHandle(forReadingFrom: url)
            defer { try? input.close() }
            var length = 0
            while true {
                let chunk = try input.read(upToCount: 2_097_152) ?? Data()
                if chunk.isEmpty { break }
                binaryHandle.write(chunk)
                length += chunk.count
            }
            binaryLength += length
            return (offset, length)
        }

        func finish(version: Int, json: Data) throws {
            try binaryHandle.close()
            let assembled = destination.deletingLastPathComponent()
                .appendingPathComponent(".enigmavault-\(UUID().uuidString).assembled")
            FileManager.default.createFile(atPath: assembled.path, contents: nil)
            let out = try FileHandle(forWritingTo: assembled)
            defer {
                try? out.close()
                try? FileManager.default.removeItem(at: assembled)
            }
            out.write(EnigmaArchiveJson.encodeHeader(version: version))
            out.write(json)
            out.write(Data("\n".utf8))
            if binaryLength > 0 {
                let input = try FileHandle(forReadingFrom: tempURL)
                defer { try? input.close() }
                while true {
                    let chunk = try input.read(upToCount: 2_097_152) ?? Data()
                    if chunk.isEmpty { break }
                    out.write(chunk)
                }
            }
            try out.close()
            _ = try FileManager.default.replaceItemAt(destination, withItemAt: assembled)
            try? FileManager.default.removeItem(at: tempURL)
        }
    }

    private static func parseHeaderLine(_ line: String) throws -> Int {
        let parts = line.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count == 2,
              parts[0] == EnigmaVaultFile.magic,
              parts[1].hasPrefix("v"),
              let version = Int(parts[1].dropFirst()) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        return version
    }

    private static func readLine(from handle: FileHandle) throws -> String? {
        var bytes = Data()
        while true {
            let chunk = try handle.read(upToCount: 1) ?? Data()
            if chunk.isEmpty {
                return bytes.isEmpty ? nil : String(data: bytes, encoding: .utf8)
            }
            if chunk[0] == UInt8(ascii: "\n") {
                return String(data: bytes, encoding: .utf8)
            }
            bytes.append(chunk[0])
        }
    }
}