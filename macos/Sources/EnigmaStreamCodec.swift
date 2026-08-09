import Foundation
import zlib

/// v3+ payload pipeline: optional zlib or vendored LZMA compression, then dense base-26
/// packing (17 bytes -> 29 letters, ~1.706 letters/byte) so arbitrary bytes can ride
/// through the A–Z-only Enigma with minimal expansion.
///
/// Cross-platform: produces byte-identical letters to the C# `EnigmaStreamCodec`.
/// zlib uses RFC 1950 via system libz / .NET `ZLibStream`.
/// LZMA uses the vendored Igor Pavlov SDK with pinned parameters on both platforms.
enum EnigmaStreamCodec {

    /// Metadata that must be stored in the archive to reverse a packed stream.
    struct StreamInfo {
        let originalBytes: Int   // size before compression (decompress buffer size)
        let storedBytes: Int     // size of the bytes that were base-26 encoded
        let codec: PayloadCodec

        var compressed: Bool { codec.isCompressed }
    }

    private static let blockBytes = 17
    private static let blockLetters = 29

    /// Phase 2: payloads at or above this size use file/chunk streaming (zlib vs none only).
    static let chunkedPackThresholdBytes = 1_048_576
    private static let ioChunkBytes = 2_097_152

    static func shouldPackInChunks(byteCount: Int) -> Bool {
        byteCount >= chunkedPackThresholdBytes
    }

    /// Phase 3: avoid building multi-hundred-megabyte letter strings in RAM.
    static func shouldStreamLetterPipeline(byteCount: Int) -> Bool {
        byteCount > EnigmaValidation.maxPayloadBytes
    }

    // MARK: - Public pack / unpack

    /// Compress (if it helps) and dense-encode `data` into A–Z letters.
    /// Pass `allowCompression: false` for tiny streams (e.g. filenames) where
    /// compression overhead never pays off.
    static func pack(_ data: Data, allowCompression: Bool = true) -> (letters: String, info: StreamInfo) {
        let (wire, codec) = compressWire(data, allowCompression: allowCompression)
        let info = StreamInfo(
            originalBytes: data.count,
            storedBytes: wire.count,
            codec: codec
        )
        return (denseEncode(wire), info)
    }

    /// Reverse `pack`: dense-decode then decompress per `info`.
    static func unpack(_ letters: String, info: StreamInfo) throws -> Data {
        try validatePackMetadata(originalBytes: info.originalBytes, storedBytes: info.storedBytes)
        guard let wire = denseDecode(letters, storedLength: info.storedBytes) else {
            throw EnigmaFileCodecError.corruptPayload
        }
        return try decompressWire(wire, info: info)
    }

    private static func validatePackMetadata(originalBytes: Int, storedBytes: Int) throws {
        if originalBytes > EnigmaValidation.maxPayloadBytes
            || storedBytes > EnigmaValidation.maxPayloadBytes {
            try EnigmaValidation.validateStreamPayloadMetadata(
                originalBytes: originalBytes, storedBytes: storedBytes)
        } else {
            try EnigmaValidation.validatePayloadMetadata(
                originalBytes: originalBytes, storedBytes: storedBytes)
        }
    }

    /// Phase 2: compress and dense-encode from a file without holding the full plaintext in RAM.
    static func packFile(at url: URL, allowCompression: Bool = true) throws -> (letters: String, info: StreamInfo) {
        let originalBytes = try fileByteCount(at: url)
        try validatePackMetadata(originalBytes: originalBytes, storedBytes: originalBytes)

        if originalBytes == 0 {
            return ("", StreamInfo(originalBytes: 0, storedBytes: 0, codec: .none))
        }

        if !shouldPackInChunks(byteCount: originalBytes) {
            return pack(try Data(contentsOf: url), allowCompression: allowCompression)
        }

        let (wireURL, wireIsTemp, codec) = try compressWireFromFile(at: url, allowCompression: allowCompression)
        defer {
            if wireIsTemp { try? FileManager.default.removeItem(at: wireURL) }
        }

        let storedBytes = try fileByteCount(at: wireURL)
        let letters = try denseEncodeFromFile(at: wireURL, storedBytes: storedBytes)
        let info = StreamInfo(originalBytes: originalBytes, storedBytes: storedBytes, codec: codec)
        return (letters, info)
    }

    /// Dense-encode a packed wire file to a letter file (UTF-8 A–Z) without a giant in-memory string.
    static func packFileToLetterFile(
        at url: URL,
        lettersURL: URL,
        allowCompression: Bool = true,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> StreamInfo {
        try OperationCancel.check(cancellation)
        let originalBytes = try fileByteCount(at: url)
        try validatePackMetadata(originalBytes: originalBytes, storedBytes: originalBytes)

        let parent = lettersURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: lettersURL.path) {
            try FileManager.default.removeItem(at: lettersURL)
        }
        FileManager.default.createFile(atPath: lettersURL.path, contents: nil)

        if originalBytes == 0 {
            return StreamInfo(originalBytes: 0, storedBytes: 0, codec: .none)
        }

        if !shouldPackInChunks(byteCount: originalBytes) {
            let packed = pack(try Data(contentsOf: url), allowCompression: allowCompression)
            try packed.letters.write(to: lettersURL, atomically: true, encoding: .utf8)
            return packed.info
        }

        let wireURL: URL
        let wireIsTemp: Bool
        let codec: PayloadCodec
        if shouldStreamLetterPipeline(byteCount: originalBytes) || !allowCompression {
            wireURL = url
            wireIsTemp = false
            codec = .none
        } else {
            (wireURL, wireIsTemp, codec) = try compressWireFromFile(at: url, allowCompression: allowCompression)
        }
        defer {
            if wireIsTemp { try? FileManager.default.removeItem(at: wireURL) }
        }

        let storedBytes = try fileByteCount(at: wireURL)
        let output = try FileHandle(forWritingTo: lettersURL)
        defer { try? output.close() }
        try denseEncodeFromFile(
            at: wireURL, storedBytes: storedBytes, to: output,
            onProgress: onProgress, cancellation: cancellation)
        return StreamInfo(originalBytes: originalBytes, storedBytes: storedBytes, codec: codec)
    }

    /// Reverse `pack` from a letter file on disk (streaming).
    static func unpackFromLetterFile(
        at url: URL,
        info: StreamInfo,
        destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        try OperationCancel.check(cancellation)
        try validatePackMetadata(originalBytes: info.originalBytes, storedBytes: info.storedBytes)

        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: destination.path) {
            try FileManager.default.removeItem(at: destination)
        }
        FileManager.default.createFile(atPath: destination.path, contents: nil)

        switch info.codec {
        case .none:
            try writeRawWireFromLetterFile(
                at: url, storedBytes: info.storedBytes, destination: destination,
                onProgress: onProgress, cancellation: cancellation)
        case .zlib, .lzma:
            let letters = try String(contentsOf: url, encoding: .utf8)
            try unpackToFile(letters, info: info, destination: destination)
            onProgress?(Int64(info.originalBytes), Int64(info.originalBytes))
        }
    }

    /// Phase 2: reverse `pack` directly to a file without holding the full payload in RAM.
    static func unpackToFile(_ letters: String, info: StreamInfo, destination: URL) throws {
        try validatePackMetadata(originalBytes: info.originalBytes, storedBytes: info.storedBytes)

        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: destination.path) {
            try FileManager.default.removeItem(at: destination)
        }
        FileManager.default.createFile(atPath: destination.path, contents: nil)

        switch info.codec {
        case .none:
            try writeRawWireToFile(letters: letters, storedBytes: info.storedBytes, destination: destination)
        case .zlib:
            guard let zlibWire = denseDecode(letters, storedLength: info.storedBytes) else {
                throw EnigmaFileCodecError.corruptPayload
            }
            guard let inflated = rawInflate(zlibWire, expectedSize: info.originalBytes) else {
                throw EnigmaFileCodecError.corruptPayload
            }
            try inflated.write(to: destination, options: .atomic)
        case .lzma:
            guard let wire = denseDecode(letters, storedLength: info.storedBytes) else {
                throw EnigmaFileCodecError.corruptPayload
            }
            guard let original = EnigmaLzma.decompress(wire, expectedSize: info.originalBytes) else {
                throw EnigmaFileCodecError.corruptPayload
            }
            try original.write(to: destination, options: .atomic)
        }
    }

    // MARK: - Compression selection

    private static func compressWire(_ data: Data, allowCompression: Bool) -> (Data, PayloadCodec) {
        guard allowCompression, !data.isEmpty else {
            return (data, .none)
        }

        var best = data
        var codec: PayloadCodec = .none

        if let deflated = rawDeflate(data), deflated.count < best.count {
            best = deflated
            codec = .zlib
        }

        if CompressionHeuristics.shouldTryLzma(data),
           let lzma = EnigmaLzma.compress(data), lzma.count < best.count {
            best = lzma
            codec = .lzma
        }

        return (best, codec)
    }

    private static func decompressWire(_ wire: Data, info: StreamInfo) throws -> Data {
        switch info.codec {
        case .none:
            return wire
        case .zlib:
            guard let original = rawInflate(wire, expectedSize: info.originalBytes) else {
                throw EnigmaFileCodecError.corruptPayload
            }
            return original
        case .lzma:
            guard let original = EnigmaLzma.decompress(wire, expectedSize: info.originalBytes) else {
                throw EnigmaFileCodecError.corruptPayload
            }
            return original
        }
    }

    // MARK: - Dense base-26 (17 bytes <-> 29 letters)

    static func denseEncode(_ data: Data) -> String {
        let bytes = [UInt8](data)
        var chars: [Character] = []
        chars.reserveCapacity((bytes.count / blockBytes + 1) * blockLetters)

        var index = 0
        while index < bytes.count {
            let end = min(index + blockBytes, bytes.count)
            let digits = encodeBlock(Array(bytes[index..<end]))
            for d in digits { chars.append(indexToChar(Int(d))) }
            index = end
        }
        return String(chars)
    }

    static func denseDecode(_ letters: String, storedLength: Int) -> Data? {
        let chars = letters.filter { $0.isLetter }.map { $0 }
        guard storedLength >= 0 else { return nil }
        let blocks = (storedLength + blockBytes - 1) / blockBytes
        guard chars.count == blocks * blockLetters else { return nil }

        var output = Data(capacity: storedLength)
        for block in 0..<blocks {
            let start = block * blockLetters
            let slice = chars[start..<(start + blockLetters)]
            guard let buf = decodeBlock(Array(slice)) else { return nil }
            let take = min(blockBytes, storedLength - output.count)
            output.append(contentsOf: buf[(blockBytes - take)..<blockBytes])
        }
        return output
    }

    /// Encode 1...17 bytes (big-endian, right-aligned) into exactly 29 base-26 digits (MSB first).
    private static func encodeBlock(_ block: [UInt8]) -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: blockBytes)
        let start = blockBytes - block.count
        for i in 0..<block.count { buf[start + i] = block[i] }

        var digits = [UInt8](repeating: 0, count: blockLetters)
        for d in stride(from: blockLetters - 1, through: 0, by: -1) {
            var rem = 0
            for i in 0..<blockBytes {
                let cur = rem * 256 + Int(buf[i])
                buf[i] = UInt8(cur / 26)
                rem = cur % 26
            }
            digits[d] = UInt8(rem)
        }
        return digits
    }

    /// Decode 29 base-26 letters back into a 17-byte big-endian buffer.
    private static func decodeBlock(_ letters: [Character]) -> [UInt8]? {
        guard letters.count == blockLetters else { return nil }
        var buf = [UInt8](repeating: 0, count: blockBytes)
        for ch in letters {
            guard let value = charToIndex(ch) else { return nil }
            var carry = value
            for i in stride(from: blockBytes - 1, through: 0, by: -1) {
                let cur = Int(buf[i]) * 26 + carry
                buf[i] = UInt8(cur & 0xFF)
                carry = cur >> 8
            }
            if carry != 0 { return nil } // overflow => corrupt input
        }
        return buf
    }

    // MARK: - zlib (RFC 1950)

    private static func rawDeflate(_ data: Data) -> Data? {
        if data.isEmpty { return Data() }

        var stream = z_stream()
        stream.zalloc = nil
        stream.zfree = nil
        stream.opaque = nil
        guard deflateInit_(&stream, Z_DEFAULT_COMPRESSION, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            return nil
        }
        defer { deflateEnd(&stream) }

        var output = Data()
        output.reserveCapacity(data.count / 2)
        let chunkSize = 16_384

        let status: Int32 = data.withUnsafeBytes { src -> Int32 in
            guard let srcPtr = src.bindMemory(to: Bytef.self).baseAddress else { return Z_DATA_ERROR }
            stream.next_in = UnsafeMutablePointer<Bytef>(mutating: srcPtr)
            stream.avail_in = uInt(data.count)

            var status = Z_OK
            repeat {
                var chunk = [UInt8](repeating: 0, count: chunkSize)
                let produced: Int = chunk.withUnsafeMutableBytes { dst -> Int in
                    guard let dstPtr = dst.bindMemory(to: Bytef.self).baseAddress else { return 0 }
                    stream.next_out = dstPtr
                    stream.avail_out = uInt(chunkSize)
                    status = deflate(&stream, Z_FINISH)
                    return chunkSize - Int(stream.avail_out)
                }
                if produced > 0 {
                    output.append(contentsOf: chunk.prefix(produced))
                }
            } while status == Z_OK
            return status
        }

        guard status == Z_STREAM_END, !output.isEmpty else { return nil }
        return output
    }

    private static func rawInflate(_ data: Data, expectedSize: Int) -> Data? {
        if expectedSize == 0 { return Data() }
        let maxSize = max(EnigmaValidation.maxPayloadBytes, EnigmaValidation.maxStreamPayloadBytes)
        guard expectedSize <= maxSize else { return nil }

        var stream = z_stream()
        stream.zalloc = nil
        stream.zfree = nil
        stream.opaque = nil
        guard inflateInit_(&stream, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            return nil
        }
        defer { inflateEnd(&stream) }

        return data.withUnsafeBytes { src -> Data? in
            guard let srcPtr = src.bindMemory(to: Bytef.self).baseAddress else { return nil }
            stream.next_in = UnsafeMutablePointer<Bytef>(mutating: srcPtr)
            stream.avail_in = uInt(data.count)

            var output = Data(count: expectedSize)
            let status: Int32 = output.withUnsafeMutableBytes { dst -> Int32 in
                guard let dstPtr = dst.bindMemory(to: Bytef.self).baseAddress else { return Z_DATA_ERROR }
                stream.next_out = dstPtr
                stream.avail_out = uInt(expectedSize)
                return inflate(&stream, Z_FINISH)
            }
            guard status == Z_STREAM_END else { return nil }
            return output
        }
    }

    // MARK: - Phase 2 file streaming

    private static func fileByteCount(at url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attrs[.size] as? NSNumber else {
            throw EnigmaFileCodecError.unreadableFile(url.lastPathComponent)
        }
        return size.intValue
    }

    private static func compressWireFromFile(
        at url: URL,
        allowCompression: Bool
    ) throws -> (wireURL: URL, isTemp: Bool, codec: PayloadCodec) {
        let originalBytes = try fileByteCount(at: url)
        guard allowCompression else {
            return (url, false, .none)
        }

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("ev-wire-\(UUID().uuidString)")
        try streamZlibDeflate(from: url, to: tempURL)
        let deflatedBytes = try fileByteCount(at: tempURL)

        if deflatedBytes < originalBytes {
            return (tempURL, true, .zlib)
        }

        try? FileManager.default.removeItem(at: tempURL)
        return (url, false, .none)
    }

    private static func streamZlibDeflate(from source: URL, to destination: URL) throws {
        FileManager.default.createFile(atPath: destination.path, contents: nil)
        let input = try FileHandle(forReadingFrom: source)
        let output = try FileHandle(forWritingTo: destination)
        defer {
            try? input.close()
            try? output.close()
        }

        var stream = z_stream()
        stream.zalloc = nil
        stream.zfree = nil
        stream.opaque = nil
        guard deflateInit_(&stream, Z_DEFAULT_COMPRESSION, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            throw EnigmaFileCodecError.corruptPayload
        }
        defer { deflateEnd(&stream) }

        let outChunkSize = 16_384
        var inputFinished = false

        while true {
            if stream.avail_in == 0 && !inputFinished {
                let chunk = try input.read(upToCount: ioChunkBytes) ?? Data()
                if chunk.isEmpty {
                    inputFinished = true
                } else {
                    var deflateStatus: Int32 = Z_OK
                    try chunk.withUnsafeBytes { src in
                        guard let ptr = src.bindMemory(to: Bytef.self).baseAddress else {
                            throw EnigmaFileCodecError.corruptPayload
                        }
                        stream.next_in = UnsafeMutablePointer<Bytef>(mutating: ptr)
                        stream.avail_in = uInt(chunk.count)
                        while stream.avail_in > 0 {
                            var outBuf = [UInt8](repeating: 0, count: outChunkSize)
                            let produced: Int = outBuf.withUnsafeMutableBytes { dst -> Int in
                                guard let dstPtr = dst.bindMemory(to: Bytef.self).baseAddress else { return -1 }
                                stream.next_out = dstPtr
                                stream.avail_out = uInt(outChunkSize)
                                deflateStatus = deflate(&stream, Z_NO_FLUSH)
                                guard deflateStatus == Z_OK else { return -1 }
                                return outChunkSize - Int(stream.avail_out)
                            }
                            if produced < 0 { throw EnigmaFileCodecError.corruptPayload }
                            if produced > 0 {
                                output.write(Data(outBuf.prefix(produced)))
                            }
                        }
                    }
                    continue
                }
            }

            var outBuf = [UInt8](repeating: 0, count: outChunkSize)
            let flush: Int32 = inputFinished ? Z_FINISH : Z_NO_FLUSH
            var deflateStatus: Int32 = Z_OK
            let produced: Int = outBuf.withUnsafeMutableBytes { dst -> Int in
                guard let dstPtr = dst.bindMemory(to: Bytef.self).baseAddress else { return -1 }
                stream.next_out = dstPtr
                stream.avail_out = uInt(outChunkSize)
                deflateStatus = deflate(&stream, flush)
                guard deflateStatus == Z_OK || deflateStatus == Z_STREAM_END else { return -1 }
                return outChunkSize - Int(stream.avail_out)
            }
            if produced < 0 { throw EnigmaFileCodecError.corruptPayload }
            if produced > 0 {
                output.write(Data(outBuf.prefix(produced)))
            }
            if deflateStatus == Z_STREAM_END {
                break
            }
            if inputFinished && produced == 0 {
                break
            }
        }
    }

    private static func denseEncodeFromFile(at url: URL, storedBytes: Int) throws -> String {
        var chars: [Character] = []
        chars.reserveCapacity((storedBytes / blockBytes + 1) * blockLetters)
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        try denseEncodeWire(from: input, storedBytes: storedBytes, appendLetter: { chars.append($0) })
        return String(chars)
    }

    private static func denseEncodeFromFile(
        at url: URL,
        storedBytes: Int,
        to output: FileHandle,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var writeBuf = Data()
        writeBuf.reserveCapacity(65_536)
        try denseEncodeWire(
            from: input, storedBytes: storedBytes, onProgress: onProgress,
            cancellation: cancellation
        ) { letter in
            writeBuf.append(indexToAscii(letter))
            if writeBuf.count >= 65_536 {
                output.write(writeBuf)
                writeBuf.removeAll(keepingCapacity: true)
            }
        }
        if !writeBuf.isEmpty { output.write(writeBuf) }
    }

    private static func denseEncodeWire(
        from input: FileHandle,
        storedBytes: Int,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil,
        appendLetter: (Character) -> Void
    ) throws {
        var remainder = Data()
        var processed = 0
        let total = max(storedBytes, 1)
        let tracker = ByteProgressTracker()

        while true {
            try OperationCancel.check(cancellation)
            let chunk = try input.read(upToCount: ioChunkBytes) ?? Data()
            if chunk.isEmpty {
                if remainder.isEmpty { break }
                let digits = encodeBlock(blockBytesFromData(remainder, offset: 0, count: remainder.count))
                for d in digits { appendLetter(indexToChar(Int(d))) }
                processed += remainder.count
                ByteProgress.report(
                    Int64(min(processed, total)), total: Int64(total),
                    handler: onProgress, tracker: tracker)
                break
            }

            var buffer = Data()
            buffer.reserveCapacity(remainder.count + chunk.count)
            if !remainder.isEmpty { buffer.append(remainder) }
            buffer.append(chunk)
            remainder = Data()

            let fullBlockCount = buffer.count / blockBytes
            let processBytes = fullBlockCount * blockBytes
            if processBytes > 0 {
                for offset in stride(from: 0, to: processBytes, by: blockBytes) {
                    let block = blockBytesFromData(buffer, offset: offset, count: blockBytes)
                    let digits = encodeBlock(block)
                    for d in digits { appendLetter(indexToChar(Int(d))) }
                }
                processed += processBytes
                ByteProgress.report(
                    Int64(min(processed, total)), total: Int64(total),
                    handler: onProgress, tracker: tracker)
                if buffer.count > processBytes {
                    remainder = buffer.subdata(in: processBytes..<buffer.count)
                }
            } else {
                remainder = buffer
            }
        }
        ByteProgress.report(Int64(total), total: Int64(total), handler: onProgress, tracker: tracker)
    }

    private static func blockBytesFromData(_ data: Data, offset: Int, count: Int) -> [UInt8] {
        var block = [UInt8](repeating: 0, count: count)
        block.withUnsafeMutableBytes { dst in
            guard let dstPtr = dst.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            data.copyBytes(to: dstPtr, from: offset..<(offset + count))
        }
        return block
    }

    private static func compactLetters(_ letters: String) -> [Character] {
        letters.filter { $0.isLetter }.map { Character(String($0).uppercased()) }
    }

    private static func writeRawWireFromLetterFile(
        at url: URL,
        storedBytes: Int,
        destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        let blocks = (storedBytes + blockBytes - 1) / blockBytes
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }

        var letterBuf: [Character] = []
        letterBuf.reserveCapacity(blockLetters * 64)
        var decodedBlocks = 0
        var written = 0
        let tracker = ByteProgressTracker()
        let total = Int64(max(storedBytes, 1))

        while true {
            try OperationCancel.check(cancellation)
            let chunk = try input.read(upToCount: ioChunkBytes) ?? Data()
            if !chunk.isEmpty {
                guard let text = String(data: chunk, encoding: .utf8) else {
                    throw EnigmaFileCodecError.corruptPayload
                }
                for ch in text where ch.isLetter {
                    letterBuf.append(Character(String(ch).uppercased()))
                }
            }
            while letterBuf.count >= blockLetters {
                let slice = Array(letterBuf.prefix(blockLetters))
                letterBuf.removeFirst(blockLetters)
                guard let buf = decodeBlock(slice) else { throw EnigmaFileCodecError.corruptPayload }
                let take = min(blockBytes, storedBytes - written)
                output.write(Data(buf[(blockBytes - take)..<blockBytes]))
                written += take
                decodedBlocks += 1
                ByteProgress.report(Int64(written), total: total, handler: onProgress, tracker: tracker)
            }
            if chunk.isEmpty { break }
        }
        guard decodedBlocks == blocks else { throw EnigmaFileCodecError.corruptPayload }
    }

    private static func writeRawWireToFile(
        letters: String,
        storedBytes: Int,
        destination: URL,
        onProgress: ByteProgressHandler? = nil
    ) throws {
        let compact = compactLetters(letters)
        let blocks = (storedBytes + blockBytes - 1) / blockBytes
        guard compact.count == blocks * blockLetters else {
            throw EnigmaFileCodecError.corruptPayload
        }

        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }

        var written = 0
        let tracker = ByteProgressTracker()
        let total = Int64(max(storedBytes, 1))
        for block in 0..<blocks {
            let start = block * blockLetters
            let slice = Array(compact[start..<(start + blockLetters)])
            guard let buf = decodeBlock(slice) else { throw EnigmaFileCodecError.corruptPayload }
            let take = min(blockBytes, storedBytes - written)
            output.write(Data(buf[(blockBytes - take)..<blockBytes]))
            written += take
            ByteProgress.report(Int64(written), total: total, handler: onProgress, tracker: tracker)
        }
    }

    private static func inflateWireToFile(
        letters: String,
        info: StreamInfo,
        destination: URL
    ) throws {
        let compact = compactLetters(letters)
        let blocks = (info.storedBytes + blockBytes - 1) / blockBytes
        guard compact.count == blocks * blockLetters else {
            throw EnigmaFileCodecError.corruptPayload
        }

        var stream = z_stream()
        stream.zalloc = nil
        stream.zfree = nil
        stream.opaque = nil
        guard inflateInit_(&stream, ZLIB_VERSION, Int32(MemoryLayout<z_stream>.size)) == Z_OK else {
            throw EnigmaFileCodecError.corruptPayload
        }
        defer { inflateEnd(&stream) }

        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }

        var wireOffset = 0
        var wireBuffer = Data()
        var wirePos = 0
        var totalOut = 0
        let outScratch = 16_384

        func feedWire(_ data: Data) throws {
            try data.withUnsafeBytes { src in
                guard let ptr = src.bindMemory(to: Bytef.self).baseAddress else {
                    throw EnigmaFileCodecError.corruptPayload
                }
                stream.next_in = UnsafeMutablePointer<Bytef>(mutating: ptr)
                stream.avail_in = uInt(data.count)

                while stream.avail_in > 0 {
                    var outBuf = [UInt8](repeating: 0, count: outScratch)
                    let produced: Int = outBuf.withUnsafeMutableBytes { dst -> Int in
                        guard let dstPtr = dst.bindMemory(to: Bytef.self).baseAddress else { return 0 }
                        stream.next_out = dstPtr
                        stream.avail_out = uInt(outScratch)
                        let status = inflate(&stream, Z_NO_FLUSH)
                        guard status == Z_OK || status == Z_STREAM_END else { return -1 }
                        return outScratch - Int(stream.avail_out)
                    }
                    if produced < 0 { throw EnigmaFileCodecError.corruptPayload }
                    if produced > 0 {
                        let remaining = info.originalBytes - totalOut
                        let take = min(produced, remaining)
                        output.write(Data(outBuf.prefix(take)))
                        totalOut += take
                    }
                }
            }
        }

        for block in 0..<blocks {
            let start = block * blockLetters
            let slice = Array(compact[start..<(start + blockLetters)])
            guard let buf = decodeBlock(slice) else { throw EnigmaFileCodecError.corruptPayload }
            let take = min(blockBytes, info.storedBytes - wireOffset)
            wireBuffer.append(contentsOf: buf[(blockBytes - take)..<blockBytes])
            wireOffset += take

            while wireBuffer.count - wirePos >= ioChunkBytes {
                let chunk = wireBuffer[wirePos..<(wirePos + ioChunkBytes)]
                try feedWire(Data(chunk))
                wirePos += ioChunkBytes
            }
        }

        if wirePos < wireBuffer.count {
            try feedWire(Data(wireBuffer[wirePos...]))
        }

        var outBuf = [UInt8](repeating: 0, count: outScratch)
        while totalOut < info.originalBytes {
            let produced: Int = outBuf.withUnsafeMutableBytes { dst -> Int in
                guard let dstPtr = dst.bindMemory(to: Bytef.self).baseAddress else { return 0 }
                stream.next_in = nil
                stream.avail_in = 0
                stream.next_out = dstPtr
                stream.avail_out = uInt(outScratch)
                let status = inflate(&stream, Z_FINISH)
                guard status == Z_OK || status == Z_STREAM_END else { return -1 }
                return outScratch - Int(stream.avail_out)
            }
            if produced < 0 { throw EnigmaFileCodecError.corruptPayload }
            if produced == 0 { throw EnigmaFileCodecError.corruptPayload }
            let remaining = info.originalBytes - totalOut
            let take = min(produced, remaining)
            output.write(Data(outBuf.prefix(take)))
            totalOut += take
        }
    }

    // MARK: - A–Z helpers

    private static func indexToChar(_ index: Int) -> Character {
        Character(UnicodeScalar(UInt8(65 + (index % 26))))
    }

    private static func indexToAscii(_ letter: Character) -> UInt8 {
        guard let scalar = letter.unicodeScalars.first, scalar.isASCII else { return 65 }
        return UInt8(scalar.value)
    }

    private static func charToIndex(_ character: Character) -> Int? {
        guard let scalar = character.uppercased().unicodeScalars.first,
              scalar.value >= 65, scalar.value <= 90 else { return nil }
        return Int(scalar.value) - 65
    }

    // MARK: - Alpha-36 dense packing (17 bytes <-> 27 symbols)

    private static let blockSymbols36 = 27

    static func packAlpha36(_ data: Data, allowCompression: Bool = true) -> (symbols: String, info: StreamInfo) {
        let (wire, codec) = compressWire(data, allowCompression: allowCompression)
        let info = StreamInfo(
            originalBytes: data.count,
            storedBytes: wire.count,
            codec: codec
        )
        return (dense36Encode(wire), info)
    }

    static func unpackAlpha36(_ symbols: String, info: StreamInfo) throws -> Data {
        try validatePackMetadata(originalBytes: info.originalBytes, storedBytes: info.storedBytes)
        guard let wire = dense36Decode(symbols, storedLength: info.storedBytes) else {
            throw EnigmaFileCodecError.corruptPayload
        }
        return try decompressWire(wire, info: info)
    }

    /// Dense-encode a packed wire file to a symbol file (UTF-8 0-9A-Z) without a giant in-memory string.
    static func packAlpha36FileToSymbolFile(
        at url: URL,
        symbolsURL: URL,
        allowCompression: Bool = true,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> StreamInfo {
        try OperationCancel.check(cancellation)
        let originalBytes = try fileByteCount(at: url)
        try validatePackMetadata(originalBytes: originalBytes, storedBytes: originalBytes)

        let parent = symbolsURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: symbolsURL.path) {
            try FileManager.default.removeItem(at: symbolsURL)
        }
        FileManager.default.createFile(atPath: symbolsURL.path, contents: nil)

        if originalBytes == 0 {
            return StreamInfo(originalBytes: 0, storedBytes: 0, codec: .none)
        }

        if !shouldPackInChunks(byteCount: originalBytes) {
            let packed = packAlpha36(try Data(contentsOf: url), allowCompression: allowCompression)
            try packed.symbols.write(to: symbolsURL, atomically: true, encoding: .utf8)
            return packed.info
        }

        let wireURL: URL
        let wireIsTemp: Bool
        let codec: PayloadCodec
        if shouldStreamLetterPipeline(byteCount: originalBytes) || !allowCompression {
            wireURL = url
            wireIsTemp = false
            codec = .none
        } else {
            (wireURL, wireIsTemp, codec) = try compressWireFromFile(at: url, allowCompression: allowCompression)
        }
        defer {
            if wireIsTemp { try? FileManager.default.removeItem(at: wireURL) }
        }

        let storedBytes = try fileByteCount(at: wireURL)
        let output = try FileHandle(forWritingTo: symbolsURL)
        defer { try? output.close() }
        try dense36EncodeFromFile(
            at: wireURL, storedBytes: storedBytes, to: output,
            onProgress: onProgress, cancellation: cancellation)
        return StreamInfo(originalBytes: originalBytes, storedBytes: storedBytes, codec: codec)
    }

    /// Reverse `packAlpha36` from a symbol file on disk (streaming).
    static func unpackFromSymbolFile(
        at url: URL,
        info: StreamInfo,
        destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        try OperationCancel.check(cancellation)
        try validatePackMetadata(originalBytes: info.originalBytes, storedBytes: info.storedBytes)

        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: destination.path) {
            try FileManager.default.removeItem(at: destination)
        }
        FileManager.default.createFile(atPath: destination.path, contents: nil)

        switch info.codec {
        case .none:
            try writeRawWireFromSymbolFile(
                at: url, storedBytes: info.storedBytes, destination: destination,
                onProgress: onProgress, cancellation: cancellation)
        case .zlib, .lzma:
            let symbols = try String(contentsOf: url, encoding: .utf8)
            try unpackAlpha36ToFile(symbols, info: info, destination: destination)
            onProgress?(Int64(info.originalBytes), Int64(info.originalBytes))
        }
    }

    static func packAlpha36File(at url: URL, allowCompression: Bool = true) throws -> (symbols: String, info: StreamInfo) {
        let originalBytes = try fileByteCount(at: url)
        try validatePackMetadata(originalBytes: originalBytes, storedBytes: originalBytes)

        if originalBytes == 0 {
            return ("", StreamInfo(originalBytes: 0, storedBytes: 0, codec: .none))
        }

        if !shouldPackInChunks(byteCount: originalBytes) {
            return packAlpha36(try Data(contentsOf: url), allowCompression: allowCompression)
        }

        let (wireURL, wireIsTemp, codec) = try compressWireFromFile(at: url, allowCompression: allowCompression)
        defer {
            if wireIsTemp { try? FileManager.default.removeItem(at: wireURL) }
        }

        let storedBytes = try fileByteCount(at: wireURL)
        let symbols = try dense36EncodeFromFile(at: wireURL, storedBytes: storedBytes)
        let info = StreamInfo(originalBytes: originalBytes, storedBytes: storedBytes, codec: codec)
        return (symbols, info)
    }

    static func dense36Encode(_ data: Data) -> String {
        let bytes = [UInt8](data)
        var chars: [Character] = []
        chars.reserveCapacity((bytes.count / blockBytes + 1) * blockSymbols36)

        var index = 0
        while index < bytes.count {
            let end = min(index + blockBytes, bytes.count)
            let digits = encodeBlock36(Array(bytes[index..<end]))
            for digit in digits { chars.append(Alpha36Symbols.indexToChar(Int(digit))) }
            index = end
        }
        return String(chars)
    }

    static func dense36Decode(_ symbols: String, storedLength: Int) -> Data? {
        let chars = symbols.filter { Alpha36Symbols.isValidSymbol($0) }.map { $0 }
        guard storedLength >= 0 else { return nil }
        let blocks = (storedLength + blockBytes - 1) / blockBytes
        guard chars.count == blocks * blockSymbols36 else { return nil }

        var output = Data(capacity: storedLength)
        for block in 0..<blocks {
            let start = block * blockSymbols36
            let slice = chars[start..<(start + blockSymbols36)]
            guard let buf = decodeBlock36(Array(slice)) else { return nil }
            let take = min(blockBytes, storedLength - output.count)
            output.append(contentsOf: buf[(blockBytes - take)..<blockBytes])
        }
        return output
    }

    private static func encodeBlock36(_ block: [UInt8]) -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: blockBytes)
        let start = blockBytes - block.count
        for i in 0..<block.count { buf[start + i] = block[i] }

        var digits = [UInt8](repeating: 0, count: blockSymbols36)
        for d in stride(from: blockSymbols36 - 1, through: 0, by: -1) {
            var rem = 0
            for i in 0..<blockBytes {
                let cur = rem * 256 + Int(buf[i])
                buf[i] = UInt8(cur / 36)
                rem = cur % 36
            }
            digits[d] = UInt8(rem)
        }
        return digits
    }

    private static func decodeBlock36(_ symbols: [Character]) -> [UInt8]? {
        guard symbols.count == blockSymbols36 else { return nil }
        var buf = [UInt8](repeating: 0, count: blockBytes)
        for ch in symbols {
            guard let value = Alpha36Symbols.charToIndex(ch) else { return nil }
            var carry = value
            for i in stride(from: blockBytes - 1, through: 0, by: -1) {
                let cur = Int(buf[i]) * 36 + carry
                buf[i] = UInt8(cur & 0xFF)
                carry = cur >> 8
            }
            if carry != 0 { return nil }
        }
        return buf
    }

    private static func dense36EncodeFromFile(at url: URL, storedBytes: Int) throws -> String {
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var chars: [Character] = []
        chars.reserveCapacity((storedBytes / blockBytes + 1) * blockSymbols36)
        try dense36EncodeWire(from: input, storedBytes: storedBytes) { chars.append($0) }
        return String(chars)
    }

    private static func dense36EncodeFromFile(
        at url: URL,
        storedBytes: Int,
        to output: FileHandle,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var writeBuf = Data()
        writeBuf.reserveCapacity(65_536)
        try dense36EncodeWire(
            from: input, storedBytes: storedBytes,
            onProgress: onProgress, cancellation: cancellation
        ) { symbol in
            guard let ascii = symbol.asciiValue else { return }
            writeBuf.append(ascii)
            if writeBuf.count >= 65_536 {
                output.write(writeBuf)
                writeBuf.removeAll(keepingCapacity: true)
            }
        }
        if !writeBuf.isEmpty { output.write(writeBuf) }
    }

    private static func unpackAlpha36ToFile(_ symbols: String, info: StreamInfo, destination: URL) throws {
        guard let wire = dense36Decode(symbols, storedLength: info.storedBytes) else {
            throw EnigmaFileCodecError.corruptPayload
        }
        try decompressWire(wire, info: info).write(to: destination, options: .atomic)
    }

    private static func writeRawWireFromSymbolFile(
        at url: URL,
        storedBytes: Int,
        destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        let blocks = (storedBytes + blockBytes - 1) / blockBytes
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }

        var symbolBuf: [Character] = []
        symbolBuf.reserveCapacity(blockSymbols36 * 64)
        var decodedBlocks = 0
        var written = 0
        let tracker = ByteProgressTracker()
        let total = Int64(max(storedBytes, 1))

        while true {
            try OperationCancel.check(cancellation)
            let chunk = try input.read(upToCount: ioChunkBytes) ?? Data()
            if !chunk.isEmpty {
                guard let text = String(data: chunk, encoding: .utf8) else {
                    throw EnigmaFileCodecError.corruptPayload
                }
                for ch in text where Alpha36Symbols.isValidSymbol(ch) {
                    symbolBuf.append(Character(String(ch).uppercased()))
                }
            }
            while symbolBuf.count >= blockSymbols36 {
                let slice = Array(symbolBuf.prefix(blockSymbols36))
                symbolBuf.removeFirst(blockSymbols36)
                guard let buf = decodeBlock36(slice) else { throw EnigmaFileCodecError.corruptPayload }
                let take = min(blockBytes, storedBytes - written)
                output.write(Data(buf[(blockBytes - take)..<blockBytes]))
                written += take
                decodedBlocks += 1
                ByteProgress.report(Int64(written), total: total, handler: onProgress, tracker: tracker)
            }
            if chunk.isEmpty { break }
        }
        guard decodedBlocks == blocks else { throw EnigmaFileCodecError.corruptPayload }
    }

    private static func dense36EncodeWire(
        from input: FileHandle,
        storedBytes: Int,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil,
        appendSymbol: (Character) -> Void
    ) throws {
        var remainder = Data()
        var processed = 0
        let total = max(storedBytes, 1)
        let tracker = ByteProgressTracker()

        while true {
            try OperationCancel.check(cancellation)
            let chunk = try input.read(upToCount: ioChunkBytes) ?? Data()
            if chunk.isEmpty {
                if remainder.isEmpty { break }
                let digits = encodeBlock36(blockBytesFromData(remainder, offset: 0, count: remainder.count))
                for digit in digits { appendSymbol(Alpha36Symbols.indexToChar(Int(digit))) }
                processed += remainder.count
                ByteProgress.report(
                    Int64(min(processed, total)), total: Int64(total),
                    handler: onProgress, tracker: tracker)
                break
            }

            var buffer = Data()
            buffer.reserveCapacity(remainder.count + chunk.count)
            if !remainder.isEmpty { buffer.append(remainder) }
            buffer.append(chunk)
            remainder = Data()

            let fullBlockCount = buffer.count / blockBytes
            let processBytes = fullBlockCount * blockBytes
            if processBytes > 0 {
                for offset in stride(from: 0, to: processBytes, by: blockBytes) {
                    let block = blockBytesFromData(buffer, offset: offset, count: blockBytes)
                    let digits = encodeBlock36(block)
                    for digit in digits { appendSymbol(Alpha36Symbols.indexToChar(Int(digit))) }
                }
                processed += processBytes
                ByteProgress.report(
                    Int64(min(processed, total)), total: Int64(total),
                    handler: onProgress, tracker: tracker)
                if buffer.count > processBytes {
                    remainder = buffer.subdata(in: processBytes..<buffer.count)
                }
            } else {
                remainder = buffer
            }
        }
        ByteProgress.report(Int64(total), total: Int64(total), handler: onProgress, tracker: tracker)
    }


    // MARK: - ASCII-94 dense packing (17 bytes <-> 21 symbols)

    private static let blockSymbols94 = Ascii94Symbols.denseBlockSymbols
    private static let radix94 = Ascii94Symbols.alphabetSize

    static func packAscii94(_ data: Data, allowCompression: Bool = true) -> (symbols: String, info: StreamInfo) {
        let (wire, codec) = compressWire(data, allowCompression: allowCompression)
        let info = StreamInfo(
            originalBytes: data.count,
            storedBytes: wire.count,
            codec: codec
        )
        return (dense94Encode(wire), info)
    }

    static func unpackAscii94(_ symbols: String, info: StreamInfo) throws -> Data {
        try validatePackMetadata(originalBytes: info.originalBytes, storedBytes: info.storedBytes)
        guard let wire = dense94Decode(symbols, storedLength: info.storedBytes) else {
            throw EnigmaFileCodecError.corruptPayload
        }
        return try decompressWire(wire, info: info)
    }

    static func packAscii94FileToSymbolFile(
        at url: URL,
        symbolsURL: URL,
        allowCompression: Bool = true,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> StreamInfo {
        try OperationCancel.check(cancellation)
        let originalBytes = try fileByteCount(at: url)
        try validatePackMetadata(originalBytes: originalBytes, storedBytes: originalBytes)

        let parent = symbolsURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: symbolsURL.path) {
            try FileManager.default.removeItem(at: symbolsURL)
        }
        FileManager.default.createFile(atPath: symbolsURL.path, contents: nil)

        if originalBytes == 0 {
            return StreamInfo(originalBytes: 0, storedBytes: 0, codec: .none)
        }

        if !shouldPackInChunks(byteCount: originalBytes) {
            let packed = packAscii94(try Data(contentsOf: url), allowCompression: allowCompression)
            try packed.symbols.write(to: symbolsURL, atomically: true, encoding: .utf8)
            return packed.info
        }

        let wireURL: URL
        let wireIsTemp: Bool
        let codec: PayloadCodec
        if shouldStreamLetterPipeline(byteCount: originalBytes) || !allowCompression {
            wireURL = url
            wireIsTemp = false
            codec = .none
        } else {
            (wireURL, wireIsTemp, codec) = try compressWireFromFile(at: url, allowCompression: allowCompression)
        }
        defer {
            if wireIsTemp { try? FileManager.default.removeItem(at: wireURL) }
        }

        let storedBytes = try fileByteCount(at: wireURL)
        let output = try FileHandle(forWritingTo: symbolsURL)
        defer { try? output.close() }
        try dense94EncodeFromFile(
            at: wireURL, storedBytes: storedBytes, to: output,
            onProgress: onProgress, cancellation: cancellation)
        return StreamInfo(originalBytes: originalBytes, storedBytes: storedBytes, codec: codec)
    }

    static func unpackAscii94FromSymbolFile(
        at url: URL,
        info: StreamInfo,
        destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        try OperationCancel.check(cancellation)
        try validatePackMetadata(originalBytes: info.originalBytes, storedBytes: info.storedBytes)

        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: destination.path) {
            try FileManager.default.removeItem(at: destination)
        }
        FileManager.default.createFile(atPath: destination.path, contents: nil)

        switch info.codec {
        case .none:
            try writeRawWireFromAscii94SymbolFile(
                at: url, storedBytes: info.storedBytes, destination: destination,
                onProgress: onProgress, cancellation: cancellation)
        case .zlib, .lzma:
            let symbols = try String(contentsOf: url, encoding: .utf8)
            try unpackAscii94ToFile(symbols, info: info, destination: destination)
            onProgress?(Int64(info.originalBytes), Int64(info.originalBytes))
        }
    }

    static func packAscii94File(at url: URL, allowCompression: Bool = true) throws -> (symbols: String, info: StreamInfo) {
        let originalBytes = try fileByteCount(at: url)
        try validatePackMetadata(originalBytes: originalBytes, storedBytes: originalBytes)

        if originalBytes == 0 {
            return ("", StreamInfo(originalBytes: 0, storedBytes: 0, codec: .none))
        }

        if !shouldPackInChunks(byteCount: originalBytes) {
            return packAscii94(try Data(contentsOf: url), allowCompression: allowCompression)
        }

        let (wireURL, wireIsTemp, codec) = try compressWireFromFile(at: url, allowCompression: allowCompression)
        defer {
            if wireIsTemp { try? FileManager.default.removeItem(at: wireURL) }
        }

        let storedBytes = try fileByteCount(at: wireURL)
        let symbols = try dense94EncodeFromFile(at: wireURL, storedBytes: storedBytes)
        let info = StreamInfo(originalBytes: originalBytes, storedBytes: storedBytes, codec: codec)
        return (symbols, info)
    }

    static func dense94Encode(_ data: Data) -> String {
        let bytes = [UInt8](data)
        var chars: [Character] = []
        chars.reserveCapacity((bytes.count / blockBytes + 1) * blockSymbols94)

        var index = 0
        while index < bytes.count {
            let end = min(index + blockBytes, bytes.count)
            let digits = encodeBlock94(Array(bytes[index..<end]))
            for digit in digits { chars.append(Ascii94Symbols.indexToChar(Int(digit))) }
            index = end
        }
        return String(chars)
    }

    static func dense94Decode(_ symbols: String, storedLength: Int) -> Data? {
        let chars = symbols.filter { Ascii94Symbols.isValidSymbol($0) }.map { $0 }
        guard storedLength >= 0 else { return nil }
        let blocks = (storedLength + blockBytes - 1) / blockBytes
        guard chars.count == blocks * blockSymbols94 else { return nil }

        var output = Data(capacity: storedLength)
        for block in 0..<blocks {
            let start = block * blockSymbols94
            let slice = chars[start..<(start + blockSymbols94)]
            guard let buf = decodeBlock94(Array(slice)) else { return nil }
            let take = min(blockBytes, storedLength - output.count)
            output.append(contentsOf: buf[(blockBytes - take)..<blockBytes])
        }
        return output
    }

    private static func encodeBlock94(_ block: [UInt8]) -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: blockBytes)
        let start = blockBytes - block.count
        for i in 0..<block.count { buf[start + i] = block[i] }

        var digits = [UInt8](repeating: 0, count: blockSymbols94)
        for d in stride(from: blockSymbols94 - 1, through: 0, by: -1) {
            var rem = 0
            for i in 0..<blockBytes {
                let cur = rem * 256 + Int(buf[i])
                buf[i] = UInt8(cur / radix94)
                rem = cur % radix94
            }
            digits[d] = UInt8(rem)
        }
        return digits
    }

    private static func decodeBlock94(_ symbols: [Character]) -> [UInt8]? {
        guard symbols.count == blockSymbols94 else { return nil }
        var buf = [UInt8](repeating: 0, count: blockBytes)
        for ch in symbols {
            guard let value = Ascii94Symbols.charToIndex(ch) else { return nil }
            var carry = value
            for i in stride(from: blockBytes - 1, through: 0, by: -1) {
                let cur = Int(buf[i]) * radix94 + carry
                buf[i] = UInt8(cur & 0xFF)
                carry = cur >> 8
            }
            if carry != 0 { return nil }
        }
        return buf
    }

    private static func dense94EncodeFromFile(at url: URL, storedBytes: Int) throws -> String {
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var chars: [Character] = []
        chars.reserveCapacity((storedBytes / blockBytes + 1) * blockSymbols94)
        try dense94EncodeWire(from: input, storedBytes: storedBytes) { chars.append($0) }
        return String(chars)
    }

    private static func dense94EncodeFromFile(
        at url: URL,
        storedBytes: Int,
        to output: FileHandle,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var writeBuf = Data()
        writeBuf.reserveCapacity(65_536)
        try dense94EncodeWire(
            from: input, storedBytes: storedBytes,
            onProgress: onProgress, cancellation: cancellation
        ) { symbol in
            guard let ascii = symbol.asciiValue else { return }
            writeBuf.append(ascii)
            if writeBuf.count >= 65_536 {
                output.write(writeBuf)
                writeBuf.removeAll(keepingCapacity: true)
            }
        }
        if !writeBuf.isEmpty { output.write(writeBuf) }
    }

    private static func unpackAscii94ToFile(_ symbols: String, info: StreamInfo, destination: URL) throws {
        guard let wire = dense94Decode(symbols, storedLength: info.storedBytes) else {
            throw EnigmaFileCodecError.corruptPayload
        }
        try decompressWire(wire, info: info).write(to: destination, options: .atomic)
    }

    private static func writeRawWireFromAscii94SymbolFile(
        at url: URL,
        storedBytes: Int,
        destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        let blocks = (storedBytes + blockBytes - 1) / blockBytes
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        let output = try FileHandle(forWritingTo: destination)
        defer { try? output.close() }

        var symbolBuf: [Character] = []
        symbolBuf.reserveCapacity(blockSymbols94 * 64)
        var decodedBlocks = 0
        var written = 0
        let tracker = ByteProgressTracker()
        let total = Int64(max(storedBytes, 1))

        while true {
            try OperationCancel.check(cancellation)
            let chunk = try input.read(upToCount: ioChunkBytes) ?? Data()
            if !chunk.isEmpty {
                guard let text = String(data: chunk, encoding: .utf8) else {
                    throw EnigmaFileCodecError.corruptPayload
                }
                for ch in text where Ascii94Symbols.isValidSymbol(ch) {
                    symbolBuf.append(ch)
                }
            }
            while symbolBuf.count >= blockSymbols94 {
                let slice = Array(symbolBuf.prefix(blockSymbols94))
                symbolBuf.removeFirst(blockSymbols94)
                guard let buf = decodeBlock94(slice) else { throw EnigmaFileCodecError.corruptPayload }
                let take = min(blockBytes, storedBytes - written)
                output.write(Data(buf[(blockBytes - take)..<blockBytes]))
                written += take
                decodedBlocks += 1
                ByteProgress.report(Int64(written), total: total, handler: onProgress, tracker: tracker)
            }
            if chunk.isEmpty { break }
        }
        guard decodedBlocks == blocks else { throw EnigmaFileCodecError.corruptPayload }
    }

    private static func dense94EncodeWire(
        from input: FileHandle,
        storedBytes: Int,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil,
        appendSymbol: (Character) -> Void
    ) throws {
        var remainder = Data()
        var processed = 0
        let total = max(storedBytes, 1)
        let tracker = ByteProgressTracker()

        while true {
            try OperationCancel.check(cancellation)
            let chunk = try input.read(upToCount: ioChunkBytes) ?? Data()
            if chunk.isEmpty {
                if remainder.isEmpty { break }
                let digits = encodeBlock94(blockBytesFromData(remainder, offset: 0, count: remainder.count))
                for digit in digits { appendSymbol(Ascii94Symbols.indexToChar(Int(digit))) }
                processed += remainder.count
                ByteProgress.report(
                    Int64(min(processed, total)), total: Int64(total),
                    handler: onProgress, tracker: tracker)
                break
            }

            var buffer = Data()
            buffer.reserveCapacity(remainder.count + chunk.count)
            if !remainder.isEmpty { buffer.append(remainder) }
            buffer.append(chunk)
            remainder = Data()

            let fullBlockCount = buffer.count / blockBytes
            let processBytes = fullBlockCount * blockBytes
            if processBytes > 0 {
                for offset in stride(from: 0, to: processBytes, by: blockBytes) {
                    let block = blockBytesFromData(buffer, offset: offset, count: blockBytes)
                    let digits = encodeBlock94(block)
                    for digit in digits { appendSymbol(Ascii94Symbols.indexToChar(Int(digit))) }
                }
                processed += processBytes
                ByteProgress.report(
                    Int64(min(processed, total)), total: Int64(total),
                    handler: onProgress, tracker: tracker)
                if buffer.count > processBytes {
                    remainder = buffer.subdata(in: processBytes..<buffer.count)
                }
            } else {
                remainder = buffer
            }
        }
        ByteProgress.report(Int64(total), total: Int64(total), handler: onProgress, tracker: tracker)
    }
}
