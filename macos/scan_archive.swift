import Foundation

@main
enum ScanArchive {
    static func main() throws {
        let archive = URL(fileURLWithPath: CommandLine.arguments.count > 1
            ? CommandLine.arguments[1]
            : "/Users/timbestler/Downloads/VYMYYEYY.enigma")
        let layout = try EnigmaHybridArchive.parseLayout(at: archive)
        let container = try EnigmaStreamContainerCodec.decodeMetadata(at: archive)
        let folder = try EnigmaStreamContainerCodec.decodeFolderName(at: archive)

        print("version: \(layout.version)")
        print("folder: \(folder)")
        print("entries: \(container.entryCount)")
        print("archive bytes: \(try EnigmaHybridArchive.archiveFileSize(at: archive))")
        print("binary offset: \(layout.binaryOffset)")

        var ok = 0, fail = 0
        var failList: [(Int, String, String)] = []
        var totalOrig = 0

        for (idx, entry) in container.entries.enumerated() {
            totalOrig += entry.payloadOriginalBytes
            do {
                _ = try EnigmaStreamContainerCodec.decodeEntry(
                    entry, archiveURL: archive, binaryBase: layout.binaryOffset)
                ok += 1
            } catch {
                fail += 1
                let path = (try? decodePath(entry)) ?? "entry#\(idx)"
                failList.append((idx, path, "\(error)"))
            }
            if (idx + 1) % 50 == 0 { print("scanned \(idx + 1)/\(container.entryCount)...") }
        }

        print("\nOK: \(ok), FAIL: \(fail), total original bytes: \(totalOrig)")
        print("\nFailed entries:")
        for (idx, path, err) in failList {
            let e = container.entries[idx]
            print("  [\(idx)] \(path)")
            print("       orig=\(e.payloadOriginalBytes) stored=\(e.payloadStoredBytes) codec=\(e.payloadCodec ?? "none")")
            print("       \(err)")
        }
    }

    static func decodePath(_ entry: EnigmaStreamEntry) throws -> String {
        let config = try entry.configuration.validated()
        let machine = try EnigmaMachine(configuration: config)
        let decoded = machine.processMessage(entry.encryptedPath.filter(\.isLetter))
        let filtered = decoded.filter(\.isLetter)
        guard filtered.count % 2 == 0 else { throw EnigmaFileCodecError.corruptFilename }
        var output = Data()
        var it = filtered.makeIterator()
        while let a = it.next(), let b = it.next() {
            guard let h = ci(a), let l = ci(b) else { throw EnigmaFileCodecError.corruptFilename }
            output.append(UInt8(h * 26 + l))
        }
        return String(data: output, encoding: .utf8) ?? "?"
    }

    static func ci(_ c: Character) -> Int? {
        guard let s = c.uppercased().unicodeScalars.first, s.value >= 65, s.value <= 90 else { return nil }
        return Int(s.value) - 65
    }
}