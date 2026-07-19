import Foundation

@main
enum RecoverArchive {
    static func main() throws {
        let archive = URL(fileURLWithPath: "/Users/timbestler/Downloads/untitled folder/SJBJHZBH.enigma")
        let outDir = URL(fileURLWithPath: "/Users/timbestler/Downloads/untitled folder/SJBJHZBH_recovered")
        let layout = try EnigmaHybridArchive.parseLayout(at: archive)
        let container = try EnigmaStreamContainerCodec.decodeMetadata(at: archive)
        let fm = FileManager.default
        try fm.createDirectory(at: outDir, withIntermediateDirectories: true)

        let folderName = try EnigmaStreamContainerCodec.decodeFolderName(at: archive)
        let extractRoot = outDir.appendingPathComponent(folderName)
        try fm.createDirectory(at: extractRoot, withIntermediateDirectories: true)

        var ok: [String] = []
        var failed: [(path: String, error: String)] = []

        for (index, entry) in container.entries.enumerated() {
            let path: String
            do {
                let config = try entry.configuration.validated()
                let machine = try EnigmaMachine(configuration: config)
                let decoded = machine.processMessage(entry.encryptedPath.filter(\.isLetter))
                guard let bytes = decodeLetters(decoded),
                      let p = String(data: bytes, encoding: .utf8),
                      let safe = EnigmaContainerCodec.sanitizedRelativePath(p) else {
                    throw EnigmaFileCodecError.corruptFilename
                }
                path = safe
            } catch {
                failed.append(("entry#\(index)", "\(error)"))
                continue
            }

            do {
                let (_, data) = try EnigmaStreamContainerCodec.decodeEntry(
                    entry, archiveURL: archive, binaryBase: layout.binaryOffset)
                let target = extractRoot.appendingPathComponent(path)
                try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
                try data.write(to: target, options: .atomic)
                ok.append(path)
                if (index + 1) % 25 == 0 {
                    print("Progress: \(index + 1)/\(container.entries.count)")
                }
            } catch {
                failed.append((path, "\(error)"))
                print("SKIP: \(path)")
            }
        }

        let report = outDir.appendingPathComponent("recovery_report.txt")
        var lines = [
            "Recovered \(ok.count)/\(container.entries.count) files from SJBJHZBH.enigma",
            "",
            "=== Recovered ==="
        ]
        lines.append(contentsOf: ok.sorted())
        lines.append("")
        lines.append("=== Failed (\(failed.count)) ===")
        for f in failed.sorted(by: { $0.path < $1.path }) {
            lines.append("\(f.path): \(f.error)")
        }
        try lines.joined(separator: "\n").write(to: report, atomically: true, encoding: .utf8)

        print("\nDone: \(ok.count) recovered, \(failed.count) failed")
        print("Output: \(extractRoot.path)")
        print("Report: \(report.path)")
    }

    static func decodeLetters(_ letters: String) -> Data? {
        let filtered = letters.filter(\.isLetter)
        guard filtered.count % 2 == 0 else { return nil }
        var output = Data()
        var it = filtered.makeIterator()
        while let a = it.next(), let b = it.next() {
            guard let h = charToIndex(a), let l = charToIndex(b) else { return nil }
            output.append(UInt8(h * 26 + l))
        }
        return output
    }

    static func charToIndex(_ c: Character) -> Int? {
        guard let s = c.uppercased().unicodeScalars.first, s.value >= 65, s.value <= 90 else { return nil }
        return Int(s.value) - 65
    }
}