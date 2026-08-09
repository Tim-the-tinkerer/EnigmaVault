import Foundation

@main
enum TestRunner {
    static func main() throws {
        try testWikiVector()
        try testReciprocalWithPlugs()
        try testNoLetterMapsToItself()
        try testBinaryRoundTrip()
        try testEmptyFileRoundTrip()
        try testM4Configuration()
        try testValidationRejectsBadInput()
        try testFilenameSanitization()
        try testRotorNameNormalization()
        try testInvalidArchiveVersion()
        try testHeaderBodyVersionMismatch()
        try testDoubleStep()
        try testMaximumSecurityDefault()
        try testV2EncryptedFilenameRoundTrip()
        try testV2NonASCIIFilename()
        try testV1BackwardCompatibility()
        try testLongFilenameTruncation()
        try testStrictHeaderParsing()
        try testInvalidCiphertextCharacters()
        try testV2MissingEncryptedFilename()
        try testV1MissingOriginalFilename()
        try testStreamCodecDenseRoundTrip()
        try testStreamCodecCompressionRoundTrip()
        try testLzmaRoundTrip()
        try testPackLargePayloadCompressesAndRoundTrips()
        try testPackUsesLzmaWhenSmallest()
        try testPackSkipsLzmaForSmallFiles()
        try testLegacyZlibOnlyArchiveRoundTrip()
        try testStreamCodecEmptyData()
        try testV3ArchiveRoundTrip()
        try testV3MissingStreamMetadata()
        try testUtf8BomHeader()
        try testInvalidFilenameCharacters()
        try testNullCiphertextRejection()
        try testPlugboardRejectsNonAscii()
        try testProcessMessageIgnoresNonAscii()
        try testArchiveTimestampIso8601()
        try testV2LegacyPayloadDecrypt()
        try testV1LegacyEncryptRoundTrip()
        try testV2LegacyEncryptRoundTrip()
        try testV3PlaintextFilenameEncryptRoundTrip()
        try testV3RejectsBothFilenameFields()
        try testV3RejectsEmptyPlaintextFilename()
        try testStreamCodecZlibFormat()
        try testStreamCodecLargeCompressedPayload()
        try testV3NoGroupingSpaces()
        try testCryptoKdfVector()
        try testCryptoConfigVector()
        try testCryptoRoundTrip()
        try testCryptoWrongPassword()
        try testSecureRoundTripPlainName()
        try testSecureRoundTripEncryptedName()
        try testSecureWrongPassword()
        try testSecureFilenameTamperDetected()
        try testSecureNoSettingsLeak()
        try testSecureContainerRoundTrip()
        try testSecureContainerWrongPassword()
        try testSecureContainerNoPlaintextPaths()
        try testSecureContainerBodyPathBinding()
        try testV3ArchiveWritesPayloadCodec()
        try testInvalidPayloadCodecRejected()
        try testExcessiveKdfIterationsRejected()
        try testSecureContainerDuplicatePathRejected()
        try testSecureContainerEmptyRejected()
        try testSecureContainerExtractRefusesOverwrite()
        try testFilenameTrailingDotSpaceStripped()
        try testSecureDiskNameAlwaysObfuscated()
        try testCompressionHeuristicsSkipsLzmaOnUniform()
        try testCompactJsonArchiveRoundTrips()
        try testFolderCreateContainerStreamingRoundTrip()
        try testChunkedPackFileMatchesBufferedPack()
        try testStreamContainerV7SingleFileRoundTrip()
        try testSecureStreamContainerV8SingleFileRoundTrip()
        try testStreamContainerV7FolderRoundTrip()
        try testStreamContainerV7ParallelLargeZlibRoundTrip()
        try testSuggestedContainerFilenames()
        try testPackFileAcceptsStreamSizedPayload()
        try testShouldUseStreamingFormatTriggers()
        try testAlpha36MachineVectors()
        try testAlpha36Dense36Vector()
        try testAlpha36Pair36Vector()
        try testAlpha36SelfTest()
        try testAscii94SelfTest()
        try testAscii94MachineVectors()
        try testAscii94PairAndNameSafety()
        try testAscii94Dense94Vector()
        try testV16ArchiveRoundTrip()
        try testAscii94V17FolderRoundTrip()
        try testAscii94V18StreamingRoundTrip()
        try testV10ArchiveRoundTrip()
        try testV10EmptyFileRoundTrip()
        try testAlpha36V11FolderRoundTrip()
        try testAlpha36V12StreamingRoundTrip()
        try testAlpha36SecureV13RoundTrip()
        try testAlpha36SecureV13WrongPassword()
        try testAlpha36SecureV14FolderRoundTrip()
        print("All tests passed.")
    }

    private static func testWikiVector() throws {
        let config = EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: []
        )
        let machine = try EnigmaMachine(configuration: config)
        let result = machine.processMessage("AAAAA")
        precondition(result == "BDZGO", "Expected BDZGO, got \(result)")
    }

    private static func testReciprocalWithPlugs() throws {
        let config = EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: ["AB", "CD"]
        )
        let encrypt = try EnigmaMachine(configuration: config)
        let cipher = encrypt.processMessage("HELLO")

        let decrypt = try EnigmaMachine(configuration: config)
        let plain = decrypt.processMessage(cipher)
        precondition(plain == "HELLO", "Plugboard reciprocal failed: \(plain)")
    }

    private static func testNoLetterMapsToItself() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let machine = try EnigmaMachine(configuration: config)
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        let cipher = machine.processMessage(alphabet)
        for (plain, encoded) in zip(alphabet, cipher) {
            precondition(plain != encoded, "Enigma mapped \(plain) to itself")
        }
    }

    private static func testBinaryRoundTrip() throws {
        var bytes = Data()
        for value in 0..<256 {
            bytes.append(UInt8(value))
        }

        let config = EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["IV", "V", "III"],
            reflector: "C",
            rings: "XYZ",
            positions: "QWE",
            plugPairs: ["ZX"]
        )

        let encrypted = try EnigmaFileCodec.encrypt(
            data: bytes,
            originalFilename: "binary.bin",
            configuration: config
        )
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload == bytes, "Binary round-trip failed")
        precondition(decrypted.filename == "binary.bin")
    }

    private static func testEmptyFileRoundTrip() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: Data(),
            originalFilename: "empty.txt",
            configuration: config
        )
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload.isEmpty, "Empty file round-trip failed")
    }

    private static func testM4Configuration() throws {
        let config = EnigmaConfiguration.default(mode: .m4)
        let machine = try EnigmaMachine(configuration: config)
        let output = machine.processMessage("TEST")
        precondition(output.count == 4)
    }

    private static func testValidationRejectsBadInput() throws {
        precondition(throwsValidation(EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: []
        )))

        precondition(throwsValidation(EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: ["AB", "AC"]
        )))

        precondition(throwsValidation(EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B-Thin",
            rings: "AAA",
            positions: "AAA",
            plugPairs: []
        )))

        precondition(throwsValidation(EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "I", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: []
        )))

        precondition(throwsValidation(EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AA1",
            positions: "AAA",
            plugPairs: []
        )))
    }

    private static func testFilenameSanitization() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let payload = Data("secret".utf8)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "../../etc/passwd",
            configuration: config
        )
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.filename == "passwd")
    }

    private static func testRotorNameNormalization() throws {
        let config = try EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["i", "ii", "iii"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: []
        ).validated()
        precondition(config.rotorNames == ["I", "II", "III"])
    }

    private static func testInvalidArchiveVersion() throws {
        let badHeader = "ENIGMAVAULT v0\n{\"version\":0,\"originalFilename\":\"x\",\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}"
        let data = Data(badHeader.utf8)
        precondition((try? EnigmaFileCodec.decrypt(data: data)) == nil)
    }

    private static func testHeaderBodyVersionMismatch() throws {
        let mismatched = "ENIGMAVAULT v1\n{\"version\":2,\"originalFilename\":\"x\",\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}"
        let data = Data(mismatched.utf8)
        precondition((try? EnigmaFileCodec.decrypt(data: data)) == nil)
    }

    private static func testDoubleStep() throws {
        let config = EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AEA",
            plugPairs: []
        )
        let machine = try EnigmaMachine(configuration: config)
        _ = machine.processMessage("A")
        precondition(machine.currentPositions() == "BFB", "Double-step positions wrong: \(machine.currentPositions())")
    }

    private static func testV2EncryptedFilenameRoundTrip() throws {
        let config = EnigmaConfiguration.maximumSecurity
        let payload = Data("classified memo".utf8)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "top-secret.txt",
            configuration: config
        )

        let archiveText = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(!archiveText.contains("top-secret.txt"), "Plaintext filename leaked in archive")
        precondition(archiveText.hasPrefix("ENIGMAVAULT v3\n"), "Expected v3 header")
        precondition(
            encrypted.suggestedArchiveFilename == "\(encrypted.encryptedDiskFilename).enigma",
            "Unexpected suggested archive filename"
        )
        precondition(
            encrypted.encryptedDiskFilename.allSatisfy { $0.isLetter && $0.isASCII && $0.isUppercase },
            "Disk filename must be uppercase A–Z"
        )

        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload == payload)
        precondition(decrypted.filename == "top-secret.txt")
    }

    private static func testV2NonASCIIFilename() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let filename = "文档-café.pdf"
        let payload = Data("unicode test".utf8)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: filename,
            configuration: config
        )
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.filename == filename)
        precondition(decrypted.payload == payload)
    }

    private static func testV1BackwardCompatibility() throws {
        let v1Archive = """
        ENIGMAVAULT v1
        {
          "version": 1,
          "originalFilename": "legacy.dat",
          "configuration": {
            "mode": "m3",
            "rotorNames": ["I", "II", "III"],
            "reflector": "B",
            "rings": "AAA",
            "positions": "AAA",
            "plugPairs": []
          },
          "ciphertext": "",
          "createdAt": "2020-01-01T00:00:00Z"
        }
        """
        let data = Data(v1Archive.utf8)
        let decrypted = try EnigmaFileCodec.decrypt(data: data)
        precondition(decrypted.filename == "legacy.dat")
        precondition(decrypted.payload.isEmpty)
    }

    private static func testLongFilenameTruncation() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let longName = String(repeating: "A", count: 300) + ".txt"
        let encrypted = try EnigmaFileCodec.encrypt(
            data: Data("x".utf8),
            originalFilename: longName,
            configuration: config
        )

        let suggested = encrypted.suggestedArchiveFilename
        precondition(suggested.utf8.count <= 255, "Suggested archive filename exceeds macOS limit")
        precondition(encrypted.encryptedDiskFilename.count <= 248, "Disk basename too long")

        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.filename.count <= EnigmaValidation.maxFilenameUTF8Bytes)
        precondition(decrypted.filename.hasSuffix(".txt"))
    }

    private static func testStrictHeaderParsing() throws {
        let malformed = "ENIGMAVAULT v1 extra\n{\"version\":1,\"originalFilename\":\"x\",\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}"
        precondition((try? EnigmaFileCodec.decrypt(data: Data(malformed.utf8))) == nil)
    }

    private static func testInvalidCiphertextCharacters() throws {
        let tampered = "ENIGMAVAULT v2\n{\"version\":2,\"encryptedFilename\":\"abcde\",\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}"
        precondition((try? EnigmaFileCodec.decrypt(data: Data(tampered.utf8))) == nil)
    }

    private static func testV2MissingEncryptedFilename() throws {
        let missing = "ENIGMAVAULT v2\n{\"version\":2,\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}"
        precondition((try? EnigmaFileCodec.decrypt(data: Data(missing.utf8))) == nil)
    }

    private static func testV1MissingOriginalFilename() throws {
        let missing = "ENIGMAVAULT v1\n{\"version\":1,\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}"
        precondition((try? EnigmaFileCodec.decrypt(data: Data(missing.utf8))) == nil)
    }

    private static func testMaximumSecurityDefault() throws {
        let config = try EnigmaConfiguration.maximumSecurity.validated()
        precondition(config.mode == .m4)
        precondition(config.rotorNames == ["Gamma", "VIII", "IV", "I"])
        precondition(config.plugPairs.count == 10)
        precondition(EnigmaConfiguration.default(mode: .m4) == EnigmaConfiguration.maximumSecurity)

        let machine = try EnigmaMachine(configuration: config)
        let output = machine.processMessage("TEST")
        precondition(output.count == 4)
    }

    private static func testStreamCodecDenseRoundTrip() throws {
        var data = Data()
        for value in 0..<256 {
            data.append(UInt8(value))
        }

        let letters = EnigmaStreamCodec.denseEncode(data)
        let blocks = (data.count + 16) / 17
        precondition(letters.count == blocks * 29, "Unexpected dense letter count")

        guard let restored = EnigmaStreamCodec.denseDecode(letters, storedLength: data.count) else {
            preconditionFailure("Dense decode failed")
        }
        precondition(restored == data, "Dense round-trip failed")
    }

    private static func testStreamCodecCompressionRoundTrip() throws {
        let data = Data(repeating: 0x41, count: 4096)
        let packed = EnigmaStreamCodec.pack(data)
        precondition(packed.info.compressed, "Expected compression for repetitive data")
        precondition(packed.info.codec == .zlib || packed.info.codec == .lzma)
        precondition(packed.info.storedBytes < packed.info.originalBytes)
        let restored = try EnigmaStreamCodec.unpack(packed.letters, info: packed.info)
        precondition(restored == data, "Compressed stream round-trip failed")
    }

    private static func testLzmaRoundTrip() throws {
        let paragraph = String(repeating: "EnigmaVault LZMA vendored codec check. ", count: 300)
        let data = Data(paragraph.utf8)
        guard let wire = EnigmaLzma.compress(data) else {
            preconditionFailure("LZMA compress failed")
        }
        guard let restored = EnigmaLzma.decompress(wire, expectedSize: data.count) else {
            preconditionFailure("LZMA decompress failed")
        }
        precondition(restored == data, "LZMA round-trip failed")
    }

    private static func testPackLargePayloadCompressesAndRoundTrips() throws {
        let paragraph = String(repeating: "The quick brown fox jumps over the lazy dog. ", count: 400)
        let data = Data(paragraph.utf8)
        let packed = EnigmaStreamCodec.pack(data)
        precondition(packed.info.compressed, "large text should compress")
        let restored = try EnigmaStreamCodec.unpack(packed.letters, info: packed.info)
        precondition(restored == data)
    }

    private static func testPackUsesLzmaWhenSmallest() throws {
        var structured = "<root>\n"
        for i in 0..<2500 { structured += "<item id=\"\(i)\">value-\(i)</item>\n" }
        structured += "</root>"
        let data = Data(structured.utf8)
        guard let lzmaWire = EnigmaLzma.compress(data) else {
            preconditionFailure("LZMA compress failed")
        }
        let packed = EnigmaStreamCodec.pack(data)
        if packed.info.storedBytes == lzmaWire.count {
            precondition(packed.info.codec == .lzma, "expected LZMA when it wins, got \(packed.info.codec)")
        }
        let restored = try EnigmaStreamCodec.unpack(packed.letters, info: packed.info)
        precondition(restored == data)
    }

    private static func testPackSkipsLzmaForSmallFiles() throws {
        let data = Data("tiny".utf8)
        let packed = EnigmaStreamCodec.pack(data)
        precondition(packed.info.codec == .none, "small files should stay uncompressed")
    }

    private static func testLegacyZlibOnlyArchiveRoundTrip() throws {
        // Below the LZMA candidate threshold — only zlib is considered.
        let data = Data(repeating: 0x42, count: 2048)
        let packed = EnigmaStreamCodec.pack(data)
        precondition(packed.info.codec == .zlib)
        let legacyInfo = EnigmaStreamCodec.StreamInfo(
            originalBytes: packed.info.originalBytes,
            storedBytes: packed.info.storedBytes,
            codec: .zlib
        )
        let restored = try EnigmaStreamCodec.unpack(packed.letters, info: legacyInfo)
        precondition(restored == data, "legacy payloadCompressed=true path must still decode zlib")
    }

    private static func testStreamCodecEmptyData() throws {
        let packed = EnigmaStreamCodec.pack(Data())
        precondition(packed.letters.isEmpty)
        precondition(packed.info.originalBytes == 0)
        precondition(packed.info.storedBytes == 0)
        precondition(!packed.info.compressed)
        let restored = try EnigmaStreamCodec.unpack(packed.letters, info: packed.info)
        precondition(restored.isEmpty)
    }

    private static func testV3ArchiveRoundTrip() throws {
        var bytes = Data()
        for value in 0..<256 {
            bytes.append(UInt8(value))
        }

        let config = EnigmaConfiguration.default(mode: .m3)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: bytes,
            originalFilename: "binary.bin",
            configuration: config
        )
        let archiveText = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(archiveText.hasPrefix("ENIGMAVAULT v3\n"))
        precondition(archiveText.contains("\"payloadOriginalBytes\":256")
            || archiveText.contains("\"payloadOriginalBytes\": 256")
            || archiveText.contains("\"payloadOriginalBytes\" : 256"))

        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload == bytes)
        precondition(decrypted.filename == "binary.bin")
    }

    private static func testV3MissingStreamMetadata() throws {
        let missing = """
        ENIGMAVAULT v3
        {"version":3,"encryptedFilename":"ABCDE","configuration":{"mode":"m3","rotorNames":["I","II","III"],"reflector":"B","rings":"AAA","positions":"AAA","plugPairs":[]},"ciphertext":"","createdAt":"2020-01-01T00:00:00Z"}
        """
        precondition((try? EnigmaFileCodec.decrypt(data: Data(missing.utf8))) == nil)
    }

    private static func testUtf8BomHeader() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: Data("bom".utf8),
            originalFilename: "test.txt",
            configuration: config
        )
        var withBom = Data([0xEF, 0xBB, 0xBF])
        withBom.append(encrypted.data)
        let decrypted = try EnigmaFileCodec.decrypt(data: withBom)
        precondition(decrypted.payload == Data("bom".utf8))
        precondition(decrypted.filename == "test.txt")
    }

    private static func testInvalidFilenameCharacters() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: Data("x".utf8),
            originalFilename: "report|data.txt",
            configuration: config
        )
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.filename == "reportdata.txt")
    }

    private static func testNullCiphertextRejection() throws {
        let archive = """
        ENIGMAVAULT v3
        {"version":3,"encryptedFilename":"ABCDE","configuration":{"mode":"m3","rotorNames":["I","II","III"],"reflector":"B","rings":"AAA","positions":"AAA","plugPairs":[]},"ciphertext":null,"payloadOriginalBytes":0,"payloadStoredBytes":0,"payloadCompressed":false,"createdAt":"2020-01-01T00:00:00Z"}
        """
        precondition((try? EnigmaFileCodec.decrypt(data: Data(archive.utf8))) == nil)
    }

    private static func testPlugboardRejectsNonAscii() throws {
        let config = EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: ["Aß"]
        )
        precondition(throwsValidation(config))
    }

    private static func testProcessMessageIgnoresNonAscii() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let asciiOnly = try EnigmaMachine(configuration: config).processMessage("HELLO")
        let withUnicode = try EnigmaMachine(configuration: config).processMessage("HEßLLO")
        precondition(asciiOnly == withUnicode)
    }

    private static func testArchiveTimestampIso8601() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: Data("x".utf8),
            originalFilename: "sample.txt",
            configuration: config
        )
        let archiveText = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(
            archiveText.range(
                of: #""createdAt"\s*:\s*"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z""#,
                options: .regularExpression
            ) != nil,
            "createdAt should be ISO-8601 UTC, got: \(archiveText.prefix(200))"
        )
    }

    private static func testV1LegacyEncryptRoundTrip() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let payload = Data("legacy v1 payload".utf8)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "legacy-v1.txt",
            configuration: config,
            formatVersion: 1
        )
        let archiveText = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(archiveText.hasPrefix("ENIGMAVAULT v1\n"))
        precondition(archiveText.contains("\n  \"version\""), "v1 archives use pretty-printed JSON")
        precondition(archiveText.contains("legacy-v1.txt"))
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.filename == "legacy-v1.txt")
        precondition(decrypted.payload == payload)
    }

    private static func testV2LegacyEncryptRoundTrip() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let payload = Data("legacy v2 payload".utf8)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "legacy-v2.txt",
            configuration: config,
            formatVersion: 2
        )
        let archiveText = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(archiveText.hasPrefix("ENIGMAVAULT v2\n"))
        precondition(archiveText.contains("\n  \"version\""), "v2 archives use pretty-printed JSON")
        precondition(!archiveText.contains("legacy-v2.txt"))
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.filename == "legacy-v2.txt")
        precondition(decrypted.payload == payload)
    }

    private static func testV3PlaintextFilenameEncryptRoundTrip() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let payload = Data("visible name".utf8)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "visible-name.txt",
            configuration: config,
            encryptFilename: false
        )
        let archiveText = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(archiveText.hasPrefix("ENIGMAVAULT v3\n"))
        precondition(archiveText.contains("visible-name.txt"))
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.filename == "visible-name.txt")
        precondition(decrypted.payload == payload)
    }

    private static func testV3RejectsBothFilenameFields() throws {
        let archive = """
        ENIGMAVAULT v3
        {"version":3,"originalFilename":"leak.txt","encryptedFilename":"ABCDE","configuration":{"mode":"m3","rotorNames":["I","II","III"],"reflector":"B","rings":"AAA","positions":"AAA","plugPairs":[]},"ciphertext":"","payloadOriginalBytes":0,"payloadStoredBytes":0,"payloadCompressed":false,"createdAt":"2020-01-01T00:00:00Z"}
        """
        var rejected = false
        do {
            _ = try EnigmaFileCodec.decrypt(data: Data(archive.utf8))
        } catch {
            rejected = true
        }
        precondition(rejected, "v3 archives with both filename fields must be rejected")
    }

    private static func testV3RejectsEmptyPlaintextFilename() throws {
        let archive = """
        ENIGMAVAULT v3
        {"version":3,"originalFilename":"","configuration":{"mode":"m3","rotorNames":["I","II","III"],"reflector":"B","rings":"AAA","positions":"AAA","plugPairs":[]},"ciphertext":"","payloadOriginalBytes":0,"payloadStoredBytes":0,"payloadCompressed":false,"createdAt":"2020-01-01T00:00:00Z"}
        """
        var rejected = false
        do {
            _ = try EnigmaFileCodec.decrypt(data: Data(archive.utf8))
        } catch {
            rejected = true
        }
        precondition(rejected, "v3 archives with empty originalFilename must be rejected")
    }

    private static func testV2LegacyPayloadDecrypt() throws {
        let config = EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: []
        )
        let payload = Data("legacy".utf8)
        let machine = try EnigmaMachine(configuration: config)
        let encodedFilename = legacyEncodeBytes(Data("legacy.txt".utf8))
        let encryptedFilename = machine.processMessage(encodedFilename)
        machine.reset(
            rotorNames: config.rotorNames,
            reflector: config.reflector,
            rings: config.rings,
            positions: config.positions
        )
        let ciphertext = machine.processMessage(legacyEncodeBytes(payload))

        let archive = """
        ENIGMAVAULT v2
        {"version":2,"encryptedFilename":"\(groupLettersInFives(encryptedFilename))","configuration":{"mode":"m3","rotorNames":["I","II","III"],"reflector":"B","rings":"AAA","positions":"AAA","plugPairs":[]},"ciphertext":"\(groupLettersInFives(ciphertext))","createdAt":"2020-01-01T00:00:00Z"}
        """
        let decrypted = try EnigmaFileCodec.decrypt(data: Data(archive.utf8))
        precondition(decrypted.filename == "legacy.txt")
        precondition(decrypted.payload == payload)
    }

    private static func testStreamCodecZlibFormat() throws {
        let data = Data(repeating: 0x41, count: 4096)
        let packed = EnigmaStreamCodec.pack(data)
        precondition(packed.info.compressed)
        precondition(packed.info.storedBytes < packed.info.originalBytes)
        let restored = try EnigmaStreamCodec.unpack(packed.letters, info: packed.info)
        precondition(restored == data)
    }

    private static func testStreamCodecLargeCompressedPayload() throws {
        // Apple's one-shot Compression API truncates some multi-kilobyte zlib streams.
        // Use a payload large enough that zlib output exceeds that failure threshold.
        let paragraph = "EnigmaVault v3 archives use zlib compression before dense base-26 packing. "
        let data = Data(String(repeating: paragraph, count: 12_000).utf8)
        let packed = EnigmaStreamCodec.pack(data)
        precondition(packed.info.compressed)
        precondition(packed.info.storedBytes > 3_000, "Expected a multi-kilobyte zlib stream")
        let restored = try EnigmaStreamCodec.unpack(packed.letters, info: packed.info)
        precondition(restored == data)
    }

    private static func legacyEncodeBytes(_ data: Data) -> String {
        var letters = ""
        for byte in data {
            let value = Int(byte)
            letters.append(Character(UnicodeScalar(UInt8(65 + value / 26))))
            letters.append(Character(UnicodeScalar(UInt8(65 + value % 26))))
        }
        return letters
    }

    private static func groupLettersInFives(_ text: String) -> String {
        let letters = text.filter(\.isLetter)
        guard !letters.isEmpty else { return "" }
        var groups: [String] = []
        var index = letters.startIndex
        while index < letters.endIndex {
            let end = letters.index(index, offsetBy: 5, limitedBy: letters.endIndex) ?? letters.endIndex
            groups.append(String(letters[index..<end]))
            index = end
        }
        return groups.joined(separator: " ")
    }

    private static func throwsValidation(_ configuration: EnigmaConfiguration) -> Bool {
        (try? configuration.validated()) == nil
    }

    private static func testV3NoGroupingSpaces() throws {
        let config = EnigmaConfiguration.maximumSecurity
        let payload = Data("the quick brown fox jumps over the lazy dog".utf8)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "lever-three-check.txt",
            configuration: config
        )
        let archiveText = String(data: encrypted.data, encoding: .utf8) ?? ""

        for field in ["ciphertext", "encryptedFilename"] {
            let value = jsonStringValue(archiveText, key: field)
            precondition(!value.isEmpty, "Lever 3: \(field) unexpectedly empty")
            precondition(!value.contains(" "), "Lever 3: \(field) still contains grouping spaces")
        }

        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload == payload, "Lever 3: payload round-trip failed")
        precondition(decrypted.filename == "lever-three-check.txt", "Lever 3: filename round-trip failed")
    }

    private static func jsonStringValue(_ json: String, key: String) -> String {
        guard let keyRange = json.range(of: "\"\(key)\""),
              let colon = json.range(of: ":", range: keyRange.upperBound..<json.endIndex),
              let open = json.range(of: "\"", range: colon.upperBound..<json.endIndex),
              let close = json.range(of: "\"", range: open.upperBound..<json.endIndex)
        else { return "" }
        return String(json[open.upperBound..<close.lowerBound])
    }

    // MARK: - EnigmaCrypto (step 1): pinned cross-platform vectors + AES round trip

    private static func testCryptoKdfVector() throws {
        let salt = Data((0..<16).map { UInt8($0) })
        let material = try EnigmaCrypto.deriveKeyMaterial(password: "EnigmaVault", salt: salt, iterations: 1000)
        let hex = material.map { String(format: "%02x", $0) }.joined()
        precondition(hex == "bece3ae263137ae6fb491b282f50443639fe73f439f787d3f425fee7fb2d09a3ac001d8ae620bc3f5f1870aa04f222f61f6e0874353c39cac74e1a2bade2f286",
                     "PBKDF2 vector mismatch: \(hex)")
    }

    private static func testCryptoConfigVector() throws {
        let hex = "ac001d8ae620bc3f5f1870aa04f222f61f6e0874353c39cac74e1a2bade2f286"
        var seed = Data()
        var i = hex.startIndex
        while i < hex.endIndex {
            let n = hex.index(i, offsetBy: 2)
            seed.append(UInt8(hex[i..<n], radix: 16)!)
            i = n
        }
        let c = try EnigmaCrypto.deriveConfiguration(seed: seed)
        precondition(c.rotorNames == ["Beta", "II", "VIII", "VII"], "rotorNames: \(c.rotorNames)")
        precondition(c.reflector == "B-Thin", "reflector: \(c.reflector)")
        precondition(c.rings == "KPGU" && c.positions == "VDHH", "rings/positions: \(c.rings)/\(c.positions)")
        precondition(c.plugPairs == ["BV", "EN", "PQ", "KO", "GJ", "DM", "YZ", "TW", "LX", "IS"], "plugPairs: \(c.plugPairs)")
    }

    private static func testCryptoRoundTrip() throws {
        let secrets = try EnigmaCrypto.deriveSecrets(password: "hunter2", salt: EnigmaCrypto.randomSalt(), iterations: 1000)
        let nonce = EnigmaCrypto.randomNonce()
        let plaintext = Data("Tim was here!".utf8)
        let opened = try EnigmaCrypto.open(EnigmaCrypto.seal(plaintext, key: secrets.aesKey, nonce: nonce), key: secrets.aesKey)
        precondition(opened == plaintext, "AES-GCM round trip failed")
    }

    private static func testCryptoWrongPassword() throws {
        let salt = EnigmaCrypto.randomSalt()
        let good = try EnigmaCrypto.deriveSecrets(password: "correct", salt: salt, iterations: 1000)
        let bad = try EnigmaCrypto.deriveSecrets(password: "wrong", salt: salt, iterations: 1000)
        let sealed = try EnigmaCrypto.seal(Data("secret".utf8), key: good.aesKey, nonce: EnigmaCrypto.randomNonce())
        var threw = false
        do { _ = try EnigmaCrypto.open(sealed, key: bad.aesKey) } catch { threw = true }
        precondition(threw, "wrong password should fail authentication")
    }

    // MARK: - EnigmaSecureCodec (step 2): v5 secure format

    private static func testSecureRoundTripPlainName() throws {
        let payload = Data("Tim was here! \u{2615}".utf8)
        let enc = try EnigmaSecureCodec.encrypt(data: payload, originalFilename: "notes.txt",
                                                password: "hunter2", encryptFilename: false, iterations: 1000)
        precondition(EnigmaSecureCodec.isSecure(enc.data), "should be detected as secure")
        let dec = try EnigmaSecureCodec.decrypt(data: enc.data, password: "hunter2")
        precondition(dec.payload == payload, "payload round trip (plain name)")
        precondition(dec.filename == "notes.txt", "filename round trip (plain name)")
    }

    private static func testSecureRoundTripEncryptedName() throws {
        let payload = Data(repeating: 7, count: 4096)
        let enc = try EnigmaSecureCodec.encrypt(data: payload, originalFilename: "secret plans.pdf",
                                                password: "correct horse", encryptFilename: true, iterations: 1000)
        let text = String(data: enc.data, encoding: .utf8) ?? ""
        precondition(!text.contains("secret plans"), "encrypted filename leaked into file")
        let dec = try EnigmaSecureCodec.decrypt(data: enc.data, password: "correct horse")
        precondition(dec.payload == payload && dec.filename == "secret plans.pdf", "round trip (encrypted name)")
    }

    private static func testSecureWrongPassword() throws {
        let enc = try EnigmaSecureCodec.encrypt(data: Data("classified".utf8), originalFilename: "x.txt",
                                                password: "right", encryptFilename: true, iterations: 1000)
        var threw = false
        do { _ = try EnigmaSecureCodec.decrypt(data: enc.data, password: "wrong") } catch { threw = true }
        precondition(threw, "wrong password must fail")
    }

    private static func testSecureFilenameTamperDetected() throws {
        let enc = try EnigmaSecureCodec.encrypt(data: Data("data".utf8), originalFilename: "real.txt",
                                                password: "pw", encryptFilename: false, iterations: 1000)
        var text = String(data: enc.data, encoding: .utf8)!
        text = text.replacingOccurrences(of: "real.txt", with: "fake.txt")
        var threw = false
        do { _ = try EnigmaSecureCodec.decrypt(data: Data(text.utf8), password: "pw") } catch { threw = true }
        precondition(threw, "tampering with the bound plaintext filename must break decryption")
    }

    private static func testSecureNoSettingsLeak() throws {
        let enc = try EnigmaSecureCodec.encrypt(data: Data("payload".utf8), originalFilename: "f.bin",
                                                password: "pw", encryptFilename: false, iterations: 1000)
        let text = String(data: enc.data, encoding: .utf8) ?? ""
        precondition(!text.contains("rotorNames") && !text.contains("plugPairs") && !text.contains("configuration"),
                     "machine settings must not be stored in a secure file")
    }

    // MARK: - EnigmaSecureContainerCodec (step 3): v6 secure container

    private static let v6Files: [(path: String, data: Data)] = [
        ("readme.txt", Data("Tim was here!".utf8)),
        ("docs/notes.md", Data(String(repeating: "agenda\n", count: 200).utf8)),
        ("empty.dat", Data()),
        ("deep/a/b/leaf.bin", Data((0..<400).map { UInt8(($0 &* 37) & 0xFF) }))
    ]

    private static func testSecureContainerRoundTrip() throws {
        let blob = try EnigmaSecureContainerCodec.encrypt(
            files: v6Files, folderName: "MyFolder", password: "hunter2", iterations: 1000)
        precondition(EnigmaSecureContainerCodec.isSecureContainer(blob), "should detect v6")
        let name = try EnigmaSecureContainerCodec.folderName(blob, password: "hunter2")
        precondition(name == "MyFolder", "folder name: \(name)")

        let paths = try EnigmaSecureContainerCodec.listPaths(blob, password: "hunter2")
        precondition(Set(paths) == Set(v6Files.map(\.path)), "listed paths mismatch: \(paths)")

        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ev6-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let written = try EnigmaSecureContainerCodec.extractContainer(blob, password: "hunter2", toDirectory: dir)
        precondition(written.count == v6Files.count, "entry count")
        for file in v6Files {
            let extracted = try Data(contentsOf: dir.appendingPathComponent(file.path))
            precondition(extracted == file.data, "content mismatch for \(file.path)")
        }
    }

    private static func testSecureContainerWrongPassword() throws {
        let blob = try EnigmaSecureContainerCodec.encrypt(
            files: [("a.txt", Data("secret".utf8))], folderName: "F", password: "right", iterations: 1000)
        var threw = false
        do { _ = try EnigmaSecureContainerCodec.listPaths(blob, password: "wrong") } catch { threw = true }
        precondition(threw, "wrong password must fail on the container")
    }

    private static func testSecureContainerNoPlaintextPaths() throws {
        let blob = try EnigmaSecureContainerCodec.encrypt(
            files: v6Files, folderName: "MyFolder", password: "pw", iterations: 1000)
        let text = String(data: blob, encoding: .utf8) ?? ""
        for leak in ["readme.txt", "docs/", "notes.md", "MyFolder", "leaf.bin"] {
            precondition(!text.contains(leak), "plaintext leak in container: \(leak)")
        }
    }

    private static func testSecureContainerBodyPathBinding() throws {
        // Swap two entries' encrypted paths; bodies are AAD-bound to their own path,
        // so extraction must fail rather than deliver content under the wrong name.
        let blob = try EnigmaSecureContainerCodec.encrypt(
            files: [("a.txt", Data("AAA".utf8)), ("b.txt", Data("BBB".utf8))],
            folderName: "F", password: "pw", iterations: 1000)
        var text = String(data: blob, encoding: .utf8)!

        let pathA = jsonNthStringValue(text, key: "encryptedPath", occurrence: 1)
        let pathB = jsonNthStringValue(text, key: "encryptedPath", occurrence: 2)
        precondition(!pathA.isEmpty && !pathB.isEmpty && pathA != pathB, "test setup: need two distinct paths")
        text = text.replacingOccurrences(of: pathA, with: "@@TMP@@")
            .replacingOccurrences(of: pathB, with: pathA)
            .replacingOccurrences(of: "@@TMP@@", with: pathB)

        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ev6-swap-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        var threw = false
        do {
            _ = try EnigmaSecureContainerCodec.extractContainer(
                Data(text.utf8), password: "pw", toDirectory: dir)
        } catch { threw = true }
        precondition(threw, "swapped paths must break body decryption (AAD binding)")
    }

    private static func testInvalidPayloadCodecRejected() throws {
        let data = Data(repeating: 0x41, count: 4096)
        let enc = try EnigmaSecureCodec.encrypt(
            data: data, originalFilename: "f.txt",
            password: "pw", encryptFilename: false, iterations: 1000)
        var text = String(data: enc.data, encoding: .utf8)!
        if let range = text.range(of: #""payloadCodec"\s*:\s*"[^"]*""#, options: .regularExpression) {
            text.replaceSubrange(range, with: #""payloadCodec" : "bogus""#)
        } else if let range = text.range(of: #""payloadCompressed"\s*:\s*true"#, options: .regularExpression) {
            text.replaceSubrange(
                range,
                with: "\"payloadCodec\" : \"bogus\",\n  \"payloadCompressed\" : true")
        }
        precondition(text.contains("bogus"), "test setup: failed to inject bogus payloadCodec")
        var threw = false
        do { _ = try EnigmaSecureCodec.decrypt(data: Data(text.utf8), password: "pw") } catch { threw = true }
        precondition(threw, "invalid payloadCodec must be rejected")
    }

    private static func testExcessiveKdfIterationsRejected() throws {
        let enc = try EnigmaSecureCodec.encrypt(
            data: Data("x".utf8), originalFilename: "f.txt",
            password: "pw", encryptFilename: false, iterations: 1000)
        var text = String(data: enc.data, encoding: .utf8)!
        if let range = text.range(of: #""kdfIterations"\s*:\s*1000"#, options: .regularExpression) {
            text.replaceSubrange(range, with: #""kdfIterations" : \(EnigmaValidation.maxKdfIterations + 1)"#)
        }
        var threw = false
        do { _ = try EnigmaSecureCodec.decrypt(data: Data(text.utf8), password: "pw") } catch { threw = true }
        precondition(threw, "excessive KDF iterations must be rejected")
    }

    private static func testSecureContainerDuplicatePathRejected() throws {
        let files = [("dup.txt", Data("a".utf8)), ("dup.txt", Data("b".utf8))]
        var threw = false
        do {
            _ = try EnigmaSecureContainerCodec.encrypt(
                files: files, folderName: "F", password: "pw", iterations: 1000)
        } catch { threw = true }
        precondition(threw, "duplicate paths must be rejected on encrypt")
    }

    private static func testSecureContainerEmptyRejected() throws {
        var threw = false
        do {
            _ = try EnigmaSecureContainerCodec.encrypt(
                files: [], folderName: "F", password: "pw", iterations: 1000)
        } catch { threw = true }
        precondition(threw, "empty container must be rejected")
    }

    private static func testSecureContainerExtractRefusesOverwrite() throws {
        let blob = try EnigmaSecureContainerCodec.encrypt(
            files: [("a.txt", Data("AAA".utf8))], folderName: "F", password: "pw", iterations: 1000)
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ev6-overwrite-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data("existing".utf8).write(to: dir.appendingPathComponent("a.txt"))
        var threw = false
        do {
            _ = try EnigmaSecureContainerCodec.extractContainer(blob, password: "pw", toDirectory: dir)
        } catch { threw = true }
        precondition(threw, "extract must refuse to overwrite existing files")
    }

    private static func testFilenameTrailingDotSpaceStripped() throws {
        let sanitized = EnigmaValidation.sanitizedFilename("report.pdf.  ")
        precondition(sanitized == "report.pdf", "trailing dots/spaces must be stripped, got \(sanitized)")
    }

    private static func testSecureDiskNameAlwaysObfuscated() throws {
        let withHidden = try EnigmaSecureCodec.encrypt(
            data: Data("secret".utf8), originalFilename: "notes.txt",
            password: "pw", encryptFilename: true, iterations: 1000)
        let withVisible = try EnigmaSecureCodec.encrypt(
            data: Data("secret".utf8), originalFilename: "notes.txt",
            password: "pw", encryptFilename: false, iterations: 1000)
        for enc in [withHidden, withVisible] {
            precondition(enc.suggestedArchiveFilename != "notes.txt.enigma",
                         "on-disk name must not echo the original filename")
            precondition(enc.encryptedDiskFilename.count == 24,
                         "secure disk basename should be 24 random letters")
            precondition(enc.encryptedDiskFilename.allSatisfy { $0.isLetter && $0.isASCII && $0.isUppercase },
                         "secure disk basename must be A–Z")
        }
    }

    private static func testCompressionHeuristicsSkipsLzmaOnUniform() throws {
        let uniform = Data(repeating: 0x41, count: 65_536)
        precondition(!CompressionHeuristics.shouldTryLzma(uniform), "uniform payload should skip LZMA trial")
        let (_, infoUniform) = EnigmaStreamCodec.pack(uniform)
        precondition(infoUniform.codec != .lzma, "uniform 64 KiB should not pick LZMA")

        var xml = "<root>\n"
        for i in 0..<800 { xml += "<item id=\"\(i)\">value-\(i)</item>\n" }
        xml += "</root>"
        let structured = Data(xml.utf8)
        precondition(CompressionHeuristics.shouldTryLzma(structured), "structured payload may try LZMA")
    }

    private static func testCompactJsonArchiveRoundTrips() throws {
        let payload = Data("compact json check".utf8)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "note.txt",
            configuration: EnigmaConfiguration.default(mode: .m3)
        )
        let text = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(!text.contains("\n  "), "new archives should use compact JSON")
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload == payload)
    }

    private static func testFolderCreateContainerStreamingRoundTrip() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("ev-stream-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: root) }
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        for i in 0..<8 {
            let sub = root.appendingPathComponent("dir\(i)", isDirectory: true)
            try fm.createDirectory(at: sub, withIntermediateDirectories: true)
            try Data("file-\(i)".utf8).write(to: sub.appendingPathComponent("a.txt"))
        }
        let config = EnigmaConfiguration.default(mode: .m3)
        let container = try EnigmaContainerCodec.createContainer(fromDirectory: root, baseConfiguration: config)
        let extractDir = fm.temporaryDirectory.appendingPathComponent("ev-stream-out-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: extractDir) }
        _ = try EnigmaContainerCodec.extractContainer(container, toDirectory: extractDir)
        for i in 0..<8 {
            let content = try Data(contentsOf: extractDir.appendingPathComponent("dir\(i)/a.txt"))
            precondition(content == Data("file-\(i)".utf8))
        }
    }

    private static func testChunkedPackFileMatchesBufferedPack() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-chunk-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        // Must exceed one ioChunk (2 MiB) so streamZlibDeflate exercises multi-chunk input.
        let paragraph = String(repeating: "The quick brown fox jumps over the lazy dog. ", count: 120_000)
        let data = Data(paragraph.utf8)
        precondition(data.count >= EnigmaStreamCodec.chunkedPackThresholdBytes)
        precondition(EnigmaStreamCodec.pack(data).info.codec == .zlib)

        let source = tempDir.appendingPathComponent("source.bin")
        try data.write(to: source)

        let buffered = EnigmaStreamCodec.pack(data)
        let fromFile = try EnigmaStreamCodec.packFile(at: source)
        precondition(buffered.letters == fromFile.letters)
        precondition(
            buffered.info.originalBytes == fromFile.info.originalBytes
                && buffered.info.storedBytes == fromFile.info.storedBytes
                && buffered.info.codec == fromFile.info.codec)

        let restoredBuffered = try EnigmaStreamCodec.unpack(buffered.letters, info: buffered.info)
        let destination = tempDir.appendingPathComponent("out.bin")
        try EnigmaStreamCodec.unpackToFile(fromFile.letters, info: fromFile.info, destination: destination)
        let restoredFile = try Data(contentsOf: destination)
        precondition(restoredBuffered == data)
        precondition(restoredFile == data)
    }

    private static func testStreamContainerV7SingleFileRoundTrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-v7-single-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let data = Data(String(repeating: "Hybrid v7 archive. ", count: 40_000).utf8)
        let source = tempDir.appendingPathComponent("large.txt")
        try data.write(to: source)
        let archive = tempDir.appendingPathComponent("out.enigma")
        let config = EnigmaConfiguration.default(mode: .m3)
        _ = try EnigmaStreamContainerCodec.encryptSingleFile(
            fromFile: source, originalFilename: "large.txt", configuration: config, to: archive)
        let version = try EnigmaHybridArchive.peekVersion(at: archive)
        precondition(version == EnigmaStreamContainer.currentVersion)
        let preview = try EnigmaStreamContainerCodec.decryptSingleFilePreview(at: archive)
        precondition(preview.filename == "large.txt")
        let restored = tempDir.appendingPathComponent("restored.txt")
        let bytes = try EnigmaStreamContainerCodec.decryptSingleFilePayload(at: archive, to: restored)
        precondition(bytes == data.count)
        let restoredData = try Data(contentsOf: restored)
        precondition(restoredData == data)
    }

    private static func testSecureStreamContainerV8SingleFileRoundTrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-v8-single-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let data = Data(String(repeating: "Secure v8 hybrid archive. ", count: 40_000).utf8)
        let source = tempDir.appendingPathComponent("secure.bin")
        try data.write(to: source)
        let archive = tempDir.appendingPathComponent("out.enigma")
        _ = try EnigmaSecureStreamContainerCodec.encryptSingleFile(
            fromFile: source, originalFilename: "secure.bin", password: "test-password",
            encryptFilename: true, to: archive)
        let version = try EnigmaHybridArchive.peekVersion(at: archive)
        precondition(version == EnigmaSecureStreamContainer.currentVersion)
        let preview = try EnigmaSecureStreamContainerCodec.decryptSingleFilePreview(at: archive, password: "test-password")
        precondition(preview.filename == "secure.bin")
        let restored = tempDir.appendingPathComponent("restored.bin")
        let bytes = try EnigmaSecureStreamContainerCodec.decryptSingleFilePayload(
            at: archive, password: "test-password", to: restored)
        precondition(bytes == data.count)
        let restoredData = try Data(contentsOf: restored)
        precondition(restoredData == data)
    }

    private static func testStreamContainerV7FolderRoundTrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-v7-folder-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let root = tempDir.appendingPathComponent("MyFolder")
        try fm.createDirectory(at: root.appendingPathComponent("sub"), withIntermediateDirectories: true)
        try Data("alpha".utf8).write(to: root.appendingPathComponent("sub/a.txt"))
        try Data("beta".utf8).write(to: root.appendingPathComponent("b.txt"))
        let archive = tempDir.appendingPathComponent("folder.enigma")
        try EnigmaStreamContainerCodec.createContainer(
            fromDirectory: root, baseConfiguration: EnigmaConfiguration.default(mode: .m3), to: archive)
        let folderName = try EnigmaStreamContainerCodec.decodeFolderName(at: archive)
        precondition(folderName == "MyFolder")
        let paths = try EnigmaStreamContainerCodec.listPaths(at: archive)
        precondition(Set(paths) == Set(["sub/a.txt", "b.txt"]))
        let extractDir = tempDir.appendingPathComponent("extracted")
        let written = try EnigmaStreamContainerCodec.extractContainer(at: archive, toDirectory: extractDir)
        precondition(written.count == 2)
        let alpha = try Data(contentsOf: extractDir.appendingPathComponent("sub/a.txt"))
        precondition(alpha == Data("alpha".utf8))
    }

    private static func testStreamContainerV7ParallelLargeZlibRoundTrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-v7-par-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let root = tempDir.appendingPathComponent("Bulk")
        for i in 0..<32 {
            let sub = root.appendingPathComponent("batch\(i)")
            try fm.createDirectory(at: sub, withIntermediateDirectories: true)
            let text = String(repeating: "parallel-\(i)-\(String(repeating: "Z", count: 500))-", count: 2500)
            try Data(text.utf8).write(to: sub.appendingPathComponent("data.bin"))
        }

        let archive = tempDir.appendingPathComponent("bulk.enigma")
        try EnigmaStreamContainerCodec.createContainer(
            fromDirectory: root, baseConfiguration: EnigmaConfiguration.default(mode: .m4), to: archive)
        let extractDir = tempDir.appendingPathComponent("extracted")
        let written = try EnigmaStreamContainerCodec.extractContainer(at: archive, toDirectory: extractDir)
        precondition(written.count == 32)
        for i in 0..<32 {
            let expected = Data(String(repeating: "parallel-\(i)-\(String(repeating: "Z", count: 500))-", count: 2500).utf8)
            let restored = try Data(contentsOf: extractDir.appendingPathComponent("batch\(i)/data.bin"))
            precondition(restored == expected)
        }
    }

    private static func testSuggestedContainerFilenames() throws {
        let config = EnigmaConfiguration.default(mode: .m3)
        let folderSuggested = try EnigmaContainerCodec.suggestedContainerFilename(
            folderName: "MyFolder", baseConfiguration: config)
        precondition(folderSuggested.hasSuffix(".enigma"), "folder suggestion: \(folderSuggested)")
        precondition(folderSuggested != "FOLDER.enigma", "should not use placeholder name")
        precondition(folderSuggested.allSatisfy { $0.isLetter || $0 == "." },
            "keyless suggestion should be letters only: \(folderSuggested)")

        let fileSuggested = try EnigmaStreamContainerCodec.suggestedArchiveFilename(
            originalFilename: "notes.txt", configuration: config)
        precondition(fileSuggested.hasSuffix(".enigma"), "file suggestion: \(fileSuggested)")
        precondition(fileSuggested != "STREAMING.enigma", "should not use placeholder name")
        precondition(fileSuggested != "notes.txt.enigma", "on-disk name should be encrypted letters")
    }

    private static func testPackFileAcceptsStreamSizedPayload() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-pack-stream-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let size = EnigmaValidation.maxPayloadBytes + 1024
        let source = tempDir.appendingPathComponent("large.bin")
        fm.createFile(atPath: source.path, contents: nil)
        let handle = try FileHandle(forWritingTo: source)
        try handle.truncate(atOffset: UInt64(size))
        try handle.close()
        let lettersURL = tempDir.appendingPathComponent("letters.txt")
        let info = try EnigmaStreamCodec.packFileToLetterFile(at: source, lettersURL: lettersURL)
        precondition(info.originalBytes == size)
        let letterBytes = try Data(contentsOf: lettersURL)
        precondition(!letterBytes.isEmpty)
    }

    private static func testShouldUseStreamingFormatTriggers() throws {
        precondition(!EnigmaValidation.shouldUseStreamingFormat(largestFileBytes: 1_000_000, totalUncompressedBytes: 10_000_000))
        precondition(EnigmaValidation.shouldUseStreamingFormat(
            largestFileBytes: EnigmaValidation.maxPayloadBytes, totalUncompressedBytes: 0))
        precondition(EnigmaValidation.shouldUseStreamingFormat(
            largestFileBytes: EnigmaValidation.maxPayloadBytes + 1, totalUncompressedBytes: 0))
        precondition(EnigmaValidation.shouldUseStreamingFormat(
            largestFileBytes: 1_000, totalUncompressedBytes: EnigmaValidation.maxArchiveBytes + 1))
    }

    private static func testV3ArchiveWritesPayloadCodec() throws {
        let data = Data(repeating: 0x5A, count: 8192)
        let encrypted = try EnigmaFileCodec.encrypt(
            data: data,
            originalFilename: "big.bin",
            configuration: EnigmaConfiguration.default(mode: .m3)
        )
        let text = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(text.contains("\"payloadCodec\""), "new archives should record payloadCodec")
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload == data)
    }

    private static func testAlpha36MachineVectors() throws {
        let m3 = try Alpha36Machine(configuration: EnigmaConfiguration.alpha36Default(mode: .m3))
        precondition(m3.processMessage("00000") == "AJ2CC")
        var m3Plug = EnigmaConfiguration.alpha36Default(mode: .m3)
        m3Plug.plugPairs = ["A0"]
        let m3PlugMachine = try Alpha36Machine(configuration: m3Plug)
        precondition(m3PlugMachine.processMessage("00000") == "AZJ9Y")

        let reciprocal = try Alpha36Machine(configuration: EnigmaConfiguration.alpha36Default(mode: .m3))
        let cipher = reciprocal.processMessage("0123456789ABCDE")
        let decrypt = try Alpha36Machine(configuration: EnigmaConfiguration.alpha36Default(mode: .m3))
        precondition(decrypt.processMessage(cipher) == "0123456789ABCDE")
        let m4Machine = try Alpha36Machine(configuration: .alpha36MaximumSecurity)
        precondition(m4Machine.processMessage("00000") == "371DZ")
    }

    private static func testAlpha36Dense36Vector() throws {
        let input = Data((0..<17).map { UInt8($0) })
        let symbols = EnigmaStreamCodec.dense36Encode(input)
        precondition(symbols == "00025BURFP0J7EPB0HQFCUW340G")
        let restored = EnigmaStreamCodec.dense36Decode(symbols, storedLength: 17)
        precondition(restored == input)
    }

    private static func testAlpha36Pair36Vector() throws {
        let input = Data([0, 35, 255, 128, 1])
        let symbols = Alpha36Codec.encodeBytes(input)
        precondition(symbols == "000Z733K01")
        precondition(Alpha36Codec.decodeBytes(symbols) == input)
    }

    private static func testAlpha36SelfTest() throws {
        precondition(Alpha36SelfTest.run())
    }

    private static func testAscii94SelfTest() throws {
        precondition(Ascii94SelfTest.run())
    }

    private static func testAscii94MachineVectors() throws {
        let m3 = EnigmaConfiguration.ascii94Default(mode: .m3)
        let m3Machine = try Ascii94Machine(configuration: m3)
        precondition(m3Machine.processMessage("!\"#$%") == "1~CZa")

        var m3Plug = EnigmaConfiguration.ascii94Default(mode: .m3)
        m3Plug.plugPairs = ["AZ"]
        let m3PlugMachine = try Ascii94Machine(configuration: m3Plug)
        precondition(m3PlugMachine.processMessage("!\"#$%") == "1~CAa")

        let plain = "!\"#$%&'()*+,-./"
        let encrypt = try Ascii94Machine(configuration: m3)
        let cipher = encrypt.processMessage(plain)
        precondition(cipher == "1~CZa0$<l8vAX|\"")
        let decrypt = try Ascii94Machine(configuration: m3)
        precondition(decrypt.processMessage(cipher) == plain)

        let m4 = EnigmaConfiguration.ascii94MaximumSecurity
        let m4Machine = try Ascii94Machine(configuration: m4)
        precondition(m4Machine.processMessage("!\"#$%") == "zz^&w")

        var m4Step = EnigmaConfiguration.ascii94MaximumSecurity
        m4Step.plugPairs = []
        let stepMachine = try Ascii94Machine(configuration: m4Step)
        _ = stepMachine.processMessage("!\"#$%")
        precondition(stepMachine.currentPositions() == "JWNV")
        precondition(stepMachine.currentPositions().first == "J".first)
    }

    private static func testAscii94PairAndNameSafety() throws {
        let input = Data([0, 0x23, 0xFF, 0x80, 0x01])
        let symbols = Ascii94Codec.encodeBytes(input)
        precondition(symbols == "!!!D#d\"C!\"")
        precondition(Ascii94Codec.decodeBytes(symbols) == input)

        let pairs = EnigmaValidation.parsePlugPairTokens("Aa ,X ;z", suite: .ascii)
        precondition(pairs == ["Aa", ",X", ";z"], "ascii plugs: \(pairs)")
        let classic = EnigmaValidation.parsePlugPairTokens("Aa ,X ;z", suite: .classic)
        precondition(classic == ["AA", "X", "Z"], "classic plugs: \(classic)")

        let name = EnigmaFileCodec.suggestedArchiveFilename(encryptedAsciiSymbols: "z+tGgkurvOo<b[pZA4EuWtW3VU-6?z")
        precondition(name == "z+tGgkurvOo_b[pZA4EuWtW3VU-6_z.enigma", name)
        for ch: Character in ["\\", "/", ":", "*", "?", "\"", "<", ">", "|"] {
            precondition(!name.contains(ch), "unsafe \(ch) in \(name)")
        }
        precondition(
            EnigmaFileCodec.suggestedArchiveFilename(encryptedAsciiSymbols: "COM1") == "_COM1.enigma")
        precondition(
            EnigmaFileCodec.suggestedArchiveFilename(encryptedAsciiSymbols: "com1") == "_com1.enigma")
        precondition(
            EnigmaFileCodec.suggestedArchiveFilename(encryptedAsciiSymbols: "LPT9") == "_LPT9.enigma")
        precondition(
            EnigmaFileCodec.suggestedArchiveFilename(encryptedAsciiSymbols: "NOTES") == "NOTES.enigma")
    }

    private static func testAscii94Dense94Vector() throws {
        let input = Data((0..<17).map { UInt8($0) })
        let symbols = EnigmaStreamCodec.dense94Encode(input)
        precondition(symbols == "!!%(T~Q+G6E{j.o;Y:Zg!")
        let restored = EnigmaStreamCodec.dense94Decode(symbols, storedLength: 17)
        precondition(restored == input)
    }

    private static func testV16ArchiveRoundTrip() throws {
        let payload = Data((0..<1024).map { UInt8($0 & 0xFF) })
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "ascii94-fixture.bin",
            configuration: .ascii94MaximumSecurity
        )
        let text = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(text.hasPrefix("ENIGMAVAULT v16\n"))
        precondition(text.contains("\"cipherSuite\":\"ascii\""))
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload == payload)
        precondition(decrypted.filename == "ascii94-fixture.bin")
        precondition(decrypted.configuration.isAscii)
    }

    private static func testAscii94V17FolderRoundTrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-a94-v17-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let root = tempDir.appendingPathComponent("fixture")
        try fm.createDirectory(at: root.appendingPathComponent("docs"), withIntermediateDirectories: true)
        try fm.createDirectory(at: root.appendingPathComponent("data"), withIntermediateDirectories: true)
        fm.createFile(atPath: root.appendingPathComponent("readme.txt").path, contents: Data())
        try Data((0..<64).map { UInt8($0 & 0xFF) }).write(to: root.appendingPathComponent("docs/notes.txt"))
        try Data((0..<1024).map { UInt8($0 & 0xFF) }).write(to: root.appendingPathComponent("data/blob.bin"))

        let container = try EnigmaContainerCodec.createContainer(
            fromDirectory: root, baseConfiguration: .ascii94MaximumSecurity)
        let header = String(data: container.prefix(32), encoding: .utf8) ?? ""
        precondition(header.hasPrefix("ENIGMAVAULT v17\n"))
        precondition(String(data: container, encoding: .utf8)?.contains("\"cipherSuite\":\"ascii\"") == true)

        let extractDir = tempDir.appendingPathComponent("out")
        let written = try EnigmaContainerCodec.extractContainer(container, toDirectory: extractDir)
        precondition(written.count == 3)
        precondition(Set(written) == Set(["readme.txt", "docs/notes.txt", "data/blob.bin"]))
    }

    private static func testAscii94V18StreamingRoundTrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-a94-v18-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let input = tempDir.appendingPathComponent("payload.bin")
        let payload = Data((0..<(64 * 1024)).map { UInt8(($0 * 7) & 0xFF) })
        try payload.write(to: input)
        let archive = tempDir.appendingPathComponent("out.enigma")
        _ = try EnigmaStreamContainerCodec.encryptSingleFile(
            fromFile: input, originalFilename: "payload.bin",
            configuration: .ascii94MaximumSecurity, to: archive)
        let version = try EnigmaHybridArchive.peekVersion(at: archive)
        precondition(version == EnigmaStreamContainer.asciiVersion)

        let extractDir = tempDir.appendingPathComponent("out")
        let written = try EnigmaStreamContainerCodec.extractContainer(at: archive, toDirectory: extractDir)
        precondition(written.count == 1)
        let restored = try Data(contentsOf: extractDir.appendingPathComponent(written[0]))
        precondition(restored == payload)
    }

    private static func testV10ArchiveRoundTrip() throws {
        let payload = Data((0..<1024).map { UInt8($0 & 0xFF) })
        let encrypted = try EnigmaFileCodec.encrypt(
            data: payload,
            originalFilename: "alpha36-fixture.bin",
            configuration: .alpha36MaximumSecurity
        )
        let text = String(data: encrypted.data, encoding: .utf8) ?? ""
        precondition(text.hasPrefix("ENIGMAVAULT v10\n"))
        precondition(text.contains("\"cipherSuite\":\"alpha36\""))
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload == payload)
        precondition(decrypted.filename == "alpha36-fixture.bin")
        precondition(decrypted.configuration.isAlpha36)
    }

    private static func testV10EmptyFileRoundTrip() throws {
        let encrypted = try EnigmaFileCodec.encrypt(
            data: Data(),
            originalFilename: "empty.bin",
            configuration: EnigmaConfiguration.alpha36Default(mode: .m3)
        )
        let decrypted = try EnigmaFileCodec.decrypt(data: encrypted.data)
        precondition(decrypted.payload.isEmpty)
    }

    private static func testAlpha36V11FolderRoundTrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-a36-v11-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let root = tempDir.appendingPathComponent("fixture")
        try fm.createDirectory(at: root.appendingPathComponent("docs"), withIntermediateDirectories: true)
        try fm.createDirectory(at: root.appendingPathComponent("data"), withIntermediateDirectories: true)
        fm.createFile(atPath: root.appendingPathComponent("readme.txt").path, contents: Data())
        try Data((0..<64).map { UInt8($0 & 0xFF) }).write(to: root.appendingPathComponent("docs/notes.txt"))
        try Data((0..<1024).map { UInt8($0 & 0xFF) }).write(to: root.appendingPathComponent("data/blob.bin"))

        let container = try EnigmaContainerCodec.createContainer(
            fromDirectory: root, baseConfiguration: .alpha36MaximumSecurity)
        let header = String(data: container.prefix(32), encoding: .utf8) ?? ""
        precondition(header.hasPrefix("ENIGMAVAULT v11\n"))
        precondition(String(data: container, encoding: .utf8)?.contains("\"cipherSuite\":\"alpha36\"") == true)

        let extractDir = tempDir.appendingPathComponent("out")
        let written = try EnigmaContainerCodec.extractContainer(container, toDirectory: extractDir)
        precondition(written.count == 3)
        precondition(Set(written) == Set(["readme.txt", "docs/notes.txt", "data/blob.bin"]))
        let readme = try Data(contentsOf: extractDir.appendingPathComponent("readme.txt"))
        let notes = try Data(contentsOf: extractDir.appendingPathComponent("docs/notes.txt"))
        let blob = try Data(contentsOf: extractDir.appendingPathComponent("data/blob.bin"))
        precondition(readme.isEmpty)
        precondition(notes == Data((0..<64).map { UInt8($0 & 0xFF) }))
        precondition(blob == Data((0..<1024).map { UInt8($0 & 0xFF) }))
    }

    private static func testAlpha36V12StreamingRoundTrip() throws {
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("ev-a36-v12-\(UUID().uuidString)")
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }

        let source = tempDir.appendingPathComponent("payload.bin")
        let data = Data((0..<1_048_576).map { UInt8($0 & 0xFF) })
        try data.write(to: source)
        let archive = tempDir.appendingPathComponent("stream.enigma")
        _ = try EnigmaStreamContainerCodec.encryptSingleFile(
            fromFile: source,
            originalFilename: "payload.bin",
            configuration: .alpha36MaximumSecurity,
            to: archive)
        let version = try EnigmaStreamContainerCodec.peekVersion(at: archive)
        precondition(version == EnigmaStreamContainer.alpha36Version)

        let preview = try EnigmaStreamContainerCodec.decryptSingleFilePreview(at: archive)
        precondition(preview.filename == "payload.bin")
        precondition(preview.configuration.isAlpha36)

        let restored = tempDir.appendingPathComponent("restored.bin")
        let bytes = try EnigmaStreamContainerCodec.decryptSingleFilePayload(at: archive, to: restored)
        let restoredData = try Data(contentsOf: restored)
        precondition(bytes == data.count)
        precondition(restoredData == data)
    }

    private static func testAlpha36SecureV13RoundTrip() throws {
        let payload = Data((0..<2048).map { UInt8(($0 &* 17) & 0xFF) })
        let enc = try EnigmaSecureCodec.encrypt(
            data: payload,
            originalFilename: "secret-a36.bin",
            password: "alpha36-pass",
            encryptFilename: true,
            iterations: 1000,
            cipherSuite: .alpha36)
        precondition(EnigmaSecureCodec.isSecure(enc.data))
        let version = try EnigmaSecureCodec.peekVersion(enc.data)
        precondition(version == EnigmaSecureFile.alpha36Version)
        let header = String(data: enc.data.prefix(32), encoding: .utf8) ?? ""
        precondition(header.hasPrefix("ENIGMAVAULT v13\n"))
        let dec = try EnigmaSecureCodec.decrypt(data: enc.data, password: "alpha36-pass")
        precondition(dec.payload == payload)
        precondition(dec.filename == "secret-a36.bin")
        precondition(dec.configuration.isAlpha36)
    }

    private static func testAlpha36SecureV13WrongPassword() throws {
        let enc = try EnigmaSecureCodec.encrypt(
            data: Data("classified-a36".utf8),
            originalFilename: "x.bin",
            password: "right-pass",
            encryptFilename: true,
            iterations: 1000,
            cipherSuite: .alpha36)
        var threw = false
        do { _ = try EnigmaSecureCodec.decrypt(data: enc.data, password: "wrong-pass") } catch { threw = true }
        precondition(threw, "wrong password must fail on alpha36 secure v13")
    }

    private static func testAlpha36SecureV14FolderRoundTrip() throws {
        let files: [(path: String, data: Data)] = [
            ("readme.txt", Data("Alpha-36 secure folder".utf8)),
            ("docs/notes.md", Data((0..<128).map { UInt8($0 & 0xFF) })),
            ("empty.dat", Data())
        ]
        let blob = try EnigmaSecureContainerCodec.encrypt(
            files: files, folderName: "A36Folder", password: "folder-pass",
            iterations: 1000, cipherSuite: .alpha36)
        precondition(EnigmaSecureContainerCodec.isSecureContainer(blob))
        let version = try EnigmaSecureContainerCodec.peekVersion(blob)
        precondition(version == EnigmaSecureContainer.alpha36Version)
        let header = String(data: blob.prefix(32), encoding: .utf8) ?? ""
        precondition(header.hasPrefix("ENIGMAVAULT v14\n"))
        let name = try EnigmaSecureContainerCodec.folderName(blob, password: "folder-pass")
        precondition(name == "A36Folder")
        let paths = try EnigmaSecureContainerCodec.listPaths(blob, password: "folder-pass")
        precondition(Set(paths) == Set(files.map(\.path)))
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ev-a36-v14-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let written = try EnigmaSecureContainerCodec.extractContainer(
            blob, password: "folder-pass", toDirectory: dir)
        precondition(written.count == files.count)
        for file in files {
            let extracted = try Data(contentsOf: dir.appendingPathComponent(file.path))
            precondition(extracted == file.data, "content mismatch for \(file.path)")
        }
    }

    private static func jsonNthStringValue(_ json: String, key: String, occurrence: Int) -> String {
        var searchStart = json.startIndex
        var found = 0
        while let keyRange = json.range(of: "\"\(key)\"", range: searchStart..<json.endIndex) {
            guard let colon = json.range(of: ":", range: keyRange.upperBound..<json.endIndex),
                  let open = json.range(of: "\"", range: colon.upperBound..<json.endIndex),
                  let close = json.range(of: "\"", range: open.upperBound..<json.endIndex) else { return "" }
            found += 1
            if found == occurrence {
                return String(json[open.upperBound..<close.lowerBound])
            }
            searchStart = close.upperBound
        }
        return ""
    }
}