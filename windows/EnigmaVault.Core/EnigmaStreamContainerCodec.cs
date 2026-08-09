using System.Text.Json;

namespace EnigmaVault.Core;

/// <summary>
/// v7 hybrid streaming container (keyless). JSON metadata + binary Enigma ciphertext region.
/// Produces files interchangeable with the Swift <c>EnigmaStreamContainerCodec</c>.
/// </summary>
public static class EnigmaStreamContainerCodec
{
    public static string SuggestedContainerFilename(string encryptedLabel) =>
        EnigmaContainerCodec.SuggestedContainerFilename(encryptedLabel);

    /// <summary>Suggested on-disk name for a keyless v7 single-file archive before streaming encode.</summary>
    public static string SuggestedArchiveFilename(string originalFilename, EnigmaConfiguration configuration)
    {
        var baseValidated = configuration.Validated();
        var sanitized = EnigmaValidation.SanitizedFilename(originalFilename);
        var config = CloneWithRandomPositions(baseValidated);
        var machine = new CipherMachine(config);
        var encoded = config.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => Ascii94Codec.EncodeBytes(Encoding.UTF8.GetBytes(sanitized)),
            EnigmaCipherSuite.Alpha36 => Alpha36Codec.EncodeBytes(Encoding.UTF8.GetBytes(sanitized)),
            _ => EncodeBytes(Encoding.UTF8.GetBytes(sanitized))
        };
        var encryptedPath = machine.ProcessMessage(encoded);
        return config.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaFileCodec.SuggestedArchiveFilenameForAsciiSymbols(
                new string(encryptedPath.Where(Ascii94Letters.IsValidSymbol).ToArray())),
            EnigmaCipherSuite.Alpha36 => EnigmaFileCodec.SuggestedArchiveFilenameForSymbols(
                new string(encryptedPath.Where(Alpha36Letters.IsValidSymbol).ToArray())),
            _ => EnigmaFileCodec.SuggestedArchiveFilename(encryptedPath)
        };
    }

    public static int PeekVersion(string path) => EnigmaHybridArchive.PeekVersion(path);

    public static EnigmaStreamContainer DecodeMetadata(string path)
    {
        var fileSize = EnigmaHybridArchive.ArchiveFileSize(path);
        EnigmaValidation.ValidateStreamArchiveFileSize(fileSize);
        var layout = EnigmaHybridArchive.ParseLayout(path);
        if (layout.Version != EnigmaStreamContainer.CurrentVersion
            && layout.Version != EnigmaStreamContainer.Alpha36Version && layout.Version != EnigmaStreamContainer.AsciiVersion)
            throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {layout.Version}.");

        EnigmaStreamContainer container;
        try
        {
            container = JsonSerializer.Deserialize<EnigmaStreamContainer>(layout.Json, EnigmaJson.ArchiveOptions)
                ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }
        catch (JsonException)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        var binaryBytes = fileSize > layout.BinaryOffset ? fileSize - layout.BinaryOffset : 0UL;
        ValidateContainerContents(container, binaryBytes);
        return container;
    }

    public static List<string> ListEncryptedPaths(string path) =>
        DecodeMetadata(path).Entries.Select(entry => entry.EncryptedPath).ToList();

    public static List<string> ListPaths(string path) =>
        DecodeMetadata(path).Entries.Select(DecodePath).ToList();

    public static string DecodeFolderName(string path) =>
        DecodeLabel(DecodeMetadata(path));

    public static (string Path, byte[] Data) DecodeEntry(
        EnigmaStreamEntry entry,
        string archivePath,
        ulong binaryBase)
    {
        var config = entry.Configuration.Validated();
        var rawPath = DecodePath(entry);
        var safePath = EnigmaContainerCodec.SanitizeRelativePath(rawPath)
            ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");

        if (entry.PayloadOriginalBytes == 0 && entry.PayloadLength == 0)
            return (safePath, []);

        var ciphertextData = EnigmaHybridArchive.ReadBinarySlice(
            archivePath, binaryBase, entry.PayloadOffset, entry.PayloadLength);
        var ciphertext = Encoding.UTF8.GetString(ciphertextData);
        var suite = config.ResolvedCipherSuite;
        var compact = new string(FilteredField(ciphertext, suite));

        var machine = new CipherMachine(config);
        var decodedSymbols = machine.ProcessMessage(compact);
        var info = new EnigmaStreamCodec.StreamInfo(
            entry.PayloadOriginalBytes,
            entry.PayloadStoredBytes,
            PayloadCodecExtensions.Resolve(entry.PayloadCodec, entry.PayloadCompressed));
        var payload = UnpackPayload(decodedSymbols, info, suite);
        return (safePath, payload);
    }

    public static void CreateContainer(
        string directory,
        EnigmaConfiguration baseConfiguration,
        string destination,
        ContainerProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var baseValidated = baseConfiguration.Validated();
        var root = Path.GetFullPath(directory);
        var (candidates, skippedPaths) = FolderContainerScan.Collect(directory);

        if (skippedPaths > 0)
            throw new EnigmaFileCodecException($"Cannot encrypt {skippedPaths} file(s) with unsupported paths.");
        if (candidates.Count == 0)
            throw new EnigmaFileCodecException("The folder contains no encryptable files.");

        EnigmaValidation.ValidateContainerEntryCount(candidates.Count);

        var seenPaths = new HashSet<string>();
        foreach (var candidate in candidates)
        {
            if (!seenPaths.Add(candidate.SafeRelativePath))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        using var writer = new EnigmaHybridArchive.Writer(destination);
        var entries = new List<EnigmaStreamEntry>(candidates.Count);

        var encodedEntries = ParallelContainerEncode.Map(candidates, onProgress, cancellation, (candidate, _) =>
            EncodeEntryFromFile(candidate.SafeRelativePath, candidate.FilePath, baseValidated, cancellation));

        foreach (var encoded in encodedEntries)
        {
            var placement = encoded.BinaryFilePath is { } filePath
                ? writer.AppendBinaryFromFile(filePath)
                : writer.AppendBinary(encoded.Binary ?? []);
            if (encoded.BinaryFilePath is { } tempPath)
                File.Delete(tempPath);
            entries.Add(new EnigmaStreamEntry
            {
                EncryptedPath = encoded.Entry.EncryptedPath,
                Configuration = encoded.Entry.Configuration,
                PayloadOriginalBytes = encoded.Entry.PayloadOriginalBytes,
                PayloadStoredBytes = encoded.Entry.PayloadStoredBytes,
                PayloadCompressed = encoded.Entry.PayloadCompressed,
                PayloadCodec = encoded.Entry.PayloadCodec,
                PayloadOffset = placement.Offset,
                PayloadLength = placement.Length
            });
        }

        var folderName = Path.GetFileName(root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        var encodedLabel = EncodeLabel(folderName, baseValidated);
        var streamVersion = ResolvedStreamVersion(baseValidated);
        var container = new EnigmaStreamContainer
        {
            Version = streamVersion,
            CreatedAt = DateTime.UtcNow,
            EncryptedLabel = encodedLabel.Encrypted,
            LabelConfiguration = encodedLabel.Configuration,
            EntryCount = entries.Count,
            Entries = entries
        };
        var json = JsonSerializer.SerializeToUtf8Bytes(container, EnigmaJson.CompactArchiveOptions);
        writer.Finish(streamVersion, json);
    }

    public static EnigmaEncryptResult EncryptSingleFile(
        string inputPath,
        string originalFilename,
        EnigmaConfiguration configuration,
        string destination,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var byteCount = checked((int)new FileInfo(inputPath).Length);
        EnigmaValidation.ValidateStreamPayloadMetadata(byteCount, byteCount);
        var baseValidated = configuration.Validated();
        var sanitized = EnigmaValidation.SanitizedFilename(originalFilename);

        using var writer = new EnigmaHybridArchive.Writer(destination);
        var encoded = EncodeFilenameEntry(sanitized, inputPath, baseValidated, byteCount, writer, onProgress, cancellation);
        var entry = new EnigmaStreamEntry
        {
            EncryptedPath = encoded.EncryptedPath,
            Configuration = encoded.Configuration,
            PayloadOriginalBytes = encoded.PayloadOriginalBytes,
            PayloadStoredBytes = encoded.PayloadStoredBytes,
            PayloadCompressed = encoded.PayloadCompressed,
            PayloadCodec = encoded.PayloadCodec,
            PayloadOffset = encoded.PayloadOffset,
            PayloadLength = encoded.PayloadLength
        };
        var streamVersion = ResolvedStreamVersion(baseValidated);
        var container = new EnigmaStreamContainer
        {
            Version = streamVersion,
            CreatedAt = DateTime.UtcNow,
            EncryptedLabel = null,
            LabelConfiguration = null,
            EntryCount = 1,
            Entries = [entry]
        };
        var json = JsonSerializer.SerializeToUtf8Bytes(container, EnigmaJson.CompactArchiveOptions);
        writer.Finish(streamVersion, json);

        string diskName;
        if (baseValidated.IsAscii)
        {
            diskName = EnigmaFileCodec.SuggestedArchiveFilenameForAsciiSymbols(
                new string(encoded.EncryptedPath.Where(Ascii94Letters.IsValidSymbol).ToArray()));
        }
        else if (baseValidated.IsAlpha36)
        {
            diskName = EnigmaFileCodec.SuggestedArchiveFilenameForSymbols(
                new string(encoded.EncryptedPath.Where(Alpha36Letters.IsValidSymbol).ToArray()));
        }
        else
        {
            diskName = EnigmaFileCodec.SuggestedArchiveFilename(
                new string(encoded.EncryptedPath.Where(char.IsLetter).ToArray()));
        }
        return new EnigmaEncryptResult
        {
            Data = [],
            EncryptedDiskFilename = diskName.Replace(".enigma", "", StringComparison.Ordinal)
        };
    }

    public static List<string> ExtractContainer(
        string archivePath,
        string directory,
        ContainerProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        var layout = EnigmaHybridArchive.ParseLayout(archivePath);
        if (layout.Version != EnigmaStreamContainer.CurrentVersion
            && layout.Version != EnigmaStreamContainer.Alpha36Version && layout.Version != EnigmaStreamContainer.AsciiVersion)
            throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {layout.Version}.");

        var container = DecodeMetadata(archivePath);
        var root = Path.GetFullPath(directory);
        Directory.CreateDirectory(root);

        var written = new List<string>();
        var failed = new List<(string Path, Exception Error)>();
        var seenPaths = new HashSet<string>();
        var total = container.Entries.Count;
        for (var index = 0; index < container.Entries.Count; index++)
        {
            OperationCancel.Check(cancellation);
            var entry = container.Entries[index];
            string relPath;
            try
            {
                relPath = DecodePath(entry);
            }
            catch (Exception ex)
            {
                failed.Add(($"entry #{index + 1}", ex));
                onProgress?.Invoke(index + 1, total, $"entry #{index + 1}");
                continue;
            }

            var safePath = EnigmaContainerCodec.SanitizeRelativePath(relPath);
            if (safePath is null)
            {
                failed.Add((relPath, new EnigmaFileCodecException("The encrypted path could not be decoded.")));
                onProgress?.Invoke(index + 1, total, relPath);
                continue;
            }
            relPath = safePath;

            if (!seenPaths.Add(relPath))
            {
                failed.Add((relPath, new EnigmaFileCodecException("This file is not a valid EnigmaVault container.")));
                onProgress?.Invoke(index + 1, total, relPath);
                continue;
            }

            var target = Path.Combine(root, relPath);
            if (!EnigmaValidation.IsExtractPathContained(target, root))
            {
                failed.Add((relPath, new EnigmaFileCodecException("This file is not a valid EnigmaVault container.")));
                onProgress?.Invoke(index + 1, total, relPath);
                continue;
            }
            if (File.Exists(target))
            {
                failed.Add((relPath, new EnigmaFileCodecException($"File already exists: {relPath}")));
                onProgress?.Invoke(index + 1, total, relPath);
                continue;
            }

            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                DecodeEntryToFile(entry, archivePath, layout.BinaryOffset, target, cancellation: cancellation);
                written.Add(relPath);
            }
            catch (Exception ex)
            {
                failed.Add((relPath, ex));
            }
            onProgress?.Invoke(index + 1, total, relPath);
        }
        return EnigmaValidation.ThrowIfPartialExtraction(written, failed);
    }

    public static (string Filename, EnigmaConfiguration Configuration) DecryptSingleFilePreview(string archivePath)
    {
        var container = DecodeMetadata(archivePath);
        if (container.EntryCount != 1 || container.Entries.Count != 1)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var entry = container.Entries[0];
        var filename = DecodePath(entry);
        return (EnigmaValidation.SanitizedFilename(filename), entry.Configuration.Validated());
    }

    public static int DecryptSingleFilePayload(
        string archivePath,
        string destination,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var layout = EnigmaHybridArchive.ParseLayout(archivePath);
        var container = DecodeMetadata(archivePath);
        if (container.EntryCount != 1 || container.Entries.Count != 1)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        return DecodeEntryToFile(container.Entries[0], archivePath, layout.BinaryOffset, destination, onProgress, cancellation);
    }

    // ---- private helpers ----

    private sealed record EncodedEntryPayload(
        string EncryptedPath,
        EnigmaConfiguration Configuration,
        int PayloadOriginalBytes,
        int PayloadStoredBytes,
        bool PayloadCompressed,
        string? PayloadCodec,
        byte[]? Binary,
        int PayloadOffset,
        int PayloadLength);

    private sealed record EncodedPathEntry(
        EnigmaStreamEntry Entry,
        byte[]? Binary,
        string? BinaryFilePath);

    private static EncodedPathEntry EncodeEntryFromFile(
        string path,
        string filePath,
        EnigmaConfiguration baseValidated,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var relPath = EnigmaContainerCodec.SanitizeRelativePath(path)
            ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");

        var config = CloneWithRandomPositions(baseValidated);
        var machine = new CipherMachine(config);
        var encodedPath = config.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => Ascii94Codec.EncodeBytes(Encoding.UTF8.GetBytes(relPath)),
            EnigmaCipherSuite.Alpha36 => Alpha36Codec.EncodeBytes(Encoding.UTF8.GetBytes(relPath)),
            _ => EncodeBytes(Encoding.UTF8.GetBytes(relPath))
        };
        var encryptedPath = machine.ProcessMessage(encodedPath);
        machine.Reset(config);

        var byteCount = checked((int)new FileInfo(filePath).Length);
        EnigmaValidation.ValidateStreamPayloadMetadata(byteCount, byteCount);
        if (EnigmaStreamCodec.ShouldStreamLetterPipeline(byteCount)
            || EnigmaStreamCodec.ShouldPackInChunks(byteCount))
        {
            var (streamInfo, cipherPath) = StreamCipherToFile(
                filePath, machine, config.ResolvedCipherSuite, cancellation: cancellation);
            var streamEntry = new EnigmaStreamEntry
            {
                EncryptedPath = encryptedPath,
                Configuration = config,
                PayloadOriginalBytes = streamInfo.OriginalBytes,
                PayloadStoredBytes = streamInfo.StoredBytes,
                PayloadCompressed = streamInfo.Compressed,
                PayloadCodec = streamInfo.Codec.ToJsonField(),
                PayloadOffset = 0,
                PayloadLength = 0
            };
            return new EncodedPathEntry(streamEntry, null, cipherPath);
        }

        var (packed, info) = config.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaStreamCodec.PackAscii94File(filePath),
            EnigmaCipherSuite.Alpha36 => EnigmaStreamCodec.PackAlpha36File(filePath),
            _ => EnigmaStreamCodec.PackFile(filePath)
        };
        var ciphertext = byteCount == 0 ? "" : machine.ProcessMessageInChunks(packed);
        var binary = Encoding.UTF8.GetBytes(ciphertext);

        var placeholder = new EnigmaStreamEntry
        {
            EncryptedPath = encryptedPath,
            Configuration = config,
            PayloadOriginalBytes = info.OriginalBytes,
            PayloadStoredBytes = info.StoredBytes,
            PayloadCompressed = info.Compressed,
            PayloadCodec = info.Codec.ToJsonField(),
            PayloadOffset = 0,
            PayloadLength = binary.Length
        };
        return new EncodedPathEntry(placeholder, binary, null);
    }

    private static EncodedEntryPayload EncodeFilenameEntry(
        string filename,
        string filePath,
        EnigmaConfiguration baseValidated,
        int byteCount,
        EnigmaHybridArchive.Writer? writer = null,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var config = CloneWithRandomPositions(baseValidated);
        var machine = new CipherMachine(config);
        var encodedPath = config.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => Ascii94Codec.EncodeBytes(Encoding.UTF8.GetBytes(filename)),
            EnigmaCipherSuite.Alpha36 => Alpha36Codec.EncodeBytes(Encoding.UTF8.GetBytes(filename)),
            _ => EncodeBytes(Encoding.UTF8.GetBytes(filename))
        };
        var encryptedPath = machine.ProcessMessage(encodedPath);
        machine.Reset(config);

        if (EnigmaStreamCodec.ShouldStreamLetterPipeline(byteCount) && writer is not null)
        {
            var (streamInfo, placement) = StreamEncodePayload(
                filePath, machine, config.ResolvedCipherSuite, writer, onProgress, cancellation);
            return new EncodedEntryPayload(
                encryptedPath,
                config,
                streamInfo.OriginalBytes,
                streamInfo.StoredBytes,
                streamInfo.Compressed,
                streamInfo.Codec.ToJsonField(),
                null,
                placement.Offset,
                placement.Length);
        }

        var (packed, info) = config.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaStreamCodec.PackAscii94File(filePath),
            EnigmaCipherSuite.Alpha36 => EnigmaStreamCodec.PackAlpha36File(filePath),
            _ => EnigmaStreamCodec.PackFile(filePath)
        };
        var ciphertext = byteCount == 0 ? "" : machine.ProcessMessageInChunks(packed);
        var binary = Encoding.UTF8.GetBytes(ciphertext);
        var payloadOffset = 0;
        var payloadLength = binary.Length;
        if (writer is not null)
        {
            var placement = writer.AppendBinary(binary);
            payloadOffset = placement.Offset;
            payloadLength = placement.Length;
        }

        return new EncodedEntryPayload(
            encryptedPath,
            config,
            info.OriginalBytes,
            info.StoredBytes,
            info.Compressed,
            info.Codec.ToJsonField(),
            writer is null ? binary : null,
            payloadOffset,
            payloadLength);
    }

    private static (EnigmaStreamCodec.StreamInfo Info, (int Offset, int Length) Placement) StreamEncodePayload(
        string filePath,
        CipherMachine machine,
        EnigmaCipherSuite suite,
        EnigmaHybridArchive.Writer writer,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        var (info, cipherPath) = StreamCipherToFile(filePath, machine, suite, onProgress, cancellation);
        try
        {
            return (info, writer.AppendBinaryFromFile(cipherPath));
        }
        finally
        {
            File.Delete(cipherPath);
        }
    }

    private static (EnigmaStreamCodec.StreamInfo Info, string CipherPath) StreamCipherToFile(
        string filePath,
        CipherMachine machine,
        EnigmaCipherSuite suite,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        var symbolsPath = Path.Combine(Path.GetTempPath(), $"ev-symbols-{Guid.NewGuid():N}");
        var cipherPath = Path.Combine(Path.GetTempPath(), $"ev-cipher-{Guid.NewGuid():N}");
        try
        {
            var storedBytes = checked((int)new FileInfo(filePath).Length);
            var totalWork = Math.Max(storedBytes, 1) * 2L;
            var tracker = new ByteProgressTracker();
            EnigmaStreamCodec.StreamInfo info = suite switch
            {
                EnigmaCipherSuite.Ascii => EnigmaStreamCodec.PackAscii94FileToSymbolFile(
                    filePath,
                    symbolsPath,
                    onProgress: (done, total) =>
                    {
                        var mapped = total > 0 ? done * storedBytes / total : 0;
                        ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                    },
                    cancellation: cancellation),
                EnigmaCipherSuite.Alpha36 => EnigmaStreamCodec.PackAlpha36FileToSymbolFile(
                    filePath,
                    symbolsPath,
                    onProgress: (done, total) =>
                    {
                        var mapped = total > 0 ? done * storedBytes / total : 0;
                        ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                    },
                    cancellation: cancellation),
                _ => EnigmaStreamCodec.PackFileToLetterFile(
                    filePath,
                    symbolsPath,
                    onProgress: (done, total) =>
                    {
                        var mapped = total > 0 ? done * storedBytes / total : 0;
                        ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                    },
                    cancellation: cancellation)
            };
            using (var output = File.Create(cipherPath))
            {
                if (info.OriginalBytes > 0)
                {
                    machine.ProcessMessageFromSymbolFile(
                        symbolsPath,
                        output,
                        onProgress: (done, total) =>
                        {
                            var mapped = storedBytes + (total > 0 ? done * storedBytes / total : 0);
                            ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                        },
                        cancellation: cancellation);
                }
            }
            ByteProgress.Report(totalWork, totalWork, onProgress, tracker);
            return (info, cipherPath);
        }
        finally
        {
            if (File.Exists(symbolsPath))
                File.Delete(symbolsPath);
        }
    }

    private static int DecodeEntryToFile(
        EnigmaStreamEntry entry,
        string archivePath,
        ulong binaryBase,
        string destination,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        if (entry.PayloadOriginalBytes == 0 && entry.PayloadLength == 0)
        {
            AtomicFile.WriteAllBytes(destination, []);
            onProgress?.Invoke(1, 1);
            return 0;
        }

        if (EnigmaStreamCodec.ShouldStreamLetterPipeline(entry.PayloadOriginalBytes))
        {
            var cipherPath = Path.Combine(Path.GetTempPath(), $"ev-cipher-{Guid.NewGuid():N}");
            var lettersPath = Path.Combine(Path.GetTempPath(), $"ev-letters-{Guid.NewGuid():N}");
            try
            {
                var cipherLen = Math.Max(entry.PayloadLength, 1L);
                var storedBytes = Math.Max(entry.PayloadStoredBytes, 1L);
                var totalWork = cipherLen + storedBytes;
                var tracker = new ByteProgressTracker();

                EnigmaHybridArchive.CopyBinarySliceToFile(
                    archivePath,
                    binaryBase,
                    entry.PayloadOffset,
                    entry.PayloadLength,
                    cipherPath,
                    onProgress: (done, total) =>
                    {
                        var mapped = total > 0 ? done * cipherLen / total : 0;
                        ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                    },
                    cancellation: cancellation);

                var config = entry.Configuration.Validated();
                var suite = config.ResolvedCipherSuite;
                var machine = new CipherMachine(config);
                using (var output = File.Create(lettersPath))
                {
                    machine.ProcessMessageFromSymbolFile(
                        cipherPath,
                        output,
                        onProgress: (done, total) =>
                        {
                            var mapped = cipherLen + (total > 0 ? done * storedBytes / total : 0);
                            ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                        },
                        cancellation: cancellation);
                }

                var info = new EnigmaStreamCodec.StreamInfo(
                    entry.PayloadOriginalBytes,
                    entry.PayloadStoredBytes,
                    PayloadCodecExtensions.Resolve(entry.PayloadCodec, entry.PayloadCompressed));
                switch (suite)
                {
                    case EnigmaCipherSuite.Ascii:
                        EnigmaStreamCodec.UnpackAscii94FromSymbolFile(
                            lettersPath,
                            info,
                            destination,
                            onProgress: (done, total) =>
                            {
                                var mapped = cipherLen + (total > 0 ? done * storedBytes / total : 0);
                                ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                            },
                            cancellation: cancellation);
                        break;
                    case EnigmaCipherSuite.Alpha36:
                        EnigmaStreamCodec.UnpackFromSymbolFile(
                            lettersPath,
                            info,
                            destination,
                            onProgress: (done, total) =>
                            {
                                var mapped = cipherLen + (total > 0 ? done * storedBytes / total : 0);
                                ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                            },
                            cancellation: cancellation);
                        break;
                    default:
                        EnigmaStreamCodec.UnpackFromLetterFile(
                            lettersPath,
                            info,
                            destination,
                            onProgress: (done, total) =>
                            {
                                var mapped = cipherLen + (total > 0 ? done * storedBytes / total : 0);
                                ByteProgress.Report(mapped, totalWork, onProgress, tracker);
                            },
                            cancellation: cancellation);
                        break;
                }
                ByteProgress.Report(totalWork, totalWork, onProgress, tracker);
                return entry.PayloadOriginalBytes;
            }
            finally
            {
                if (File.Exists(cipherPath))
                    File.Delete(cipherPath);
                if (File.Exists(lettersPath))
                    File.Delete(lettersPath);
            }
        }

        var (_, bytes) = DecodeEntry(entry, archivePath, binaryBase);
        AtomicFile.WriteAllBytes(destination, bytes);
        onProgress?.Invoke(bytes.Length, Math.Max(bytes.Length, 1));
        return bytes.Length;
    }

    private static bool IsAlpha36StreamContainer(int version) =>
        version == EnigmaStreamContainer.Alpha36Version;

    private static bool IsAsciiStreamContainer(int version) =>
        version == EnigmaStreamContainer.AsciiVersion;

    private static int ResolvedStreamVersion(EnigmaConfiguration configuration) =>
        configuration.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaStreamContainer.AsciiVersion,
            EnigmaCipherSuite.Alpha36 => EnigmaStreamContainer.Alpha36Version,
            _ => EnigmaStreamContainer.CurrentVersion
        };

    private static char[] FilteredField(string value, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => value.Where(Ascii94Letters.IsValidSymbol).ToArray(),
            EnigmaCipherSuite.Alpha36 => value.Where(Alpha36Letters.IsValidSymbol).ToArray(),
            _ => value.Where(char.IsLetter).ToArray()
        };

    private static bool IsValidSymbolField(string value, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaValidation.IsValidAscii94Field(value),
            EnigmaCipherSuite.Alpha36 => EnigmaValidation.IsValidAlpha36Field(value),
            _ => EnigmaValidation.IsValidLetterField(value)
        };

    private static byte[]? DecodePairBytes(string symbols, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => Ascii94Codec.DecodeBytes(symbols),
            EnigmaCipherSuite.Alpha36 => Alpha36Codec.DecodeBytes(symbols),
            _ => DecodeLetters(symbols)
        };

    private static byte[] UnpackPayload(string symbols, EnigmaStreamCodec.StreamInfo info, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaStreamCodec.UnpackAscii94(symbols, info),
            EnigmaCipherSuite.Alpha36 => EnigmaStreamCodec.UnpackAlpha36(symbols, info),
            _ => EnigmaStreamCodec.Unpack(symbols, info)
        };

    private static EnigmaConfiguration CloneWithRandomPositions(EnigmaConfiguration baseValidated) =>
        new EnigmaConfiguration
        {
            CipherSuite = baseValidated.CipherSuite,
            Mode = baseValidated.Mode,
            RotorNames = new List<string>(baseValidated.RotorNames),
            Reflector = baseValidated.Reflector,
            Rings = baseValidated.Rings,
            Positions = RandomPositions(baseValidated.RotorNames.Count, baseValidated.ResolvedCipherSuite),
            PlugPairs = new List<string>(baseValidated.PlugPairs)
        }.Validated();

    private static void ValidateContainerContents(EnigmaStreamContainer container, ulong binarySectionBytes)
    {
        var suite = IsAsciiStreamContainer(container.Version) ? EnigmaCipherSuite.Ascii
            : IsAlpha36StreamContainer(container.Version) ? EnigmaCipherSuite.Alpha36
            : EnigmaCipherSuite.Classic;
        var alpha36 = suite == EnigmaCipherSuite.Alpha36;
        var ascii = suite == EnigmaCipherSuite.Ascii;
        if (container.Entries is null
            || (container.Version != EnigmaStreamContainer.CurrentVersion
                && container.Version != EnigmaStreamContainer.AsciiVersion && container.Version != EnigmaStreamContainer.Alpha36Version)
            || container.EntryCount != container.Entries.Count)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        EnigmaValidation.ValidateContainerEntryCount(container.EntryCount);

        if (container.EncryptedLabel is not null)
        {
            if (container.LabelConfiguration is null
                || FilteredField(container.EncryptedLabel, suite).Length == 0
                || !IsValidSymbolField(container.EncryptedLabel, suite))
            {
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            }
        }
        else if (container.LabelConfiguration is not null)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        var decodedPaths = new HashSet<string>();
        foreach (var entry in container.Entries)
        {
            if (entry.Configuration is null
                || FilteredField(entry.EncryptedPath, suite).Length == 0
                || !IsValidSymbolField(entry.EncryptedPath, suite)
                || entry.PayloadOffset < 0
                || entry.PayloadLength < 0)
            {
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            }

            if (ascii && !entry.Configuration.IsAscii)
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            if (alpha36 && !entry.Configuration.IsAlpha36)
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");

            EnigmaValidation.ValidateStreamPayloadMetadata(entry.PayloadOriginalBytes, entry.PayloadStoredBytes);
            var path = DecodePath(entry);
            var safePath = EnigmaContainerCodec.SanitizeRelativePath(path)
                ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            if (!decodedPaths.Add(safePath))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        EnigmaValidation.ValidateHybridBinaryPlacements(
            container.Entries.Select(entry => (entry.PayloadOffset, entry.PayloadLength)),
            binarySectionBytes);
    }

    private static (string Encrypted, EnigmaConfiguration Configuration) EncodeLabel(
        string folderName,
        EnigmaConfiguration baseValidated)
    {
        var config = CloneWithRandomPositions(baseValidated);
        var sanitized = EnigmaValidation.SanitizedFilename(folderName);
        var machine = new CipherMachine(config);
        var encoded = config.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => Ascii94Codec.EncodeBytes(Encoding.UTF8.GetBytes(sanitized)),
            EnigmaCipherSuite.Alpha36 => Alpha36Codec.EncodeBytes(Encoding.UTF8.GetBytes(sanitized)),
            _ => EncodeBytes(Encoding.UTF8.GetBytes(sanitized))
        };
        var encrypted = machine.ProcessMessage(encoded);
        return (encrypted, config);
    }

    private static string DecodeLabel(EnigmaStreamContainer container)
    {
        if (container.EncryptedLabel is null || container.LabelConfiguration is null)
            throw new EnigmaFileCodecException("The encrypted folder name could not be decoded.");

        var config = container.LabelConfiguration.Validated();
        var suite = config.ResolvedCipherSuite;
        var compact = new string(FilteredField(container.EncryptedLabel, suite));
        if (compact.Length == 0)
            throw new EnigmaFileCodecException("The encrypted folder name could not be decoded.");

        var machine = new CipherMachine(config);
        var decoded = machine.ProcessMessage(compact);
        var bytes = DecodePairBytes(decoded, suite);
        if (bytes is null)
            throw new EnigmaFileCodecException("The encrypted folder name could not be decoded.");
        return EnigmaValidation.SanitizedFilename(EnigmaLetters.DecodeUtf8Filename(bytes)
            ?? throw new EnigmaFileCodecException("The encrypted folder name could not be decoded."));
    }

    private static string DecodePath(EnigmaStreamEntry entry)
    {
        var config = entry.Configuration.Validated();
        var suite = config.ResolvedCipherSuite;
        var compact = new string(FilteredField(entry.EncryptedPath, suite));
        if (compact.Length == 0)
            throw new EnigmaFileCodecException("The encrypted path could not be decoded.");

        var machine = new CipherMachine(config);
        var decoded = machine.ProcessMessage(compact);
        var bytes = DecodePairBytes(decoded, suite);
        if (bytes is null)
            throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
        return EnigmaLetters.DecodeUtf8Filename(bytes)
            ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
    }

    private static string RandomPositions(int count, EnigmaCipherSuite suite = EnigmaCipherSuite.Classic)
    {
        var chars = new char[count];
        for (var i = 0; i < count; i++)
        {
            chars[i] = suite switch
            {
                EnigmaCipherSuite.Ascii => Ascii94Letters.IndexToChar(Random.Shared.Next(Ascii94Letters.AlphabetSize)),
                EnigmaCipherSuite.Alpha36 => Alpha36Letters.IndexToChar(Random.Shared.Next(Alpha36Letters.AlphabetSize)),
                _ => (char)('A' + Random.Shared.Next(26))
            };
        }
        return new string(chars);
    }

    private static bool IsContained(string target, string root)
    {
        var normalizedRoot = root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return string.Equals(target, root.TrimEnd(Path.DirectorySeparatorChar), StringComparison.Ordinal)
            || target.StartsWith(normalizedRoot, StringComparison.Ordinal);
    }

    private static string EncodeBytes(byte[] data)
    {
        var letters = new char[data.Length * 2];
        for (var i = 0; i < data.Length; i++)
        {
            letters[i * 2] = EnigmaLetters.IndexToChar(data[i] / 26);
            letters[i * 2 + 1] = EnigmaLetters.IndexToChar(data[i] % 26);
        }
        return new string(letters);
    }

    private static byte[]? DecodeLetters(string letters)
    {
        var filtered = new string(letters.Where(char.IsLetter).ToArray());
        if (filtered.Length % 2 != 0)
            return null;

        var output = new byte[filtered.Length / 2];
        for (var i = 0; i < filtered.Length; i += 2)
        {
            if (!EnigmaLetters.IsAsciiLetter(filtered[i]) || !EnigmaLetters.IsAsciiLetter(filtered[i + 1]))
                return null;

            var value = EnigmaLetters.CharToIndex(filtered[i]) * 26 + EnigmaLetters.CharToIndex(filtered[i + 1]);
            if (value > 255)
                return null;
            output[i / 2] = (byte)value;
        }
        return output;
    }
}