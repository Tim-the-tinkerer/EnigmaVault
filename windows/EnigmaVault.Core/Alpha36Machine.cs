namespace EnigmaVault.Core;

public sealed class Alpha36Machine
{
    private sealed class Rotor
    {
        public required int[] Forward { get; init; }
        public required int[] Reverse { get; init; }
        public required ulong NotchMask { get; init; }
    }

    private EnigmaMode _mode;
    private List<Rotor> _rotors = [];
    private int[] _reflector = [];
    private int[] _rings = [];
    private int[] _positions = [];
    private int[] _plugboard = Enumerable.Range(0, Alpha36Letters.AlphabetSize).ToArray();

    public Alpha36Machine(EnigmaConfiguration configuration)
    {
        var config = EnigmaValidation.ValidateAlpha36(configuration);
        _mode = config.Mode;
        Reset(config.RotorNames, config.Reflector, config.Rings, config.Positions);
        SetPlugboard(config.PlugPairs);
    }

    public void Reset(IReadOnlyList<string> rotorNames, string reflectorKey, string rings, string positions)
    {
        _rotors = rotorNames.Select(MakeRotor).ToList();

        var fallback = rotorNames.Count == 4 ? "B-Thin" : "B";
        var reflectorName = Alpha36Catalog.ReflectorWirings.ContainsKey(reflectorKey) ? reflectorKey : fallback;
        if (!Alpha36Catalog.ReflectorWirings.TryGetValue(reflectorName, out var refData))
            throw new InvalidOperationException($"Invalid reflector after validation/fallback: {reflectorName}");

        _reflector = refData.Select(ch => Alpha36Letters.CharToIndex(ch)!.Value).ToArray();
        _rings = SymbolsToIndices(rings);
        _positions = SymbolsToIndices(positions);
    }

    public void SetPlugboard(IReadOnlyList<string> pairs)
    {
        EnigmaValidation.ValidateAlpha36PlugPairs(pairs);
        _plugboard = Enumerable.Range(0, Alpha36Letters.AlphabetSize).ToArray();
        foreach (var pair in pairs)
        {
            var symbols = pair.Where(Alpha36Letters.IsValidSymbol).Select(char.ToUpperInvariant).ToArray();
            var a = Alpha36Letters.CharToIndex(symbols[0])!.Value;
            var b = Alpha36Letters.CharToIndex(symbols[1])!.Value;
            _plugboard[a] = b;
            _plugboard[b] = a;
        }
    }

    public string CurrentPositions() =>
        string.Concat(_positions.Select(Alpha36Letters.IndexToChar));

    public string ProcessMessage(string text)
    {
        if (string.IsNullOrEmpty(text))
            return "";

        var result = new char[text.Length];
        var count = 0;
        foreach (var ch in text)
        {
            if (!Alpha36Letters.IsValidSymbol(ch))
                continue;
            var index = Alpha36Letters.CharToIndex(char.ToUpperInvariant(ch))!.Value;
            result[count++] = Alpha36Letters.IndexToChar(EncryptSymbolIndex(index));
        }
        return new string(result, 0, count);
    }

    public string ProcessMessageInChunks(
        string text,
        int chunkSize = 1_048_576,
        OperationCancellation? cancellation = null)
    {
        if (string.IsNullOrEmpty(text))
            return "";

        var result = new System.Text.StringBuilder(text.Length);
        for (var i = 0; i < text.Length; i += chunkSize)
        {
            OperationCancel.Check(cancellation);
            var length = Math.Min(chunkSize, text.Length - i);
            AppendProcessedSymbols(text.AsSpan(i, length), result);
        }
        return result.ToString();
    }

    /// <summary>Stream dense-36 symbol bytes from disk through the machine into a ciphertext file.</summary>
    public void ProcessMessageFromSymbolFile(
        string path,
        Stream output,
        int chunkSize = 1_048_576,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        using var input = File.OpenRead(path);
        var total = input.Length;
        var tracker = new ByteProgressTracker();
        var writeBuf = new byte[65_536];
        var writeLen = 0;
        var buffer = new byte[chunkSize];
        long processed = 0;
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            OperationCancel.Check(cancellation);
            for (var i = 0; i < read; i++)
            {
                if (!Alpha36Letters.IsValidSymbol((char)buffer[i]))
                    continue;
                var index = Alpha36Letters.CharToIndex(char.ToUpperInvariant((char)buffer[i]))!.Value;
                writeBuf[writeLen++] = (byte)Alpha36Letters.IndexToChar(EncryptSymbolIndex(index));
                if (writeLen >= writeBuf.Length)
                {
                    output.Write(writeBuf, 0, writeLen);
                    writeLen = 0;
                }
            }
            processed += read;
            ByteProgress.Report(processed, Math.Max(total, 1), onProgress, tracker);
        }
        if (writeLen > 0)
            output.Write(writeBuf, 0, writeLen);
        if (total > 0)
            ByteProgress.Report(total, total, onProgress, tracker);
    }

    private int EncryptSymbolIndex(int signal)
    {
        var value = _plugboard[signal];
        Step();
        for (var index = _rotors.Count - 1; index >= 0; index--)
            value = ApplyRotor(value, _rotors[index], _positions[index], _rings[index], forward: true);
        value = _reflector[value];
        for (var index = 0; index < _rotors.Count; index++)
            value = ApplyRotor(value, _rotors[index], _positions[index], _rings[index], forward: false);
        return _plugboard[value];
    }

    private void AppendProcessedSymbols(ReadOnlySpan<char> text, System.Text.StringBuilder result)
    {
        foreach (var ch in text)
        {
            if (!Alpha36Letters.IsValidSymbol(ch))
                continue;
            var index = Alpha36Letters.CharToIndex(char.ToUpperInvariant(ch))!.Value;
            result.Append(Alpha36Letters.IndexToChar(EncryptSymbolIndex(index)));
        }
    }

    private void Step()
    {
        var count = _rotors.Count;
        if (count == 0)
            return;

        var stepStart = _mode == EnigmaMode.M4 ? 1 : 0;
        var rightIndex = count - 1;
        var middleIndex = count - 2;
        var leftIndex = count - 3;

        var rightPosition = _positions[rightIndex];
        var middlePosition = middleIndex >= stepStart ? _positions[middleIndex] : -1;

        var stepMiddle = (_rotors[rightIndex].NotchMask & (1ul << rightPosition)) != 0;
        var stepLeft = middleIndex >= stepStart
            && (_rotors[middleIndex].NotchMask & (1ul << middlePosition)) != 0;

        _positions[rightIndex] = (rightPosition + 1) % Alpha36Letters.AlphabetSize;

        if (stepMiddle && middleIndex >= stepStart)
            _positions[middleIndex] = (middlePosition + 1) % Alpha36Letters.AlphabetSize;

        if (stepMiddle && stepLeft && leftIndex >= stepStart)
            _positions[leftIndex] = (_positions[leftIndex] + 1) % Alpha36Letters.AlphabetSize;
        else if (stepLeft && !stepMiddle && middleIndex >= stepStart && leftIndex >= stepStart)
        {
            _positions[leftIndex] = (_positions[leftIndex] + 1) % Alpha36Letters.AlphabetSize;
            _positions[middleIndex] = (_positions[middleIndex] + 1) % Alpha36Letters.AlphabetSize;
        }
    }

    private static int ApplyRotor(int value, Rotor rotor, int position, int ring, bool forward)
    {
        var modulus = Alpha36Letters.AlphabetSize;
        var offset = (position - ring + modulus) % modulus;
        var signal = (value + offset) % modulus;
        signal = forward ? rotor.Forward[signal] : rotor.Reverse[signal];
        return (signal - offset + modulus) % modulus;
    }

    private static Rotor MakeRotor(string name)
    {
        if (!Alpha36Catalog.RotorWirings.TryGetValue(name, out var wiring))
            throw new InvalidOperationException($"Invalid rotor name after validation: {name}");

        var forward = wiring.Select(ch => Alpha36Letters.CharToIndex(ch)!.Value).ToArray();
        var reverse = new int[Alpha36Letters.AlphabetSize];
        for (var input = 0; input < forward.Length; input++)
            reverse[forward[input]] = input;

        ulong notchMask = 0;
        if (Alpha36Catalog.RotorNotches.TryGetValue(name, out var notches))
        {
            foreach (var ch in notches)
            {
                if (Alpha36Letters.CharToIndex(ch) is int index)
                    notchMask |= 1ul << index;
            }
        }

        return new Rotor { Forward = forward, Reverse = reverse, NotchMask = notchMask };
    }

    private static int[] SymbolsToIndices(string value) =>
        value.Select(char.ToUpperInvariant)
            .Select(ch => Alpha36Letters.CharToIndex(ch)!.Value)
            .ToArray();
}

public static class Alpha36SelfTest
{
    public static bool Run()
    {
        try
        {
            var config = EnigmaConfiguration.Alpha36Default(EnigmaMode.M3);
            var machine = new Alpha36Machine(config);
            return machine.ProcessMessage("00000") == "AJ2CC";
        }
        catch
        {
            return false;
        }
    }
}