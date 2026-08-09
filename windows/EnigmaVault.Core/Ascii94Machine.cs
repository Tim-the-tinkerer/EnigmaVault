namespace EnigmaVault.Core;

public sealed class Ascii94Machine
{
    private sealed class Rotor
    {
        public required int[] Forward { get; init; }
        public required int[] Reverse { get; init; }
        public required HashSet<int> NotchSet { get; init; }
    }

    private EnigmaMode _mode;
    private List<Rotor> _rotors = [];
    private int[] _reflector = [];
    private int[] _rings = [];
    private int[] _positions = [];
    private int[] _plugboard = Enumerable.Range(0, Ascii94Letters.AlphabetSize).ToArray();

    public Ascii94Machine(EnigmaConfiguration configuration)
    {
        var config = EnigmaValidation.ValidateAscii94(configuration);
        _mode = config.Mode;
        Reset(config.RotorNames, config.Reflector, config.Rings, config.Positions);
        SetPlugboard(config.PlugPairs);
    }

    public void Reset(IReadOnlyList<string> rotorNames, string reflectorKey, string rings, string positions)
    {
        _rotors = rotorNames.Select(MakeRotor).ToList();

        var fallback = rotorNames.Count == 4 ? "B-Thin" : "B";
        var reflectorName = Ascii94Catalog.ReflectorWirings.ContainsKey(reflectorKey) ? reflectorKey : fallback;
        if (!Ascii94Catalog.ReflectorWirings.TryGetValue(reflectorName, out var refData))
            throw new InvalidOperationException($"Invalid reflector after validation/fallback: {reflectorName}");

        _reflector = refData.Select(ch => Ascii94Letters.CharToIndex(ch)!.Value).ToArray();
        _rings = SymbolsToIndices(rings);
        _positions = SymbolsToIndices(positions);
    }

    public void SetPlugboard(IReadOnlyList<string> pairs)
    {
        EnigmaValidation.ValidateAscii94PlugPairs(pairs);
        _plugboard = Enumerable.Range(0, Ascii94Letters.AlphabetSize).ToArray();
        foreach (var pair in pairs)
        {
            var symbols = pair.Where(Ascii94Letters.IsValidSymbol).ToArray();
            var a = Ascii94Letters.CharToIndex(symbols[0])!.Value;
            var b = Ascii94Letters.CharToIndex(symbols[1])!.Value;
            _plugboard[a] = b;
            _plugboard[b] = a;
        }
    }

    public string CurrentPositions() =>
        string.Concat(_positions.Select(Ascii94Letters.IndexToChar));

    public string ProcessMessage(string text)
    {
        if (string.IsNullOrEmpty(text))
            return "";

        var result = new char[text.Length];
        var count = 0;
        foreach (var ch in text)
        {
            if (!Ascii94Letters.IsValidSymbol(ch))
                continue;
            var index = Ascii94Letters.CharToIndex(ch)!.Value;
            result[count++] = Ascii94Letters.IndexToChar(EncryptSymbolIndex(index));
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

    /// <summary>Stream dense-94 symbol bytes from disk through the machine into a ciphertext file.</summary>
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
                var ch = (char)buffer[i];
                if (!Ascii94Letters.IsValidSymbol(ch))
                    continue;
                var index = Ascii94Letters.CharToIndex(ch)!.Value;
                writeBuf[writeLen++] = (byte)Ascii94Letters.IndexToChar(EncryptSymbolIndex(index));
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
            if (!Ascii94Letters.IsValidSymbol(ch))
                continue;
            var index = Ascii94Letters.CharToIndex(ch)!.Value;
            result.Append(Ascii94Letters.IndexToChar(EncryptSymbolIndex(index)));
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

        var stepMiddle = _rotors[rightIndex].NotchSet.Contains(rightPosition);
        var stepLeft = middleIndex >= stepStart
            && _rotors[middleIndex].NotchSet.Contains(middlePosition);

        _positions[rightIndex] = (rightPosition + 1) % Ascii94Letters.AlphabetSize;

        if (stepMiddle && middleIndex >= stepStart)
            _positions[middleIndex] = (middlePosition + 1) % Ascii94Letters.AlphabetSize;

        if (stepMiddle && stepLeft && leftIndex >= stepStart)
            _positions[leftIndex] = (_positions[leftIndex] + 1) % Ascii94Letters.AlphabetSize;
        else if (stepLeft && !stepMiddle && middleIndex >= stepStart && leftIndex >= stepStart)
        {
            _positions[leftIndex] = (_positions[leftIndex] + 1) % Ascii94Letters.AlphabetSize;
            _positions[middleIndex] = (_positions[middleIndex] + 1) % Ascii94Letters.AlphabetSize;
        }
    }

    private static int ApplyRotor(int value, Rotor rotor, int position, int ring, bool forward)
    {
        var modulus = Ascii94Letters.AlphabetSize;
        var offset = (position - ring + modulus) % modulus;
        var signal = (value + offset) % modulus;
        signal = forward ? rotor.Forward[signal] : rotor.Reverse[signal];
        return (signal - offset + modulus) % modulus;
    }

    private static Rotor MakeRotor(string name)
    {
        if (!Ascii94Catalog.RotorWirings.TryGetValue(name, out var wiring))
            throw new InvalidOperationException($"Invalid rotor name after validation: {name}");

        var forward = wiring.Select(ch => Ascii94Letters.CharToIndex(ch)!.Value).ToArray();
        var reverse = new int[Ascii94Letters.AlphabetSize];
        for (var input = 0; input < forward.Length; input++)
            reverse[forward[input]] = input;

        var notchSet = new HashSet<int>();
        if (Ascii94Catalog.RotorNotches.TryGetValue(name, out var notches))
        {
            foreach (var ch in notches)
            {
                if (Ascii94Letters.CharToIndex(ch) is int index)
                    notchSet.Add(index);
            }
        }

        return new Rotor { Forward = forward, Reverse = reverse, NotchSet = notchSet };
    }

    private static int[] SymbolsToIndices(string value) =>
        value.Select(ch => Ascii94Letters.CharToIndex(ch)!.Value).ToArray();
}

public static class Ascii94SelfTest
{
    public static bool Run()
    {
        try
        {
            var config = EnigmaConfiguration.Ascii94Default(EnigmaMode.M3);
            var machine = new Ascii94Machine(config);
            // Golden A94-M3-01
            return machine.ProcessMessage("!\"#$%") == "1~CZa";
        }
        catch
        {
            return false;
        }
    }
}
