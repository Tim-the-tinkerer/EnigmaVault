namespace EnigmaVault.Core;

public sealed class EnigmaMachine
{
    private sealed class Rotor
    {
        public required int[] Forward { get; init; }
        public required int[] Reverse { get; init; }
        public required uint NotchMask { get; init; }
    }

    private static readonly Dictionary<string, (string Wiring, string Notch)> RotorData = new()
    {
        ["I"] = ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
        ["II"] = ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
        ["III"] = ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"),
        ["IV"] = ("ESOVPZJAYQUIRHXLNFTGKDCMWB", "J"),
        ["V"] = ("VZBRGITYUPSDNHLXAWMJQOFECK", "Z"),
        ["VI"] = ("JPGVOUMFYQBENHZRDKASXLICTW", "ZM"),
        ["VII"] = ("NZJHGRCXMYSWBOUFAIVLPEKQDT", "ZM"),
        ["VIII"] = ("FKQHTLXOCBJSPDZRAMEWNIUYGV", "ZM"),
        ["Beta"] = ("LEYJVCNIXWPBQMDRTAKZGFUHOS", ""),
        ["Gamma"] = ("FSOKANUERHMBTIYCWLQPZXVGJD", "")
    };

    private static readonly Dictionary<string, string> ReflectorData = new()
    {
        ["B"] = "YRUHQSLDPXNGOKMIEBFZCWVJAT",
        ["C"] = "FVPJIAOYEDRZXWGCTKUQSBNMHL",
        ["B-Thin"] = "ENKQAUYWJICOPBLMDXZVFTHRGS",
        ["C-Thin"] = "RDOBJNTKVEHMLFCWZAXGYIPSUQ"
    };

    private EnigmaMode _mode;
    private List<string> _rotorNames;
    private string _reflectorName;
    private List<Rotor> _rotors = [];
    private int[] _reflector = [];
    private int[] _rings = [];
    private int[] _positions = [];
    private int[] _plugboard = Enumerable.Range(0, 26).ToArray();

    public EnigmaMachine(EnigmaConfiguration configuration)
    {
        var config = configuration.Validated();
        _mode = config.Mode;
        _rotorNames = config.RotorNames;
        _reflectorName = config.Reflector;
        Reset(config.RotorNames, config.Reflector, config.Rings, config.Positions);
        SetPlugboard(config.PlugPairs);
    }

    public void Reset(IReadOnlyList<string> rotorNames, string reflectorKey, string rings, string positions)
    {
        _rotorNames = rotorNames.ToList();
        _rotors = rotorNames.Select(MakeRotor).ToList();

        var fallback = rotorNames.Count == 4 ? "B-Thin" : "B";
        _reflectorName = ReflectorData.ContainsKey(reflectorKey) ? reflectorKey : fallback;
        if (!ReflectorData.TryGetValue(_reflectorName, out var refData))
            throw new InvalidOperationException($"Invalid reflector after validation/fallback: {_reflectorName}");

        _reflector = refData.Select(EnigmaLetters.CharToIndex).ToArray();
        _rings = LettersToIndices(rings);
        _positions = LettersToIndices(positions);
    }

    public void SetPlugboard(IReadOnlyList<string> pairs)
    {
        EnigmaValidation.ValidatePlugPairs(pairs);
        _plugboard = Enumerable.Range(0, 26).ToArray();
        foreach (var pair in pairs)
        {
            var letters = pair.Where(EnigmaLetters.IsAsciiLetter).Select(EnigmaLetters.ToUpperAsciiLetter).ToArray();
            var a = EnigmaLetters.CharToIndex(letters[0]);
            var b = EnigmaLetters.CharToIndex(letters[1]);
            _plugboard[a] = b;
            _plugboard[b] = a;
        }
    }

    public string CurrentPositions() =>
        string.Concat(_positions.Select(EnigmaLetters.IndexToChar));

    public char EncryptLetter(char character)
    {
        if (!EnigmaLetters.IsAsciiLetter(character))
            return character;

        var scalar = EnigmaLetters.ToUpperAsciiLetter(character);
        return EnigmaLetters.IndexToChar(EncryptLetterIndex(EnigmaLetters.CharToIndex(scalar)));
    }

    public string EncryptText(string text) =>
        string.Concat(text.Select(EncryptLetter));

    public string ProcessMessage(string text)
    {
        if (string.IsNullOrEmpty(text))
            return "";

        var result = new char[text.Length];
        var count = 0;
        foreach (var ch in text)
        {
            if (!EnigmaLetters.IsAsciiLetter(ch))
                continue;
            var index = EnigmaLetters.CharToIndex(EnigmaLetters.ToUpperAsciiLetter(ch));
            result[count++] = EnigmaLetters.IndexToChar(EncryptLetterIndex(index));
        }
        return new string(result, 0, count);
    }

    /// <summary>Phase 2: encrypt long letter streams while preserving rotor state across chunks.</summary>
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
            AppendProcessedLetters(text.AsSpan(i, length), result);
        }
        return result.ToString();
    }

    /// <summary>Phase 3: stream A–Z letter bytes from disk through the machine into a ciphertext file.</summary>
    public void ProcessMessageFromLetterFile(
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
                if (!TryLetterIndex(buffer[i], out var index))
                    continue;
                writeBuf[writeLen++] = (byte)('A' + EncryptLetterIndex(index));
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

    private int EncryptLetterIndex(int signal)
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

    private void AppendProcessedLetters(ReadOnlySpan<char> text, System.Text.StringBuilder result)
    {
        foreach (var ch in text)
        {
            if (!EnigmaLetters.IsAsciiLetter(ch))
                continue;
            var index = EnigmaLetters.CharToIndex(EnigmaLetters.ToUpperAsciiLetter(ch));
            result.Append(EnigmaLetters.IndexToChar(EncryptLetterIndex(index)));
        }
    }

    private static bool TryLetterIndex(byte value, out int index)
    {
        if (value is >= (byte)'A' and <= (byte)'Z')
        {
            index = value - 'A';
            return true;
        }
        if (value is >= (byte)'a' and <= (byte)'z')
        {
            index = value - 'a';
            return true;
        }
        index = 0;
        return false;
    }

    private void Step()
    {
        var count = _rotors.Count;
        if (count == 0) return;

        var stepStart = _mode == EnigmaMode.M4 ? 1 : 0;
        var stepCount = count - stepStart;
        if (stepCount <= 0) return;

        var rightIndex = count - 1;
        var middleIndex = count - 2;
        var leftIndex = count - 3;

        var rightPosition = _positions[rightIndex];
        var middlePosition = middleIndex >= stepStart ? _positions[middleIndex] : -1;

        var stepMiddle = (_rotors[rightIndex].NotchMask & (1u << rightPosition)) != 0;
        var stepLeft = middleIndex >= stepStart
            && (_rotors[middleIndex].NotchMask & (1u << middlePosition)) != 0;

        _positions[rightIndex] = (rightPosition + 1) % 26;

        if (stepMiddle && middleIndex >= stepStart)
            _positions[middleIndex] = (middlePosition + 1) % 26;

        if (stepMiddle && stepLeft && leftIndex >= stepStart)
            _positions[leftIndex] = (_positions[leftIndex] + 1) % 26;
        else if (stepLeft && !stepMiddle && middleIndex >= stepStart && leftIndex >= stepStart)
        {
            _positions[leftIndex] = (_positions[leftIndex] + 1) % 26;
            _positions[middleIndex] = (_positions[middleIndex] + 1) % 26;
        }
    }

    private static int ApplyRotor(int value, Rotor rotor, int position, int ring, bool forward)
    {
        var offset = (position - ring + 26) % 26;
        var signal = (value + offset) % 26;
        signal = forward ? rotor.Forward[signal] : rotor.Reverse[signal];
        return (signal - offset + 26) % 26;
    }

    private static Rotor MakeRotor(string name)
    {
        if (!RotorData.TryGetValue(name, out var data))
            throw new InvalidOperationException($"Invalid rotor name after validation: {name}");

        var forward = data.Wiring.Select(EnigmaLetters.CharToIndex).ToArray();
        var reverse = new int[26];
        for (var input = 0; input < forward.Length; input++)
            reverse[forward[input]] = input;

        uint notchMask = 0;
        foreach (var ch in data.Notch)
            notchMask |= 1u << EnigmaLetters.CharToIndex(ch);
        return new Rotor { Forward = forward, Reverse = reverse, NotchMask = notchMask };
    }

    private static int[] LettersToIndices(string value) =>
        value.Select(EnigmaLetters.ToUpperAsciiLetter).Select(EnigmaLetters.CharToIndex).ToArray();
}

public static class EnigmaSelfTest
{
    public static bool Run()
    {
        try
        {
            var config = new EnigmaConfiguration
            {
                Mode = EnigmaMode.M3,
                RotorNames = ["I", "II", "III"],
                Reflector = "B",
                Rings = "AAA",
                Positions = "AAA",
                PlugPairs = []
            };
            var machine = new EnigmaMachine(config);
            return machine.ProcessMessage("AAAAA") == "BDZGO";
        }
        catch
        {
            return false;
        }
    }
}