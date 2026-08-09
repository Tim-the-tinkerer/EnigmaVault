namespace EnigmaVault.Core;

/// <summary>
/// Printable ASCII alphabet for the ASCII-94 cipher suite (0x21–0x7E, no space).
/// Case-sensitive: 'A' and 'a' are distinct symbols.
/// </summary>
public static class Ascii94Letters
{
    public const string Alphabet =
        "!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

    public const int AlphabetSize = 94;
    public const int DenseBlockBytes = 17;
    public const int DenseBlockSymbols = 21;

    public static bool IsValidSymbol(char character) =>
        character is >= (char)0x21 and <= (char)0x7E;

    public static bool IsValidField(string? value) =>
        value is not null && value.All(ch => ch == ' ' || IsValidSymbol(ch));

    public static int? CharToIndex(char character)
    {
        if (!IsValidSymbol(character))
            return null;
        return character - 0x21;
    }

    public static char IndexToChar(int index)
    {
        var normalized = ((index % AlphabetSize) + AlphabetSize) % AlphabetSize;
        return (char)(0x21 + normalized);
    }

    public static string FilteredSymbols(string text) =>
        new string(text.Where(IsValidSymbol).ToArray());
}
