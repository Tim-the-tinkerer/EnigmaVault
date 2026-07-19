namespace EnigmaVault.Core;

public static class Alpha36Letters
{
    public const string Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    public const int AlphabetSize = 36;

    public static bool IsValidSymbol(char character) =>
        character is >= '0' and <= '9' or >= 'A' and <= 'Z' or >= 'a' and <= 'z';

    public static bool IsValidField(string? value) =>
        value is not null && value.All(ch => ch == ' ' || IsValidSymbol(ch));

    public static int? CharToIndex(char character)
    {
        var upper = char.ToUpperInvariant(character);
        if (upper is >= '0' and <= '9')
            return upper - '0';
        if (upper is >= 'A' and <= 'Z')
            return 10 + (upper - 'A');
        return null;
    }

    public static char IndexToChar(int index)
    {
        var normalized = ((index % AlphabetSize) + AlphabetSize) % AlphabetSize;
        return Alphabet[normalized];
    }

    public static string FilteredSymbols(string text) =>
        new string(text.Where(IsValidSymbol).ToArray());
}