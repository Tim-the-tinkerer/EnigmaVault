namespace EnigmaVault.Core;

internal static class EnigmaLetters
{
    public static bool IsAsciiLetter(char character) =>
        character is >= 'A' and <= 'Z' || character is >= 'a' and <= 'z';

    public static bool IsUpperAsciiLetter(char character) =>
        character is >= 'A' and <= 'Z';

    public static char ToUpperAsciiLetter(char character) =>
        char.ToUpperInvariant(character);

    public static int CharToIndex(char character)
    {
        var upper = char.ToUpperInvariant(character);
        if (upper is < 'A' or > 'Z')
            throw new ArgumentOutOfRangeException(nameof(character), "Expected an ASCII letter A–Z.");

        return upper - 'A';
    }

    public static char IndexToChar(int index) => (char)('A' + (index % 26));

    public static string? DecodeUtf8Filename(byte[] data)
    {
        try
        {
            var encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            return encoding.GetString(data);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }
}