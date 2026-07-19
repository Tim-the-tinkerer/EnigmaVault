namespace EnigmaVault.Core;

public static class Alpha36Codec
{
    public static string EncodeBytes(byte[] data)
    {
        var symbols = new char[data.Length * 2];
        for (var index = 0; index < data.Length; index++)
        {
            var value = data[index];
            symbols[index * 2] = Alpha36Letters.IndexToChar(value / 36);
            symbols[index * 2 + 1] = Alpha36Letters.IndexToChar(value % 36);
        }
        return new string(symbols);
    }

    public static byte[]? DecodeBytes(string symbols)
    {
        var filtered = Alpha36Letters.FilteredSymbols(symbols);
        if (filtered.Length % 2 != 0)
            return null;

        var output = new byte[filtered.Length / 2];
        for (var index = 0; index < filtered.Length; index += 2)
        {
            if (Alpha36Letters.CharToIndex(filtered[index]) is not int high
                || Alpha36Letters.CharToIndex(filtered[index + 1]) is not int low)
            {
                return null;
            }

            var value = high * 36 + low;
            if (value > 255)
                return null;

            output[index / 2] = (byte)value;
        }

        return output;
    }
}