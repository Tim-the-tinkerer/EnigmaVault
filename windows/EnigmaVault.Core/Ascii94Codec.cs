namespace EnigmaVault.Core;

public static class Ascii94Codec
{
    public static string EncodeBytes(byte[] data)
    {
        var symbols = new char[data.Length * 2];
        var n = Ascii94Letters.AlphabetSize;
        var i = 0;
        foreach (var b in data)
        {
            symbols[i++] = Ascii94Letters.IndexToChar(b / n);
            symbols[i++] = Ascii94Letters.IndexToChar(b % n);
        }
        return new string(symbols);
    }

    public static byte[]? DecodeBytes(string symbols)
    {
        var filtered = Ascii94Letters.FilteredSymbols(symbols);
        if (filtered.Length % 2 != 0)
            return null;

        var output = new byte[filtered.Length / 2];
        var n = Ascii94Letters.AlphabetSize;
        var o = 0;
        for (var i = 0; i < filtered.Length; i += 2)
        {
            if (Ascii94Letters.CharToIndex(filtered[i]) is not int high
                || Ascii94Letters.CharToIndex(filtered[i + 1]) is not int low)
                return null;
            var value = high * n + low;
            if (value > 255)
                return null;
            output[o++] = (byte)value;
        }
        return output;
    }
}
