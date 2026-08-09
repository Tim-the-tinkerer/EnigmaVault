using System.Text.Json;
using System.Text.Json.Serialization;

namespace EnigmaVault.Core;

internal static class EnigmaJson
{
    public static readonly JsonSerializerOptions ArchiveOptions = CreateArchiveOptions();
    public static readonly JsonSerializerOptions CompactArchiveOptions = CreateArchiveOptions(compact: true);

    private static JsonSerializerOptions CreateArchiveOptions(bool compact = false)
    {
        var options = new JsonSerializerOptions
        {
            WriteIndented = !compact,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        options.Converters.Add(new EnigmaCipherSuiteJsonConverter());
        options.Converters.Add(new EnigmaModeJsonConverter());
        options.Converters.Add(new JsonDateTimeConverter());
        return options;
    }
}

internal sealed class EnigmaCipherSuiteJsonConverter : JsonConverter<EnigmaCipherSuite?>
{
    public override EnigmaCipherSuite? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType == JsonTokenType.Null)
            return null;

        var value = reader.GetString();
        return value switch
        {
            "classic" => EnigmaCipherSuite.Classic,
            "alpha36" => EnigmaCipherSuite.Alpha36,
            "ascii" => EnigmaCipherSuite.Ascii,
            _ => throw new JsonException($"Unknown cipher suite: {value}")
        };
    }

    public override void Write(Utf8JsonWriter writer, EnigmaCipherSuite? value, JsonSerializerOptions options)
    {
        if (value is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStringValue(value switch
        {
            EnigmaCipherSuite.Alpha36 => "alpha36",
            EnigmaCipherSuite.Ascii => "ascii",
            _ => "classic"
        });
    }
}

internal sealed class EnigmaModeJsonConverter : JsonConverter<EnigmaMode>
{
    public override EnigmaMode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        return value switch
        {
            "m3" => EnigmaMode.M3,
            "m4" => EnigmaMode.M4,
            _ => throw new JsonException($"Unknown Enigma mode: {value}")
        };
    }

    public override void Write(Utf8JsonWriter writer, EnigmaMode value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value == EnigmaMode.M3 ? "m3" : "m4");
    }
}

/// <summary>
/// Reads and writes ISO-8601 UTC timestamps compatible with the macOS Swift encoder.
/// </summary>
internal sealed class JsonDateTimeConverter : JsonConverter<DateTime>
{
    public override DateTime Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        if (string.IsNullOrEmpty(value))
            throw new JsonException("Missing createdAt timestamp.");

        if (DateTime.TryParse(value, null, System.Globalization.DateTimeStyles.RoundtripKind, out var parsed))
            return parsed.ToUniversalTime();

        throw new JsonException($"Invalid createdAt timestamp: {value}");
    }

    public override void Write(Utf8JsonWriter writer, DateTime value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"));
    }
}