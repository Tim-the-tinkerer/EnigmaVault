namespace EnigmaVault.Core;

public sealed class CipherMachine
{
    private readonly EnigmaMachine? _classic;
    private readonly Alpha36Machine? _alpha36;
    private readonly Ascii94Machine? _ascii;

    public CipherMachine(EnigmaConfiguration configuration)
    {
        var validated = configuration.Validated();
        switch (validated.ResolvedCipherSuite)
        {
            case EnigmaCipherSuite.Classic:
                _classic = new EnigmaMachine(validated);
                break;
            case EnigmaCipherSuite.Alpha36:
                _alpha36 = new Alpha36Machine(validated);
                break;
            case EnigmaCipherSuite.Ascii:
                _ascii = new Ascii94Machine(validated);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(configuration));
        }
    }

    public string ProcessMessage(string text) =>
        _classic?.ProcessMessage(text)
        ?? _alpha36?.ProcessMessage(text)
        ?? _ascii!.ProcessMessage(text);

    public string ProcessMessageInChunks(
        string text,
        int chunkSize = 1_048_576,
        OperationCancellation? cancellation = null) =>
        _classic?.ProcessMessageInChunks(text, chunkSize, cancellation)
        ?? _alpha36?.ProcessMessageInChunks(text, chunkSize, cancellation)
        ?? _ascii!.ProcessMessageInChunks(text, chunkSize, cancellation);

    public void ProcessMessageFromSymbolFile(
        string path,
        Stream output,
        int chunkSize = 1_048_576,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        if (_classic is not null)
        {
            _classic.ProcessMessageFromLetterFile(
                path, output, chunkSize, onProgress, cancellation);
            return;
        }

        if (_alpha36 is not null)
        {
            _alpha36.ProcessMessageFromSymbolFile(
                path, output, chunkSize, onProgress, cancellation);
            return;
        }

        _ascii!.ProcessMessageFromSymbolFile(
            path, output, chunkSize, onProgress, cancellation);
    }

    public void Reset(EnigmaConfiguration configuration)
    {
        if (_classic is not null)
        {
            _classic.Reset(
                configuration.RotorNames,
                configuration.Reflector,
                configuration.Rings,
                configuration.Positions);
            return;
        }

        if (_alpha36 is not null)
        {
            _alpha36.Reset(
                configuration.RotorNames,
                configuration.Reflector,
                configuration.Rings,
                configuration.Positions);
            return;
        }

        _ascii!.Reset(
            configuration.RotorNames,
            configuration.Reflector,
            configuration.Rings,
            configuration.Positions);
    }
}