namespace EnigmaVault.Core;

public sealed class OperationCancellation
{
    private readonly CancellationTokenSource _cts = new();

    public CancellationToken Token => _cts.Token;

    public bool IsCancellationRequested => _cts.IsCancellationRequested;

    public void Cancel() => _cts.Cancel();

    public void ThrowIfCancelled() => _cts.Token.ThrowIfCancellationRequested();
}

public static class OperationCancel
{
    public static void Check(OperationCancellation? cancellation) =>
        cancellation?.ThrowIfCancelled();
}