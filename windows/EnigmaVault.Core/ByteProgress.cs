namespace EnigmaVault.Core;

public delegate void ByteProgressHandler(long completed, long total);

public sealed class ByteProgressTracker
{
    private long _lastReported = -1;

    public void Report(long completed, long total, ByteProgressHandler? handler)
    {
        if (handler is null || total <= 0)
            return;

        var clamped = Math.Clamp(completed, 0, total);
        var pct = clamped * 100 / total;
        var lastPct = _lastReported < 0 ? -1 : _lastReported * 100 / total;
        if (pct == lastPct && clamped < total)
            return;

        _lastReported = clamped;
        handler(clamped, total);
    }
}

public static class ByteProgress
{
    public static void Report(long completed, long total, ByteProgressHandler? handler, ByteProgressTracker tracker) =>
        tracker.Report(completed, total, handler);
}