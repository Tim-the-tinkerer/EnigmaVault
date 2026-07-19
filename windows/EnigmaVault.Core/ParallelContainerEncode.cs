namespace EnigmaVault.Core;

public static class ParallelContainerEncode
{
    public static T[] Map<T>(
        IReadOnlyList<FolderFileCandidate> candidates,
        ContainerProgressHandler? onProgress,
        OperationCancellation? cancellation,
        Func<FolderFileCandidate, int, T> work)
    {
        var total = candidates.Count;
        if (total == 0)
            return [];

        var results = new T[total];
        Exception? error = null;
        var completed = 0;

        Parallel.For(0, total, new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Max(1, Environment.ProcessorCount)
        }, (index, state) =>
        {
            if (Volatile.Read(ref error) is not null)
            {
                state.Stop();
                return;
            }

            try
            {
                OperationCancel.Check(cancellation);
                results[index] = work(candidates[index], index);
                var done = Interlocked.Increment(ref completed);
                onProgress?.Invoke(done, total, candidates[index].SafeRelativePath);
            }
            catch (Exception ex)
            {
                error = ex;
                state.Stop();
            }
        });

        if (error is not null)
            throw error;
        return results;
    }
}