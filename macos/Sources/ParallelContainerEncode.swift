import Foundation

enum ParallelContainerEncode {
    static func map<T>(
        candidates: [FolderFileCandidate],
        onProgress: ContainerProgressHandler?,
        cancellation: OperationCancellation? = nil,
        work: (FolderFileCandidate, Int) throws -> T
    ) throws -> [T] {
        let total = candidates.count
        guard total > 0 else { return [] }

        var results = [T?](repeating: nil, count: total)
        var firstError: Error?
        let lock = NSLock()
        var completed = 0

        DispatchQueue.concurrentPerform(iterations: total) { index in
            lock.lock()
            if firstError != nil {
                lock.unlock()
                return
            }
            lock.unlock()

            do {
                try OperationCancel.check(cancellation)
                let value = try work(candidates[index], index)
                lock.lock()
                if firstError == nil {
                    results[index] = value
                    completed += 1
                    onProgress?(completed, total, candidates[index].safeRelativePath)
                }
                lock.unlock()
            } catch {
                lock.lock()
                if firstError == nil { firstError = error }
                lock.unlock()
            }
        }

        if let firstError { throw firstError }
        return results.map { $0! }
    }
}