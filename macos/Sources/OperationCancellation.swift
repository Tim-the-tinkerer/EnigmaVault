import Foundation

/// Cooperative cancellation flag for long-running encrypt/decrypt work.
final class OperationCancellation {
    private let lock = NSLock()
    private var cancelled = false

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }

    func throwIfCancelled() throws {
        if isCancelled {
            throw EnigmaFileCodecError.operationCancelled
        }
    }
}

enum OperationCancel {
    static func check(_ cancellation: OperationCancellation?) throws {
        try cancellation?.throwIfCancelled()
    }
}