import Foundation

/// Queue state changes. The app drives installs and calls these to update items.
public enum QueueRunner {
    public static func nextQueued(in items: [QueueItem]) -> QueueItem? {
        items.first { $0.status == .queued }
    }

    public static func markRunning(_ item: QueueItem) -> QueueItem {
        var copy = item
        copy.status = .running
        copy.attempts += 1
        copy.updatedAt = Date()
        copy.lastError = nil
        return copy
    }

    public static func finish(_ item: QueueItem, report: InstallReport) -> QueueItem {
        var copy = item
        copy.outcome = report.outcome
        copy.usedPath = report.usedPath
        copy.logFile = report.logFile?.path
        copy.updatedAt = Date()
        switch report.outcome {
        case .success:
            copy.status = .succeeded
            copy.lastError = nil
        case .failed:
            copy.status = .failed
            copy.lastError = report.errorMessage ?? "Install failed"
        case .cancelled:
            copy.status = .cancelled
            copy.lastError = report.errorMessage ?? "Cancelled"
        }
        if let inspection = report.inspection {
            if copy.appName == nil { copy.appName = inspection.displayName }
            if copy.bundleIdentifier == nil { copy.bundleIdentifier = inspection.bundleIdentifier }
        }
        return copy
    }

    /// Failed or cancelled items go back to queued. Attempt count is kept.
    public static func retry(_ item: QueueItem) -> QueueItem {
        var copy = item
        guard copy.canRetry else { return copy }
        copy.status = .queued
        copy.lastError = nil
        copy.outcome = nil
        copy.updatedAt = Date()
        return copy
    }

    public static func cancel(_ item: QueueItem) -> QueueItem {
        var copy = item
        guard copy.status == .queued || copy.status == .failed else { return copy }
        copy.status = .cancelled
        copy.updatedAt = Date()
        return copy
    }

    public static func remove(_ item: QueueItem, from items: [QueueItem]) -> [QueueItem] {
        items.filter { $0.id != item.id }
    }
}
