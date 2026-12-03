import Foundation

protocol LogWatcherDelegate: AnyObject {
    func logWatcher(_ watcher: LogWatcher, didReceiveNewLines lines: [String])
}

final class LogWatcher {
    private var logPath: String
    var profileName = ""
    weak var delegate: LogWatcherDelegate?

    private var generation = UUID()
    private var reader: LogFileReader?
    private var observed: LogFileReader.Snapshot?
    private var source: DispatchSourceFileSystemObject?
    private var pollTimer: DispatchSourceTimer?
    private var framer: LogFileReader.Framer?
    private var cursor: UInt64 = 0
    private var pendingEOF: UInt64?
    private var drainScheduled = false
    private var retryScheduled = false
    private var isActivelySyncing = false

    private let observeFileEvents: Bool
    private let recordRead: (UInt64, Int) throws -> Void
    private let didCancelSource: (Int32) -> Void

    init(
        logPath: String, observeFileEvents: Bool = true,
        recordRead: @escaping (UInt64, Int) throws -> Void = { _, _ in },
        didCancelSource: @escaping (Int32) -> Void = { _ in }
    ) {
        self.logPath = logPath
        self.observeFileEvents = observeFileEvents
        self.recordRead = recordRead
        self.didCancelSource = didCancelSource
    }

    func updateLogPath(_ path: String) {
        logPath = path
        startWatching()
    }

    func startWatching() {
        dispatchPrecondition(condition: .onQueue(.main))
        stopWatching()

        let fileManager = FileManager.default
        if !fileManager.fileExists(atPath: logPath) {
            let directory = (logPath as NSString).deletingLastPathComponent
            try? fileManager.createDirectory(atPath: directory, withIntermediateDirectories: true,
                                             attributes: [.posixPermissions: 0o700])
            fileManager.createFile(atPath: logPath, contents: nil)
        }

        let token = generation
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.setEventHandler { [weak self] in
            guard let self, self.generation == token else { return }
            self.scheduleDrain(fromPoll: true)
        }
        pollTimer = timer
        schedulePoll()
        timer.resume()

        // Initial context still arrives synchronously, before SyncManager registers
        // this watcher. The asynchronous catch-up delivers only later complete rows.
        do {
            let opened = try openReader()
            let length = Int(min(opened.size, UInt64(LogFileReader.chunkSize)))
            if let reader, length > 0 {
                let lower = opened.size - UInt64(length)
                let bytes = try reader.read(at: lower, count: length)
                var framing = reader.makeFramer(skipsFragment: lower > 0 && bytes.first != 10)
                let lines = frame(bytes, using: &framing)
                framer = framing
                deliver(Array(lines.suffix(50)))
            }
            scheduleDrain()
        } catch {
            recover(reason: "read_error")
        }
    }

    func stopWatching() {
        dispatchPrecondition(condition: .onQueue(.main))
        generation = UUID()
        pollTimer?.cancel()
        pollTimer = nil
        closeReader()
        observed = nil
        cursor = 0
        framer = nil
        drainScheduled = false
        retryScheduled = false
    }

    func setActivelySyncing(_ active: Bool) {
        dispatchPrecondition(condition: .onQueue(.main))
        guard isActivelySyncing != active else { return }
        isActivelySyncing = active
        schedulePoll()
    }

    private func schedulePoll() {
        let interval = isActivelySyncing ? 2.5 : 5.0
        pollTimer?.schedule(deadline: .now() + interval, repeating: interval)
    }

    private func closeReader() {
        source?.cancel()
        source = nil
        reader = nil
        pendingEOF = nil
    }

    private func openReader(readReplacementBoundary: Bool = false) throws -> LogFileReader.Snapshot {
        let reader = try LogFileReader(path: logPath, recordRead: recordRead)
        let snapshot = try reader.snapshot()
        if let previous = observed, previous.device == snapshot.device && previous.inode == snapshot.inode {
            if snapshot.size < previous.size { resetFraming(reader) }
        } else {
            let skipsFragment = try readReplacementBoundary && snapshot.size > 0
                && reader.read(at: snapshot.size - 1, count: 1).first != 10
            cursor = snapshot.size
            framer = reader.makeFramer(skipsFragment: skipsFragment)
        }
        observed = snapshot
        self.reader = reader

        if observeFileEvents {
            let token = generation
            let source = DispatchSource.makeFileSystemObjectSource(
                fileDescriptor: reader.descriptor, eventMask: [.write, .extend, .rename, .delete, .revoke], queue: .main
            )
            source.setEventHandler { [weak self, weak reader] in
                guard let self, let reader, self.generation == token, self.reader === reader else { return }
                self.scheduleDrain()
            }
            let descriptor = reader.descriptor
            let cancelled = didCancelSource
            // The source retains only its own descriptor owner through cancellation.
            source.setCancelHandler { [reader] in
                withExtendedLifetime(reader) { cancelled(descriptor) }
            }
            self.source = source
            source.resume()
        }
        return snapshot
    }

    private func resetFraming(_ reader: LogFileReader) {
        cursor = 0
        framer = reader.makeFramer(skipsFragment: false)
        pendingEOF = nil
    }

    /// Resolves the current file and observes size before any read.
    private func observe() throws -> LogFileReader.Snapshot {
        guard let reader, let previous = observed else {
            return try openReader(readReplacementBoundary: true)
        }
        guard reader.stillAtPath(logPath, snapshot: previous) else {
            closeReader()
            let replacement = try openReader(readReplacementBoundary: true)
            TelemetryService.shared.recordLogWatcherRecovery(reason: "file_replaced", profileName: profileName)
            return replacement
        }
        let snapshot = try reader.snapshot()
        if snapshot.size < previous.size { resetFraming(reader) }
        observed = snapshot
        return snapshot
    }

    private func recover(reason: String) {
        closeReader()
        guard !retryScheduled else { return }
        retryScheduled = true
        TelemetryService.shared.recordLogWatcherRecovery(reason: reason, profileName: profileName)
        let token = generation
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in
            guard let self, self.generation == token else { return }
            self.retryScheduled = false
            self.scheduleDrain()
        }
    }

    private func scheduleDrain(fromPoll: Bool = false) {
        guard !drainScheduled, !retryScheduled else { return }
        drainScheduled = true
        let token = generation
        DispatchQueue.main.async { [weak self] in
            guard let self, self.generation == token else { return }
            self.drainScheduled = false
            // A synchronous abort drain may have entered recovery since scheduling this turn.
            guard !self.retryScheduled else { return }
            self.readTurn(token: token, fromPoll: fromPoll)
        }
    }

    private func readTurn(token: UUID, fromPoll: Bool) {
        do {
            let snapshot = try observe()
            if fromPoll && pendingEOF == nil && cursor < snapshot.size {
                TelemetryService.shared.recordLogWatcherRecovery(
                    reason: "missed_bytes", profileName: profileName, missedBytes: snapshot.size - cursor
                )
            }
            let end = pendingEOF ?? snapshot.size
            pendingEOF = end
            try readBatch(to: end)
            guard generation == token else { return }
            if cursor >= end { pendingEOF = nil }
            if cursor < snapshot.size { scheduleDrain() }
        } catch {
            recover(reason: fromPoll ? "polling_error" : "read_error")
        }
    }

    /// Drain a fixed EOF synchronously while SyncManager's abort suppression still applies.
    /// Any scheduled ordinary continuation retains its ownership and observes the new cursor.
    func readPendingLines() {
        dispatchPrecondition(condition: .onQueue(.main))
        guard pollTimer != nil else { return }
        let token = generation
        do {
            let end = try observe().size
            while generation == token && cursor < end {
                try readBatch(to: end)
            }
            if generation == token { pendingEOF = nil }
        } catch {
            recover(reason: "read_error")
        }
    }

    private func readBatch(to end: UInt64) throws {
        guard cursor < end, let reader, var framing = framer else { return }
        let count = Int(min(end - cursor, UInt64(LogFileReader.chunkSize)))
        let bytes = try reader.read(at: cursor, count: count)
        cursor += UInt64(count)
        framer = nil
        let lines = frame(bytes, using: &framing)
        framer = framing
        deliver(lines)
    }

    private func frame(_ data: Data, using framing: inout LogFileReader.Framer) -> [String] {
        var lines: [String] = []
        framing.consume(data) { line in
            let withoutCR = line.last == "\r" ? String(line.dropLast()) : line
            let trimmed = withoutCR.trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty { lines.append(trimmed) }
        }
        return lines
    }

    private func deliver(_ lines: [String]) {
        if !lines.isEmpty { delegate?.logWatcher(self, didReceiveNewLines: lines) }
    }

    #if DEBUG
    var readOffset: UInt64 { cursor }
    #endif

    deinit {
        pollTimer?.cancel()
        source?.cancel()
    }
}
