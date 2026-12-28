import Foundation
@testable import ProxyMirrorCore

@MainActor
func checkProcessAttribution(_ test: CoreAssertions) {
    // 1. runLSOF() passes -b, -w, and a bounded future deadline, and falls back safely on nil.
    let captureLock = NSLock()
    var capturedArgs: [String] = []
    var capturedDeadline: DispatchTime?
    let beforeCall = DispatchTime.now()
    let timeoutAttribution = ProcessAttribution(lsofRunner: { args, deadline in
        captureLock.lock()
        capturedArgs = args
        capturedDeadline = deadline
        captureLock.unlock()
        return nil
    })
    let fallbackResult = timeoutAttribution.runLSOF()
    let afterCall = DispatchTime.now()

    captureLock.lock()
    let observedArgs = capturedArgs
    let observedDeadline = capturedDeadline
    captureLock.unlock()

    test.expect(observedArgs.contains("-b") && observedArgs.contains("-w"),
                "runLSOF passes -b and -w to avoid kernel-blocking lsof calls")
    test.equal(observedArgs, ProcessAttribution.lsofSnapshotArguments,
               "runLSOF uses the configured non-blocking lsof snapshot arguments")
    if let deadline = observedDeadline {
        test.expect(deadline > beforeCall && deadline <= afterCall + .seconds(3),
                    "runLSOF passes a bounded future deadline")
    } else {
        test.expect(false, "runLSOF must pass a non-nil bounded deadline")
    }
    test.expect(fallbackResult.isEmpty, "runLSOF falls back to an empty map when lsof times out or fails")

    // 2. runLSOF() parses valid lsof output for connections targeting the proxy listen port.
    let listenPort = AppSettings.shared.port
    let sampleLine = "Safari   1234 user  22u  IPv4 0x1234  0t0  TCP 127.0.0.1:54321->127.0.0.1:\(listenPort) (ESTABLISHED)\n"
    let parseAttribution = ProcessAttribution(lsofRunner: { _, _ in Data(sampleLine.utf8) })
    let parsed = parseAttribution.runLSOF()
    test.equal(parsed[54321]?.pid, 1234, "runLSOF parses client PID from valid lsof output")
    test.equal(parsed[54321]?.name, "Safari", "runLSOF parses client process name from valid lsof output")

    // 3. Pending lookup cap rejects overflow lookups immediately with nil without unbounded growth.
    let capStarted = DispatchSemaphore(value: 0)
    let capRelease = DispatchSemaphore(value: 0)
    let capLock = NSLock()
    var capSnapshotCalls = 0
    let capOwner = ProcessAppInfo(pid: -2, name: "CapFixture", bundleID: nil, bundleURL: nil)
    let capped = ProcessAttribution(snapshot: {
        capLock.lock()
        capSnapshotCalls += 1
        let isFirst = capSnapshotCalls == 1
        capLock.unlock()
        if isFirst {
            capStarted.signal()
            _ = capRelease.wait(timeout: .now() + .seconds(2))
        }
        return [20000: capOwner]
    }, pendingTimeout: .seconds(5))

    var firstResult: ProcessAppInfo?
    var firstCompleted = false
    capped.attribute(peerPort: 20000) { info in
        firstResult = info
        firstCompleted = true
    }
    let capSnapshotRunning = capStarted.wait(timeout: .now() + .seconds(2)) == .success
    test.expect(capSnapshotRunning, "Snapshot starts while testing pending queue cap")

    var queuedCompleted = 0
    for offset in 1..<ProcessAttribution.maxPendingLookups {
        capped.attribute(peerPort: UInt16(20000 + offset)) { _ in
            queuedCompleted += 1
        }
    }
    var overflowCompleted = false
    var overflowInfo: ProcessAppInfo? = capOwner
    capped.attribute(peerPort: UInt16(20000 + ProcessAttribution.maxPendingLookups)) { info in
        overflowCompleted = true
        overflowInfo = info
    }
    test.expect(overflowCompleted && overflowInfo == nil,
                "Lookups beyond maxPendingLookups complete immediately with nil")

    capRelease.signal()
    let capWaitDeadline = Date().addingTimeInterval(2)
    while (!firstCompleted || queuedCompleted < ProcessAttribution.maxPendingLookups - 1) && Date() < capWaitDeadline {
        RunLoop.current.run(until: Date().addingTimeInterval(0.01))
    }
    test.expect(firstCompleted && firstResult == capOwner,
                "Queued lookups within maxPendingLookups still resolve once snapshot completes")

    // 4. Timed-out pending callbacks are cleaned up and receive nil when a snapshot stalls.
    let stallStarted = DispatchSemaphore(value: 0)
    let stallRelease = DispatchSemaphore(value: 0)
    let stallOwner = ProcessAppInfo(pid: -3, name: "StallFixture", bundleID: nil, bundleURL: nil)
    let stalling = ProcessAttribution(snapshot: {
        stallStarted.signal()
        _ = stallRelease.wait(timeout: .now() + .seconds(2))
        return [30000: stallOwner]
    }, pendingTimeout: .milliseconds(250))

    var timedOutCompleted = false
    var timedOutInfo: ProcessAppInfo? = stallOwner
    stalling.attribute(peerPort: 30000) { info in
        timedOutCompleted = true
        timedOutInfo = info
    }
    let stallRunning = stallStarted.wait(timeout: .now() + .seconds(2)) == .success
    test.expect(stallRunning, "Stalled snapshot starts for pending timeout check")
    Thread.sleep(forTimeInterval: 0.30)
    stallRelease.signal()

    let timeoutWaitDeadline = Date().addingTimeInterval(2)
    while !timedOutCompleted && Date() < timeoutWaitDeadline {
        RunLoop.current.run(until: Date().addingTimeInterval(0.01))
    }
    test.expect(timedOutCompleted && timedOutInfo == nil,
                "Timed-out pending callbacks are cleaned up and receive nil instead of stale results")
    test.expect(stalling.lookup(30000) == nil,
                "Expired pending lookups do not populate cache with stale entries")
}
