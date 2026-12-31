import AppKit

// Adapted from LaganYT/macRDP's WindowRepair (MIT license).

/// Pure window-placement decision logic, extracted by offline tests.
// BEGIN window-repair-core
enum WindowRepairLogic {
    struct Mode: Equatable {
        var width, height, pixelWidth, pixelHeight: Int
        var refreshRate: Double
    }

    static let watchTime: TimeInterval = 45
    static let stuckReadings = 2
    static let maximumRepairs = 2

    /// Stuck windows usually sit at the top left, but can be stuck elsewhere.
    /// AppKit measures up from the bottom, WindowServer down from the top.
    static func isMisplaced(_ actual: CGPoint, requested: CGPoint, height: CGFloat,
                            screenHeight: CGFloat) -> Bool {
        let expected = CGPoint(x: requested.x, y: screenHeight - requested.y - height)
        return abs(actual.x - expected.x) > 2 || abs(actual.y - expected.y) > 2
    }

    /// The least noticeable other mode: same refresh rate and scale if possible,
    /// then the closest size.
    static func closestMode(to current: Mode, in modes: [Mode]) -> Int? {
        func cost(_ mode: Mode) -> (Int, Int, Int) {
            (mode.refreshRate == current.refreshRate ? 0 : 1,
             mode.pixelWidth * current.width == current.pixelWidth * mode.width ? 0 : 1,
             abs(mode.width - current.width) + abs(mode.height - current.height))
        }
        return modes.indices
            .filter { modes[$0].width != current.width || modes[$0].height != current.height }
            .min { cost(modes[$0]) < cost(modes[$1]) }
    }

    /// Consecutive failed attempts to set a mode before giving up (teardown churn can fail once).
    static let maximumRepairFailures = 4

    /// Polls until the deadline and repairs only placement that stays broken.
    /// A failed mode set during WindowServer churn resets the readings instead of
    /// ending the watch; only a run of consecutive failures or the repair budget stops it.
    static func watch(now: () -> TimeInterval, wait: (TimeInterval) -> Void,
                      isStuck: () -> Bool, repair: () -> Bool) {
        let deadline = now() + watchTime
        var stuck = 0, repairs = 0, failures = 0
        while now() < deadline {
            stuck = isStuck() ? stuck + 1 : 0
            if stuck >= stuckReadings {
                guard failures < maximumRepairFailures, repairs < maximumRepairs else { return }
                if repair() {
                    repairs += 1
                    failures = 0
                } else {
                    failures += 1
                }
                stuck = 0
            }
            wait(1.5)
        }
    }
}
// END window-repair-core

/// Repairs window placement after a Screen Sharing display goes away.
///
/// When macOS removes another account's virtual display, this account's display
/// configuration can go stale. WindowServer then refuses every window move, so
/// new windows in all apps open at the top left, under the menu bar. A real mode
/// change on the main display refreshes it. Reapplying the current mode doesn't.
/// If the account signed out while its display was attached, the built-in display
/// also stops getting frames. Windows are stuck then too, and the same mode change
/// brings the picture back.
///
/// Runs as a separate short-lived process because the display can outlive the
/// viewer by 15 seconds, and RmacDP may have quit by then. Each check and repair
/// is a new process again: one that was connected to WindowServer before the
/// display went away still places its own windows correctly and sees no problem.
enum WindowPlacementRepair {
    static let checkArgument = "--check"
    static let refreshArgument = "--refresh"
    private static let stuckStatus: Int32 = 10

    private static func describe(_ mode: CGDisplayMode) -> WindowRepairLogic.Mode {
        WindowRepairLogic.Mode(width: mode.width, height: mode.height, pixelWidth: mode.pixelWidth,
                               pixelHeight: mode.pixelHeight, refreshRate: mode.refreshRate)
    }

    private static func pause(_ seconds: TimeInterval) {
        RunLoop.current.run(until: Date().addingTimeInterval(seconds))
    }

    private static var isOnConsole: Bool {
        let session = CGSessionCopyCurrentDictionary() as? [String: Any]
        return session?["kCGSSessionOnConsoleKey"] as? Bool == true
    }

    /// Opens a tiny, nearly transparent window and asks WindowServer where it is.
    /// AppKit's own frame looks right even while the move is refused.
    private static func placementIsStuck() -> Bool {
        guard isOnConsole, let screen = NSScreen.screens.first else { return false }
        let window = NSWindow(contentRect: NSRect(x: screen.frame.midX, y: screen.frame.midY,
                                                  width: 8, height: 8),
                              styleMask: .borderless, backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.alphaValue = 0.01
        window.ignoresMouseEvents = true
        window.orderFrontRegardless()
        defer { window.close() }
        pause(0.4)
        let list = CGWindowListCopyWindowInfo(.optionIncludingWindow,
                                              CGWindowID(window.windowNumber)) as? [[String: Any]]
        guard let bounds = list?.first?[kCGWindowBounds as String] as? NSDictionary,
              let frame = CGRect(dictionaryRepresentation: bounds) else { return false }
        return WindowRepairLogic.isMisplaced(frame.origin, requested: window.frame.origin,
                                             height: window.frame.height,
                                             screenHeight: screen.frame.height)
    }

    /// Changes the mode for this process only, so macOS restores it even if the
    /// process dies halfway.
    private static func refreshDisplayConfiguration() -> Bool {
        let display = CGMainDisplayID()
        let options = [kCGDisplayShowDuplicateLowResolutionModes: true] as CFDictionary
        guard isOnConsole, let current = CGDisplayCopyDisplayMode(display),
              let all = CGDisplayCopyAllDisplayModes(display, options) as? [CGDisplayMode] else { return false }
        let usable = all.filter { $0.isUsableForDesktopGUI() }
        guard let index = WindowRepairLogic.closestMode(to: describe(current), in: usable.map(describe)),
              set(usable[index], on: display) else { return false }
        pause(0.3)
        return set(current, on: display) || set(current, on: display)
    }

    private static func set(_ mode: CGDisplayMode, on display: CGDirectDisplayID) -> Bool {
        var config: CGDisplayConfigRef?
        guard CGBeginDisplayConfiguration(&config) == .success else { return false }
        guard CGConfigureDisplayWithDisplayMode(config, display, mode, nil) == .success else {
            CGCancelDisplayConfiguration(config)
            return false
        }
        return CGCompleteDisplayConfiguration(config, .forAppOnly) == .success
    }

    private static func status(of step: String) -> Int32? {
        guard let executable = Bundle.main.executableURL else { return nil }
        let process = Process()
        process.executableURL = executable
        process.arguments = [step]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return nil }
        process.waitUntilExit()
        return process.terminationReason == .exit ? process.terminationStatus : nil
    }

    static func run(_ step: String?) -> Int32 {
        switch step {
        case checkArgument:
            NSApplication.shared.setActivationPolicy(.prohibited)
            return placementIsStuck() ? stuckStatus : 0
        case refreshArgument:
            NSApplication.shared.setActivationPolicy(.prohibited)
            return refreshDisplayConfiguration() ? 0 : 1
        default:
            break
        }
        // Two repairs at once would undo each other's mode change.
        let lock = open(NSTemporaryDirectory() + "rmacdp-window-placement.lock",
                        O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard lock >= 0, flock(lock, LOCK_EX) == 0 else { return 1 }
        defer { close(lock) }
        // Coalesce queued watchers: if another run just finished a full watch,
        // this one was queued behind it and must not repeat the mode changes.
        var info = stat()
        if fstat(lock, &info) == 0 {
            let nowEpoch = Date().timeIntervalSince1970
            let modified = TimeInterval(info.st_mtimespec.tv_sec) + TimeInterval(info.st_mtimespec.tv_nsec) / 1_000_000_000
            if nowEpoch - modified >= 0, nowEpoch - modified < WindowRepairLogic.watchTime { return 0 }
        }
        defer { futimens(lock, nil) }
        WindowRepairLogic.watch(now: { ProcessInfo.processInfo.systemUptime },
                                wait: { Thread.sleep(forTimeInterval: $0) },
                                isStuck: { status(of: checkArgument) == stuckStatus }) {
            let repaired = status(of: refreshArgument) == 0
            NSLog("RmacDP window placement was stuck; display refresh %@", repaired ? "done" : "failed")
            return repaired
        }
        return 0
    }
}

exit(WindowPlacementRepair.run(CommandLine.arguments.dropFirst().first))
