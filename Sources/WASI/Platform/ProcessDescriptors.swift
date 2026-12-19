#if canImport(Darwin)
    import Darwin
#endif

// The command bridge must mask pthread cancellation through each ownership
// transfer, including receipt of any returned raw host descriptor.
extension WASIBridgeToHost {
    /// Path selector for an independently held process root. Without a root grant,
    /// this value addresses an ordinary guest descriptor.
    @_spi(WASIPlatform) public static let processRootSelector = UInt32(Int32.max - 1)

    /// Exact snapshot slot for a process root record labeled `/` without guest CLOEXEC.
    /// Guest path calls use `processRootSelector` to address the root.
    @_spi(WASIPlatform) public static let processRootRecordSlot = UInt32(Int32.max)

    /// An open native description projected into the guest descriptor namespace.
    /// The embedder keeps ownership of the incoming host descriptor.
    @_spi(WASIPlatform) public struct InheritedDescriptor: Sendable {
        public enum Kind: Sendable {
            case file
            /// A guest namespace label, not a path that the receiver opens.
            case directory(preopen: String?)
        }

        public let descriptor: CInt
        public let slot: UInt32
        public let closeOnExec: Bool
        public let kind: Kind
        /// Optional guest read/write mode; it may only narrow the native mode.
        public let guestAccess: FileAccessMode?
        // Raw descriptor records carry I/O access only. Swift snapshots preserve this grant.
        fileprivate var allowsPermissionChanges = false

        public init(descriptor: CInt, slot: UInt32, closeOnExec: Bool, kind: Kind = .file) {
            self.init(descriptor: descriptor, slot: slot, closeOnExec: closeOnExec, kind: kind, guestAccess: nil)
        }

        public init(descriptor: CInt, slot: UInt32, closeOnExec: Bool, kind: Kind, guestAccess: FileAccessMode?) {
            self.descriptor = descriptor
            self.slot = slot
            self.closeOnExec = closeOnExec
            self.kind = kind
            self.guestAccess = guestAccess
        }
    }

    /// Duplicate a native FD snapshot into vacant extra guest slots (3 and above), atomically.
    /// Open directories and their optional guest labels retain confinement.
    /// Pass `confinePaths` to disable legacy path fallbacks even without directories.
    /// This does not reconstruct stdio, socket resources, or custom rights.
    @_spi(WASIPlatform) public func installInheritedProcessDescriptors(
        _ inherited: [InheritedDescriptor], confinePaths: Bool = false
    ) throws {
        try installProcessDescriptors(inherited, exact: false, confinePaths: confinePaths, workingDirectory: nil)
    }

    /// Install a complete snapshot on an empty host-backed bridge configured
    /// without stdio or preopens. Omitted slots stay closed, and even an empty
    /// snapshot disables legacy ambient path lookup. A `processRootRecordSlot`
    /// record grants path access without occupying a guest descriptor slot.
    @_spi(WASIPlatform) public func installExactProcessDescriptors(_ inherited: [InheritedDescriptor]) throws {
        try installProcessDescriptors(inherited, exact: true, workingDirectory: nil)
    }

    /// The caller retains ownership of the open working directory. It is not
    /// assigned a guest descriptor slot.
    @_spi(WASIPlatform) public func installExactProcessDescriptors(
        _ inherited: [InheritedDescriptor], workingDirectory: CInt
    ) throws {
        try installProcessDescriptors(inherited, exact: true, workingDirectory: workingDirectory)
    }

    private func installProcessDescriptors(
        _ inherited: [InheritedDescriptor], exact: Bool, confinePaths: Bool = false, workingDirectory: CInt?
    ) throws {
        #if canImport(Darwin)
            guard inherited.count <= 256 else { throw WASIAbi.Errno.E2BIG }
            try withDescriptorTransfer {
                try underlying.fdTable.withLock { table in
                    guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                    guard underlying.fileSystem is HostFileSystem else { throw WASIAbi.Errno.ENOTSUP }
                    if exact {
                        guard table.slots.isEmpty, !table.usesDirectoryGrants else { throw WASIAbi.Errno.EBUSY }
                    }
                    let hasDirectories = inherited.contains {
                        if case .directory = $0.kind { return true }
                        return false
                    }
                    let restrictPaths = exact || confinePaths || hasDirectories
                    if restrictPaths && !table.usesDirectoryGrants {
                        // Mixing a legacy preopen with confined entries would
                        // retain its ambient iOS lookup rules.
                        for slot in table.slots {
                            if case .directory = table[slot] { throw WASIAbi.Errno.ENOTSUP }
                        }
                    }
                    let includesRoot = inherited.contains { $0.slot == Self.processRootRecordSlot }
                    if includesRoot, inherited.contains(where: { $0.slot == Self.processRootSelector }) {
                        throw WASIAbi.Errno.EINVAL
                    }
                    var seen: Set<UInt32> = []
                    for item in inherited {
                        guard seen.insert(item.slot).inserted else { throw WASIAbi.Errno.EINVAL }
                        if item.slot == Self.processRootRecordSlot {
                            guard exact, case .directory(let label) = item.kind, label == "/", !item.closeOnExec else {
                                throw WASIAbi.Errno.EINVAL
                            }
                        } else {
                            guard exact || item.slot >= 3, item.slot < FdTable.processCwdSelector,
                                !table.isProcessRootSelector(item.slot)
                            else { throw WASIAbi.Errno.EINVAL }
                        }
                        guard table[item.slot] == nil else { throw WASIAbi.Errno.EBUSY }
                        // A dup must not fill an invalid source number later in the grant.
                        try valueOrErrno { fcntl(item.descriptor, F_GETFD) }
                    }
                    if let workingDirectory {
                        guard try Self.transferableType(workingDirectory) == S_IFDIR else { throw WASIAbi.Errno.ENOTDIR }
                    }
                    var prepared: [(slot: UInt32, entry: FdEntry, fd: CInt, closeOnExec: Bool)] = []
                    var heldDirectory: FileDescriptor?
                    do {
                        for item in inherited {
                            let entry: FdEntry
                            let fd: CInt
                            switch item.kind {
                            case .file:
                                let hostAccess = try Self.transferableFileMode(item.descriptor, slot: item.slot, allowStreamSocket: exact)
                                let accessMode = item.guestAccess ?? hostAccess
                                guard hostAccess.isSuperset(of: accessMode) else { throw WASIAbi.Errno.ENOTSUP }
                                fd = try valueOrErrno { fcntl(item.descriptor, F_DUPFD_CLOEXEC, 5) }
                                entry = .file(
                                    RegularFileEntry(
                                        fd: FileDescriptor(rawValue: fd), accessMode: accessMode,
                                        allowsPermissionChanges: item.allowsPermissionChanges))
                            case .directory(let label):
                                guard item.guestAccess == nil else { throw WASIAbi.Errno.EINVAL }
                                if let label, label.isEmpty || label.utf8.contains(0) { throw WASIAbi.Errno.EINVAL }
                                guard try Self.transferableType(item.descriptor) == S_IFDIR else { throw WASIAbi.Errno.ENOTDIR }
                                fd = try valueOrErrno { fcntl(item.descriptor, F_DUPFD_CLOEXEC, 5) }
                                entry = .directory(DirEntry(preopenPath: label, fd: FileDescriptor(rawValue: fd), confinesPaths: true))
                            }
                            prepared.append((item.slot, entry, fd, item.closeOnExec))
                        }
                        if let workingDirectory {
                            let fd = try valueOrErrno { fcntl(workingDirectory, F_DUPFD_CLOEXEC, 5) }
                            heldDirectory = FileDescriptor(rawValue: fd)
                        }
                    } catch {
                        for item in prepared { _ = Darwin.close(item.fd) }
                        throw error
                    }
                    for item in prepared {
                        if item.slot == Self.processRootRecordSlot {
                            table.processRootDirectory = FileDescriptor(rawValue: item.fd)
                        } else {
                            table[item.slot] = item.entry
                            if item.closeOnExec { table.closeOnExec.insert(item.slot) }
                        }
                    }
                    if exact { table.processWorkingDirectory = heldDirectory }
                    if restrictPaths { table.usesDirectoryGrants = true }
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Duplicate one native file in the current guest descriptor table on Darwin.
    /// The caller owns the close-on-exec copy and must close it. Callers using
    /// POSIX thread cancellation must mask cancellation until the copy is closed
    /// or registered for cleanup.
    /// The native copy is for trusted host code: its access mode is not
    /// narrowed to the guest's read/write rights.
    /// A missing slot returns `EBADF`; directories, synthetic TTYs, and files
    /// without a native descriptor return `ENOTSUP`.
    @_spi(WASIPlatform) public func duplicateProcessFileDescriptor(at slot: UInt32) throws -> CInt {
        #if canImport(Darwin)
            try underlying.fdTable.withLock { table in
                guard !table.isClosed, let entry = table[slot] else { throw WASIAbi.Errno.EBADF }
                // A raw descriptor has no way to carry the emulated terminal type.
                guard case .file(let file) = entry, (file as? RegularFileEntry)?.isEmulatedTerminal != true,
                    let descriptor = file.hostFileDescriptor
                else { throw WASIAbi.Errno.ENOTSUP }
                return try valueOrErrno { fcntl(descriptor, F_DUPFD_CLOEXEC, 5) }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Install a pipe in two vacant guest slots at or above 3, with read-only
    /// and write-only access. Darwin lacks atomic close-on-exec pipe creation;
    /// embedders that fork natively must serialize fork with this operation.
    @_spi(WASIPlatform) public func createProcessPipe() throws -> (read: Int32, write: Int32) {
        #if canImport(Darwin)
            try withDescriptorTransfer {
                try underlying.fdTable.withLock { table in
                    guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                    guard underlying.fileSystem is HostFileSystem else { throw WASIAbi.Errno.ENOTSUP }
                    let reader = try Self.vacantProcessSlot(in: table, minimum: 3)
                    let writer = try Self.vacantProcessSlot(in: table, minimum: reader + 1)
                    var endpoints: [CInt] = [-1, -1]
                    try valueOrErrno { Darwin.pipe(&endpoints) }
                    defer { for endpoint in endpoints { _ = Darwin.close(endpoint) } }
                    for endpoint in endpoints { try valueOrErrno { fcntl(endpoint, F_SETFD, FD_CLOEXEC) } }
                    let readFD = try valueOrErrno { fcntl(endpoints[0], F_DUPFD_CLOEXEC, 5) }
                    do {
                        try valueOrErrno { fcntl(endpoints[1], F_SETNOSIGPIPE, 1) }
                        let writeFD = try valueOrErrno { fcntl(endpoints[1], F_DUPFD_CLOEXEC, 5) }
                        table[reader] = .file(RegularFileEntry(fd: FileDescriptor(rawValue: readFD), accessMode: .read))
                        table[writer] = .file(RegularFileEntry(fd: FileDescriptor(rawValue: writeFD), accessMode: .write))
                    } catch {
                        _ = Darwin.close(readFD)
                        throw error
                    }
                    return (Int32(reader), Int32(writer))
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Replace `target` atomically with an owned copy of `source`. A live slot
    /// duplicated onto itself is unchanged. A new target has guest CLOEXEC clear.
    @_spi(WASIPlatform) public func duplicateProcessDescriptor(_ source: UInt32, to target: UInt32) throws {
        #if canImport(Darwin)
            try withDescriptorTransfer {
                let displaced = try underlying.fdTable.withLock { table -> FdEntry? in
                    guard !table.isClosed, let original = table[source] else { throw WASIAbi.Errno.EBADF }
                    guard target < FdTable.processCwdSelector, !table.isProcessRootSelector(target) else { throw WASIAbi.Errno.EBADF }
                    guard source != target else { return nil }
                    let copy = try Self.copyProcessEntry(original)
                    let displaced = table[target]
                    table[target] = copy
                    return displaced
                }
                // dup2 does not report close failures on the replaced descriptor.
                if let entry = displaced?.asEntry(), !entry.isBorrowed { try? entry.close() }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Duplicate a live guest slot into the lowest vacant slot at or above `minimum`.
    @_spi(WASIPlatform) public func duplicateProcessDescriptor(_ source: UInt32, minimum: UInt32) throws -> Int32 {
        #if canImport(Darwin)
            try withDescriptorTransfer {
                try underlying.fdTable.withLock { table in
                    guard !table.isClosed, let original = table[source] else { throw WASIAbi.Errno.EBADF }
                    guard minimum < FdTable.processCwdSelector, !table.isProcessRootSelector(minimum) else { throw WASIAbi.Errno.EINVAL }
                    let target = try Self.vacantProcessSlot(in: table, minimum: minimum)
                    table[target] = try Self.copyProcessEntry(original)
                    return Int32(target)
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Validate the replacement while the caller can still report failure to the old guest.
    @_spi(WASIPlatform) public struct ProcessImageInputs: Sendable {
        public let arguments: [String]
        public let environment: [String]

        public init(arguments: [String], environment: [String]) throws {
            // Both pointer tables and NUL-terminated buffers use Preview 1 sizes.
            for strings in [arguments, environment] {
                guard strings.count <= UInt32.max / 4 else { throw WASIAbi.Errno.E2BIG }
                var available = UInt32.max
                for string in strings {
                    guard let size = UInt32(exactly: string.utf8.count), size < available else {
                        throw WASIAbi.Errno.E2BIG
                    }
                    available -= size + 1
                }
            }
            self.arguments = arguments
            self.environment = environment
        }
    }

    /// Stop the old guest before committing its validated replacement on the same bridge.
    @_spi(WASIPlatform) public func commitProcessExec(_ inputs: ProcessImageInputs) {
        withDescriptorTransfer {
            let closing = underlying.fdTable.withLock { $0.closeOnExec.sorted() }
            for slot in closing { try? underlying.fd_close(fd: slot) }
            underlying.replaceImageInputs(arguments: inputs.arguments, environment: inputs.environment)
        }
    }

    /// Query (-1), clear (0), or set (1) the guest CLOEXEC bit. Native flags are unchanged.
    @_spi(WASIPlatform) public func processDescriptorFlags(_ slot: UInt32, value: Int32) throws -> Int32 {
        try underlying.fdTable.withLock { table in
            guard !table.isClosed, table[slot] != nil else { throw WASIAbi.Errno.EBADF }
            switch value {
            case -1: return table.closeOnExec.contains(slot) ? 1 : 0
            case 0: table.closeOnExec.remove(slot)
            case 1: table.closeOnExec.insert(slot)
            default: throw WASIAbi.Errno.EINVAL
            }
            return 0
        }
    }

    /// Duplicate the current file behind a guest slot for a platform operation.
    /// The receiver owns the copy and must apply the operation's own capability checks.
    @_spi(WASIPlatform) public func duplicateProcessFile(at slot: UInt32) throws -> CInt {
        #if canImport(Darwin)
            try withDescriptorTransfer {
                try underlying.fdTable.withLock { table in
                    guard !table.isClosed, case .file(let file as FdWASIFile) = table[slot] else {
                        throw WASIAbi.Errno.EBADF
                    }
                    return try valueOrErrno { fcntl(file.fd.rawValue, F_DUPFD_CLOEXEC, 0) }
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Whether the guest currently has a retained working directory.
    @_spi(WASIPlatform) public var hasProcessWorkingDirectory: Bool {
        underlying.fdTable.withLock { $0.processWorkingDirectory != nil }
    }

    /// Whether `processRootSelector` resolves to an open directory on this bridge.
    @_spi(WASIPlatform) public var hasProcessRootDirectory: Bool {
        underlying.fdTable.withLock { $0.processRootDirectory != nil }
    }

    /// Return the guest-absolute path to the held working directory beneath the
    /// held process root. Fail if either grant is missing or the current name
    /// cannot be reopened as the same directory beneath that root.
    @_spi(WASIPlatform) public func processWorkingDirectoryPath() throws -> String {
        #if (os(macOS) || os(iOS)) && FileSystem
            guard #available(macOS 26, iOS 26, *) else { throw WASIAbi.Errno.ENOTSUP }
            return try withDescriptorTransfer {
                let (root, cwd) = try underlying.fdTable.withLock { table in
                    guard !table.isClosed, let root = table.processRootDirectory, let cwd = table.processWorkingDirectory else {
                        throw WASIAbi.Errno.EBADF
                    }
                    let rootCopy = try valueOrErrno { fcntl(root.rawValue, F_DUPFD_CLOEXEC, 5) }
                    do {
                        let cwdCopy = try valueOrErrno { fcntl(cwd.rawValue, F_DUPFD_CLOEXEC, 5) }
                        return (rootCopy, cwdCopy)
                    } catch {
                        _ = Darwin.close(rootCopy)
                        throw error
                    }
                }
                defer {
                    _ = Darwin.close(cwd)
                    _ = Darwin.close(root)
                }
                let verified = try Self.reopenProcessDirectory(root: root, directory: cwd)
                defer { _ = Darwin.close(verified.fd) }
                return "/" + verified.path
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Replace the retained cwd with a directory resolved from a guest directory capability.
    /// On failure the previous cwd remains available.
    @_spi(WASIPlatform) public func changeProcessDirectory(directory slot: UInt32, path: String) throws {
        #if (os(macOS) || os(iOS)) && FileSystem
            guard #available(macOS 26, iOS 26, *) else { throw WASIAbi.Errno.ENOTSUP }
            guard !path.isEmpty else { throw WASIAbi.Errno.ENOENT }
            guard !path.utf8.contains(0) else { throw WASIAbi.Errno.EINVAL }
            guard !path.hasPrefix("/") else { throw WASIAbi.Errno.EPERM }
            try withDescriptorTransfer {
                let candidate = try withProcessDirectory(at: slot, path: path) { directory, relative in
                    FileDescriptor(rawValue: try Self.openProcessDirectory(beneath: directory.fd.rawValue, path: relative))
                }
                let previous: FileDescriptor?
                do {
                    previous = try underlying.fdTable.withLock { table in
                        guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                        let previous = table.processWorkingDirectory
                        table.processWorkingDirectory = candidate
                        return previous
                    }
                } catch {
                    try? candidate.close()
                    throw error
                }
                if let previous { try? previous.close() }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Borrow an executable image opened within a built-in guest directory.
    /// The caller resolves the virtual cwd or preopen to a guest slot and
    /// supplies a relative path. Lookup never consults the host cwd. The image
    /// must be a regular file marked executable; format validation belongs to
    /// the caller, which must read this descriptor instead of reopening a path.
    /// `UInt32(Int32.max)` addresses the retained process working directory and
    /// `processRootSelector` addresses the retained process root.
    /// The callback runs without the descriptor-table lock, with pthread
    /// cancellation disabled until the borrowed descriptor is closed.
    @_spi(WASIPlatform) public func withProcessExecutable<Result>(
        directory slot: UInt32, path: String, _ body: (CInt) throws -> Result
    ) throws -> Result {
        #if canImport(Darwin)
            try withProcessTarget(directory: slot, path: path) { fd in
                let attributes = try Self.nativeStat(fd)
                guard attributes.st_mode & S_IFMT == S_IFREG, attributes.st_mode & 0o111 != 0 else {
                    throw WASIAbi.Errno.EACCES
                }
                return try body(fd)
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    #if canImport(Darwin)
        /// Read one native metadata snapshot from a guest-owned file or directory,
        /// including native-backed stdio. The table keeps the descriptor live during fstat.
        @_spi(WASIPlatform) public func processStat(at slot: UInt32) throws -> Darwin.stat {
            try underlying.fdTable.withLock { table in
                guard !table.isClosed, let entry = table[slot] else { throw WASIAbi.Errno.EBADF }
                guard let native = entry.asEntry() as? FdWASIEntry else { throw WASIAbi.Errno.ENOTSUP }
                return try Self.nativeStat(native.fd.rawValue)
            }
        }

        /// Read one native metadata snapshot beneath a granted directory, the
        /// retained cwd, or the retained root. Only the final symlink is optional.
        /// Requires macOS 26 or iOS 26 with FileSystem enabled.
        @_spi(WASIPlatform) public func processStat(directory slot: UInt32, path: String, symlinkFollow: Bool) throws -> Darwin.stat {
            #if (os(macOS) || os(iOS)) && FileSystem
                guard #available(macOS 26, iOS 26, *) else { throw WASIAbi.Errno.ENOTSUP }
                guard !path.isEmpty else { throw WASIAbi.Errno.ENOENT }
                guard !path.utf8.contains(0) else { throw WASIAbi.Errno.EINVAL }
                guard !path.hasPrefix("/") else { throw WASIAbi.Errno.EPERM }
                guard underlying.fdTable.withLock({ $0.usesDirectoryGrants }) else { throw WASIAbi.Errno.ENOTSUP }
                return try withProcessDirectory(at: slot, path: path) { directory, relative in
                    try Self.confinedStat(directory: directory.fd.rawValue, path: relative, symlinkFollow: symlinkFollow)
                }
            #else
                throw WASIAbi.Errno.ENOTSUP
            #endif
        }
    #endif

    /// Open a path under a held process directory without allocating a guest
    /// slot. The spawn caller owns the returned descriptor. It must keep
    /// cancellation disabled from the open through its descriptor handoff.
    /// Use NONBLOCK for FIFO redirects. Exclusive creation keeps normal
    /// open semantics. Otherwise a precheck rejects a known blocking FIFO.
    /// A concurrent replacement can still wake a peer or fail in open.
    @_spi(WASIPlatform) public func openSpawnFile(
        directory slot: UInt32, path: String, oflags: WASIAbi.Oflags, accessMode: FileAccessMode,
        fdflags: WASIAbi.Fdflags, symlinkFollow: Bool, mode: UInt32, target: UInt32
    ) throws -> InheritedDescriptor {
        #if (os(macOS) || os(iOS)) && FileSystem
            guard #available(macOS 26, iOS 26, *) else { throw WASIAbi.Errno.ENOTSUP }
            guard !oflags.contains(.TRUNC) || accessMode.contains(.write) else { throw WASIAbi.Errno.EINVAL }
            guard fdflags.isSubset(of: [.APPEND, .NONBLOCK, .DSYNC, .SYNC]) else { throw WASIAbi.Errno.ENOTSUP }
            return try withProcessCreationDirectory(directory: slot, path: path, mode: mode) { directory, path, permissions in
                let entry = try HostFileSystem.openFile(
                    in: directory, path: path, oflags: oflags, accessMode: accessMode,
                    fdflags: fdflags, symlinkFollow: symlinkFollow, beneathPermissions: permissions, forSpawn: true)
                switch entry {
                case .directory(let opened as DirEntry):
                    return .init(descriptor: opened.fd.rawValue, slot: target, closeOnExec: false,
                                 kind: .directory(preopen: nil))
                case .file(let opened as RegularFileEntry):
                    return .init(descriptor: opened.fd.rawValue, slot: target, closeOnExec: false,
                                 kind: .file, guestAccess: accessMode)
                default:
                    throw CleanupFailure.preserving(WASIAbi.Errno.ENOTSUP, cleanup: entry.asEntry().close)
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Atomically create or open a file beneath a granted directory. The caller
    /// supplies POSIX permission bits after applying the guest umask; the native
    /// umask may further restrict a newly created file.
    /// On iOS, a confined `/` grant may route `dev/null` write redirections to
    /// the brokered null device. Create, truncate and append have no effect on that device.
    /// The table stays unlocked during the native open. Deferred pthread cancellation
    /// resumes after descriptor cleanup, so a blocking FIFO still needs a peer.
    @_spi(WASIPlatform) public func openProcessFile(
        directory slot: UInt32, path: String, oflags: WASIAbi.Oflags, accessMode: FileAccessMode,
        fdflags: WASIAbi.Fdflags, symlinkFollow: Bool, mode: UInt32
    ) throws -> UInt32 {
        #if (os(macOS) || os(iOS)) && FileSystem
            guard #available(macOS 26, iOS 26, *) else { throw WASIAbi.Errno.ENOTSUP }
            guard oflags.contains(.CREAT), oflags.isSubset(of: [.CREAT, .EXCL, .TRUNC]),
                !accessMode.isEmpty, accessMode.isSubset(of: [.read, .write]),
                !oflags.contains(.TRUNC) || accessMode.contains(.write)
            else { throw WASIAbi.Errno.EINVAL }
            // Darwin supports O_DSYNC and O_SYNC at open time, but has no O_RSYNC.
            guard fdflags.isSubset(of: [.APPEND, .NONBLOCK, .DSYNC, .SYNC]) else { throw WASIAbi.Errno.ENOTSUP }
            return try withProcessCreationDirectory(directory: slot, path: path, mode: mode, needsSlot: true) { directory, path, permissions in
                let entry = try HostFileSystem.openFile(
                    in: directory, path: path, oflags: oflags, accessMode: accessMode,
                    fdflags: fdflags, symlinkFollow: symlinkFollow, beneathPermissions: permissions)
                do {
                    return try underlying.fdTable.withLock { table in
                        guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                        // push rechecks capacity after the unlocked open.
                        return try table.push(entry)
                    }
                } catch {
                    throw CleanupFailure.preserving(error, cleanup: entry.asEntry().close)
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Create a directory beneath a held grant, using effective guest permissions.
    /// Requires macOS 26 or iOS 26 with FileSystem enabled.
    @_spi(WASIPlatform) public func createProcessDirectory(directory slot: UInt32, path: String, mode: UInt32) throws {
        #if (os(macOS) || os(iOS)) && FileSystem
            guard #available(macOS 26, iOS 26, *) else { throw WASIAbi.Errno.ENOTSUP }
            try withProcessCreationDirectory(directory: slot, path: path, mode: mode) { directory, path, permissions in
                let leaf = try SandboxPrimitives.openProcessParent(start: directory.fd, path: path, ignoreTrailingSlash: true)
                try leaf.withFields { parent, name in
                    try parent.createDirectory(at: name, permissions: permissions)
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    #if (os(macOS) || os(iOS)) && FileSystem
        private func withProcessCreationDirectory<Result>(
            directory slot: UInt32, path: String, mode: UInt32, needsSlot: Bool = false,
            _ body: (DirEntry, String, FileDescriptor.FilePermissions) throws -> Result
        ) throws -> Result {
            guard !path.isEmpty else { throw WASIAbi.Errno.ENOENT }
            guard !path.utf8.contains(0), mode <= 0o777 else { throw WASIAbi.Errno.EINVAL }
            guard !path.hasPrefix("/") else { throw WASIAbi.Errno.EPERM }
            try underlying.fdTable.withLock { table in
                guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                guard table.usesDirectoryGrants else { throw WASIAbi.Errno.ENOTSUP }
            }
            return try withProcessDirectory(at: slot, path: path) { directory, relative in
                guard directory.confinesPaths else { throw WASIAbi.Errno.ENOTSUP }
                if needsSlot {
                    try underlying.fdTable.withLock { table in
                        guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                        guard table.hasCapacity else { throw WASIAbi.Errno.ENFILE }
                    }
                }
                return try body(directory, relative, .init(rawValue: CInt(mode)))
            }
        }
    #endif

    /// Set only the low nine POSIX permission bits on a regular file or directory.
    /// Refuse sticky, setuid or setgid bits observed by fstat. The caller must
    /// serialize concurrent mode changes between fstat and fchmod.
    /// Requires a confined descriptor table and a relative path beneath a guest
    /// directory or the retained cwd (UInt32(Int32.max)). Lookup opens the target
    /// for reading and requires macOS 26 or iOS 26 with FileSystem enabled.
    @_spi(WASIPlatform) public func setProcessPermissions(directory slot: UInt32, path: String, mode: UInt32) throws {
        #if canImport(Darwin)
            // Installing directory grants permanently disables ambient lookup.
            guard underlying.fdTable.withLock({ $0.usesDirectoryGrants }) else { throw WASIAbi.Errno.ENOTSUP }
            guard mode <= 0o777 else { throw WASIAbi.Errno.EINVAL }
            try withProcessTarget(directory: slot, path: path, changingPermissions: true) { fd in
                try Self.setPermissions(fd, mode: mode)
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Set the low nine POSIX permission bits on a confined guest directory
    /// or a regular file opened for writing by the guest. Reconstructing a file
    /// from a raw descriptor does not grant permission changes.
    /// Refuse sticky, setuid or setgid bits observed by fstat. The caller must
    /// serialize concurrent mode changes between fstat and fchmod.
    @_spi(WASIPlatform) public func setProcessPermissions(at slot: UInt32, mode: UInt32) throws {
        #if canImport(Darwin)
            guard mode <= 0o777 else { throw WASIAbi.Errno.EINVAL }
            try withDescriptorTransfer {
                let fd = try underlying.fdTable.withLock { table in
                    guard !table.isClosed, let entry = table[slot] else { throw WASIAbi.Errno.EBADF }
                    guard table.usesDirectoryGrants else { throw WASIAbi.Errno.ENOTSUP }
                    let source: FileDescriptor
                    switch entry {
                    case .file(let file as RegularFileEntry):
                        guard !file.isEmulatedTerminal else { throw WASIAbi.Errno.ENOTSUP }
                        guard file.allowsPermissionChanges, file.accessMode.contains(.write) else { throw WASIAbi.Errno.EBADF }
                        source = file.fd
                    case .file(is StdioFileEntry): throw WASIAbi.Errno.EBADF
                    case .directory(let directory as DirEntry): source = directory.fd
                    default: throw WASIAbi.Errno.ENOTSUP
                    }
                    return try valueOrErrno { fcntl(source.rawValue, F_DUPFD_CLOEXEC, 5) }
                }
                defer { _ = Darwin.close(fd) }
                try Self.setPermissions(fd, mode: mode)
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    #if canImport(Darwin)
        private static func setPermissions(_ fd: CInt, mode: UInt32) throws {
            let current = try nativeStat(fd).st_mode
            let type = current & S_IFMT
            guard type == S_IFREG || type == S_IFDIR else { throw WASIAbi.Errno.ENOTSUP }
            // fchmod replaces the entire mode, including bits the guest cannot set.
            guard current & (S_ISUID | S_ISGID | S_ISVTX) == 0 else { throw WASIAbi.Errno.ENOTSUP }
            try valueOrErrno { Darwin.fchmod(fd, mode_t(mode)) }
        }
    #endif

    private func withProcessTarget<Result>(
        directory slot: UInt32, path: String, changingPermissions: Bool = false, _ body: (CInt) throws -> Result
    ) throws -> Result {
        #if (os(macOS) || os(iOS)) && FileSystem
            // Older kernels do not guarantee that openat enforces this flag.
            guard #available(macOS 26, iOS 26, *) else { throw WASIAbi.Errno.ENOTSUP }
            guard !path.isEmpty else { throw WASIAbi.Errno.ENOENT }
            guard !path.utf8.contains(0) else { throw WASIAbi.Errno.EINVAL }
            guard !path.hasPrefix("/") else { throw WASIAbi.Errno.EPERM }
            return try withProcessDirectory(at: slot, path: path) { entry, path in
                let directory = entry.fd.rawValue
                // A failed permission change must not open a FIFO and wake a writer.
                // Recheck the opened descriptor below because names can be replaced.
                let target: stat?
                if changingPermissions {
                    let attributes = try Self.confinedStat(directory: directory, path: path, symlinkFollow: true)
                    let type = attributes.st_mode & S_IFMT
                    guard type == S_IFREG || type == S_IFDIR else { throw WASIAbi.Errno.ENOTSUP }
                    target = attributes
                } else {
                    target = nil
                }
                // Resolve in one kernel lookup: the process may be allowed to
                // search an intermediate directory without permission to read it.
                let fd = Darwin.openat(directory, path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY | O_RESOLVE_BENEATH)
                guard fd >= 0 else {
                    let error = errno
                    if error == ENOTCAPABLE { throw WASIAbi.Errno.EPERM }
                    throw try WASIAbi.Errno(platformErrno: error)
                }
                defer { _ = Darwin.close(fd) }
                if let target {
                    let opened = try Self.nativeStat(fd)
                    guard opened.st_dev == target.st_dev, opened.st_ino == target.st_ino else { throw WASIAbi.Errno.EAGAIN }
                }
                return try body(fd)
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    #if (os(macOS) || os(iOS)) && FileSystem
        private static func nativeDirectoryPath(_ fd: CInt) throws -> [UInt8] {
            var path = [CChar](repeating: 0, count: Int(MAXPATHLEN))
            try valueOrErrno { fcntl(fd, F_GETPATH, &path) }
            guard path.first == 0x2F, let end = path.firstIndex(of: 0) else { throw WASIAbi.Errno.ENOENT }
            return path[..<end].map(UInt8.init(bitPattern:))
        }

        @available(macOS 26, iOS 26, *)
        fileprivate static func reopenProcessDirectory(root: CInt, directory: CInt) throws -> (fd: CInt, path: String) {
            let held = try nativeStat(directory)
            guard held.st_nlink != 0 else { throw WASIAbi.Errno.ENOENT }
            let rootPath = try nativeDirectoryPath(root)
            let cwdPath = try nativeDirectoryPath(directory)
            let relative: String
            if cwdPath == rootPath {
                relative = ""
            } else {
                // Compare the kernel's path bytes at a component boundary.
                let prefix = rootPath.last == 0x2F ? rootPath : rootPath + [0x2F]
                guard cwdPath.starts(with: prefix) else { throw WASIAbi.Errno.EPERM }
                guard let path = String(validating: cwdPath.dropFirst(prefix.count), as: UTF8.self) else {
                    throw WASIAbi.Errno.EILSEQ
                }
                relative = path
            }
            let reopened = try openProcessDirectory(beneath: root, path: relative.isEmpty ? "." : relative)
            do {
                let current = try nativeStat(reopened)
                // F_GETPATH can retain a removed name after another directory takes its place.
                guard current.st_nlink != 0, current.st_dev == held.st_dev, current.st_ino == held.st_ino else {
                    throw WASIAbi.Errno.ENOENT
                }
                return (reopened, relative)
            } catch {
                _ = Darwin.close(reopened)
                throw error
            }
        }

        @available(macOS 26, iOS 26, *)
        static func openProcessDirectory(beneath directory: CInt, path: String) throws -> CInt {
            let fd = Darwin.openat(directory, path, O_SEARCH | O_CLOEXEC | O_RESOLVE_BENEATH)
            guard fd >= 0 else {
                let error = errno
                if error == ENOTCAPABLE { throw WASIAbi.Errno.EPERM }
                throw try WASIAbi.Errno(platformErrno: error)
            }
            return fd
        }

        @available(macOS 26, iOS 26, *)
        static func confinedStat(directory: CInt, path: String, symlinkFollow: Bool) throws -> Darwin.stat {
            var attributes = stat()
            let flags = AT_RESOLVE_BENEATH | (symlinkFollow ? 0 : AT_SYMLINK_NOFOLLOW)
            guard Darwin.fstatat(directory, path, &attributes, flags) == 0 else {
                let error = errno
                if error == ENOTCAPABLE { throw WASIAbi.Errno.EPERM }
                throw try WASIAbi.Errno(platformErrno: error)
            }
            return attributes
        }

        // Keep a duplicate for the entire lookup. The table lock must not
        // cover a blocking open, and the cwd can change while it is in flight.
        private func withProcessDirectory<Result>(
            at slot: UInt32, path: String,
            _ body: (DirEntry, String) throws -> Result
        ) throws -> Result {
            if let result = try underlying.withProcessParentPath(
                directory: slot, path: path,
                { parent, remainder in
                    return try body(DirEntry(preopenPath: nil, fd: parent, confinesPaths: true), remainder)
                })
            {
                return result
            }
            return try withDescriptorTransfer {
                let directory = try underlying.fdTable.withLock { table in
                    guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                    guard let directory = try table.pathDirectory(fd: slot) as? DirEntry else { throw WASIAbi.Errno.ENOTSUP }
                    let fd = try valueOrErrno { fcntl(directory.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
                    return DirEntry(preopenPath: directory.preopenPath, fd: FileDescriptor(rawValue: fd), confinesPaths: directory.confinesPaths)
                }
                defer { try? directory.fd.close() }
                return try body(directory, path)
            }
        }
    #endif

    #if canImport(Darwin)
        private static func vacantProcessSlot(in table: FdTable, minimum: UInt32) throws -> UInt32 {
            var slot = minimum
            while slot < FdTable.processCwdSelector {
                if !table.isProcessRootSelector(slot), table[slot] == nil { return slot }
                slot += 1
            }
            throw WASIAbi.Errno.EMFILE
        }

        private static func copyProcessEntry(_ entry: FdEntry) throws -> FdEntry {
            switch entry {
            case .file(let file as FdWASIFile):
                let fd = try valueOrErrno { fcntl(file.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
                let regular = file as? RegularFileEntry
                return .file(
                    RegularFileEntry(
                        fd: FileDescriptor(rawValue: fd), accessMode: file.accessMode,
                        isEmulatedTerminal: regular?.isEmulatedTerminal ?? false,
                        allowsPermissionChanges: regular?.allowsPermissionChanges ?? false))
            case .directory(let directory as DirEntry):
                let fd = try valueOrErrno { fcntl(directory.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
                // The open directory is duplicated, not its preopen name.
                return .directory(DirEntry(preopenPath: nil, fd: FileDescriptor(rawValue: fd), confinesPaths: directory.confinesPaths))
            default: throw WASIAbi.Errno.ENOTSUP
            }
        }
    #endif

    /// Borrow one coherent snapshot of every extra slot for synchronous handoff.
    /// Descriptors are valid only during `body`. No table lock is held there.
    /// Cancellation is disabled during `body`; perform only a bounded handoff, not blocking I/O.
    /// Stdio must still consist of the three borrowed streams. Closed or redirected
    /// stdio and unsupported extra entries are refused. Built-in directory
    /// confined preopens carry their open descriptor and guest label, not a host path.
    /// Legacy iOS directory entries that use ambient paths are unsupported.
    /// A confined table with no directory slots must use the exact handoff:
    /// an extra-slot list alone cannot carry its restriction.
    @_spi(WASIPlatform) public func withExtraProcessDescriptors<Result>(
        _ body: ([InheritedDescriptor]) throws -> Result
    ) throws -> Result {
        try withProcessDescriptors(exact: false, includeWorkingDirectory: false) { entries, _ in try body(entries) }
    }

    /// Borrow a complete native-backed guest descriptor snapshot. Missing slots
    /// are omitted. Copies and the cancellation mask are scoped to `body`.
    /// An installed process root is carried as a `processRootRecordSlot` record.
    /// On iOS, the table must already use confined path lookup.
    @_spi(WASIPlatform) public func withExactProcessDescriptors<Result>(
        _ body: ([InheritedDescriptor]) throws -> Result
    ) throws -> Result {
        try withProcessDescriptors(exact: true, includeWorkingDirectory: false) { entries, _ in try body(entries) }
    }

    /// Borrow the table and optional held working directory in one snapshot.
    /// An installed process root is included as a `processRootRecordSlot` record.
    /// The records and working directory are valid only during the synchronous callback.
    @_spi(WASIPlatform) public func withExactProcessSnapshot<Result>(
        _ body: ([InheritedDescriptor], CInt?) throws -> Result
    ) throws -> Result {
        try withProcessDescriptors(exact: true, includeWorkingDirectory: true, body)
    }

    private func withProcessDescriptors<Result>(
        exact: Bool, includeWorkingDirectory: Bool, _ body: ([InheritedDescriptor], CInt?) throws -> Result
    ) throws -> Result {
        #if canImport(Darwin)
            try withDescriptorTransfer {
                var copies: [InheritedDescriptor] = []
                var workingDirectory: CInt?
                defer {
                    for entry in copies { _ = Darwin.close(entry.descriptor) }
                    if let workingDirectory { _ = Darwin.close(workingDirectory) }
                }
                try underlying.fdTable.withLock { table in
                    guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                    #if os(iOS)
                        // Exact install disables ambient iOS paths, even when
                        // neither table has directory slots.
                        if exact && !table.usesDirectoryGrants { throw WASIAbi.Errno.ENOTSUP }
                    #endif
                    if !exact {
                        guard table.processRootDirectory == nil else { throw WASIAbi.Errno.ENOTSUP }
                        for slot in UInt32(0)...2 {
                            guard table[slot]?.asFile() is StdioFileEntry else { throw WASIAbi.Errno.ENOTSUP }
                        }
                    }
                    let slots = table.slots.filter { exact || $0 >= 3 }.sorted()
                    if !exact && table.usesDirectoryGrants {
                        // Without a directory the receiving extra-slot install cannot
                        // distinguish this table from one using legacy path fallbacks.
                        let carriesConfinement = slots.contains { slot in
                            if case .directory = table[slot] { return true }
                            return false
                        }
                        guard carriesConfinement else { throw WASIAbi.Errno.ENOTSUP }
                    }
                    let processRoot = table.processRootDirectory
                    guard slots.count + (processRoot == nil ? 0 : 1) <= 256 else { throw WASIAbi.Errno.E2BIG }
                    var sources = try slots.map { slot -> InheritedDescriptor in
                        guard slot <= UInt32(Int32.max), let entry = table[slot] else { throw WASIAbi.Errno.ENOTSUP }
                        let source: CInt
                        let kind: InheritedDescriptor.Kind
                        let guestAccess: FileAccessMode?
                        switch entry {
                        case .file(let file as FdWASIFile) where exact || file is RegularFileEntry:
                            // A snapshot restores a generic file and would lose the guest terminal type.
                            guard (file as? RegularFileEntry)?.isEmulatedTerminal != true else { throw WASIAbi.Errno.ENOTSUP }
                            source = file.fd.rawValue
                            let hostAccess = try Self.transferableFileMode(source, slot: slot, allowStreamSocket: exact)
                            guard exact ? hostAccess.isSuperset(of: file.accessMode) : hostAccess == file.accessMode else {
                                throw WASIAbi.Errno.ENOTSUP
                            }
                            guestAccess = exact ? file.accessMode : nil
                            kind = .file
                        case .directory(let directory as DirEntry):
                            #if os(iOS)
                                // A held descriptor cannot represent legacy
                                // path fallbacks or the synthetic tty.
                                guard directory.confinesPaths else { throw WASIAbi.Errno.ENOTSUP }
                            #endif
                            source = directory.fd.rawValue
                            guard try Self.transferableType(source) == S_IFDIR else { throw WASIAbi.Errno.ENOTDIR }
                            kind = .directory(preopen: directory.preopenPath)
                            guestAccess = nil
                        default:
                            throw WASIAbi.Errno.ENOTSUP
                        }
                        var result = InheritedDescriptor(
                            descriptor: source, slot: slot, closeOnExec: table.closeOnExec.contains(slot),
                            kind: kind, guestAccess: guestAccess)
                        if let file = entry.asFile() {
                            result.allowsPermissionChanges = (file as? RegularFileEntry)?.allowsPermissionChanges ?? false
                        }
                        return result
                    }
                    if let processRoot {
                        sources.append(
                            .init(
                                descriptor: processRoot.rawValue, slot: Self.processRootRecordSlot,
                                closeOnExec: false, kind: .directory(preopen: "/")))
                    }
                    for entry in sources {
                        let fd = try valueOrErrno { fcntl(entry.descriptor, F_DUPFD_CLOEXEC, 5) }
                        var copy = InheritedDescriptor(
                            descriptor: fd, slot: entry.slot, closeOnExec: entry.closeOnExec,
                            kind: entry.kind, guestAccess: entry.guestAccess)
                        copy.allowsPermissionChanges = entry.allowsPermissionChanges
                        copies.append(copy)
                    }
                    if includeWorkingDirectory, let fd = table.processWorkingDirectory {
                        workingDirectory = try valueOrErrno { fcntl(fd.rawValue, F_DUPFD_CLOEXEC, 5) }
                    }
                }
                return try body(copies, workingDirectory)
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    #if canImport(Darwin)
        fileprivate static func nativeStat(_ fd: CInt) throws -> Darwin.stat {
            var attributes = stat()
            try valueOrErrno { Darwin.fstat(fd, &attributes) }
            return attributes
        }

        private static func transferableType(_ fd: CInt) throws -> mode_t {
            try nativeStat(fd).st_mode & S_IFMT
        }

        private static func transferableFileMode(_ fd: CInt, slot: UInt32, allowStreamSocket: Bool) throws -> FileAccessMode {
            let type: mode_t
            do {
                type = try transferableType(fd)
            } catch let error as WASIAbi.Errno where (error == .EPERM || error == .EACCES) && (slot == 1 || slot == 2) {
                // ExtensionKit can deny metadata for an already-open output stream.
                // Writable Darwin descriptors cannot refer to directories.
                let flags = try valueOrErrno { fcntl(fd, F_GETFL) }
                let mode = flags & O_ACCMODE
                guard flags & O_EVTONLY == 0, mode == O_WRONLY || mode == O_RDWR else { throw error }
                var socketType: CInt = 0
                var socketTypeSize = socklen_t(MemoryLayout<CInt>.size)
                if getsockopt(fd, SOL_SOCKET, SO_TYPE, &socketType, &socketTypeSize) == 0 {
                    try validateTransferableSocket(fd, type: socketType, allowed: allowStreamSocket)
                } else if errno != ENOTSOCK {
                    throw error
                }
                return mode == O_WRONLY ? .write : [.read, .write]
            }
            switch type {
            case S_IFREG, S_IFCHR, S_IFIFO: break
            case S_IFSOCK where allowStreamSocket:
                var type: CInt = 0
                var typeSize = socklen_t(MemoryLayout<CInt>.size)
                try valueOrErrno { getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &typeSize) }
                try validateTransferableSocket(fd, type: type, allowed: allowStreamSocket)
            default: throw WASIAbi.Errno.ENOTSUP
            }
            let flags = try valueOrErrno { fcntl(fd, F_GETFL) }
            switch flags & O_ACCMODE {
            case O_RDONLY: return .read
            case O_WRONLY: return .write
            case O_RDWR: return [.read, .write]
            default: throw WASIAbi.Errno.ENOTSUP
            }
        }

        private static func validateTransferableSocket(_ fd: CInt, type: CInt, allowed: Bool) throws {
            guard allowed, type == SOCK_STREAM else { throw WASIAbi.Errno.ENOTSUP }
            var peer = sockaddr()
            var peerSize = socklen_t(MemoryLayout<sockaddr>.size)
            guard getpeername(fd, &peer, &peerSize) == 0, peer.sa_family == sa_family_t(AF_UNIX) else {
                throw WASIAbi.Errno.ENOTSUP
            }
        }
    #endif

}

extension WASIImplementation {
    /// Resolve leading literal parent steps only for the retained cwd. The
    /// remaining path is still resolved beneath the admitted directory.
    func withProcessParentPath<Result>(
        directory slot: UInt32, path: String, _ body: (FileDescriptor, String) throws -> Result
    ) throws -> Result? {
        #if (os(macOS) || os(iOS)) && FileSystem
            guard #available(macOS 26, iOS 26, *), let route = processParentRoute(directory: slot, path: path) else {
                return nil
            }
            return try withDescriptorTransfer {
                let resolved: FileDescriptor? = try fdTable.withLock { table in
                    guard let root = table.processRootDirectory else { return nil }
                    guard !table.isClosed, let cwd = table.processWorkingDirectory else { throw WASIAbi.Errno.EBADF }
                    guard !path.utf8.contains(0) else { throw WASIAbi.Errno.EINVAL }
                    return try resolveProcessParent(root: root, cwd: cwd, steps: route.steps)
                }
                guard let resolved else { return nil }
                defer { try? resolved.close() }
                return try body(resolved, route.remainder)
            }
        #else
            return nil
        #endif
    }

    /// Resolve both operands from a single owned snapshot when either uses a
    /// retained cwd parent. Ordinary Preview 1 rename keeps its existing path.
    func renameThroughProcessParent(oldFd: UInt32, oldPath: String, newFd: UInt32, newPath: String) throws -> Bool {
        #if (os(macOS) || os(iOS)) && FileSystem
            guard #available(macOS 26, iOS 26, *) else { return false }
            let sourceRoute = processParentRoute(directory: oldFd, path: oldPath)
            let destinationRoute = processParentRoute(directory: newFd, path: newPath)
            guard sourceRoute != nil || destinationRoute != nil else { return false }
            return try withDescriptorTransfer {
                var copies: [UInt32: DirEntry] = [:]
                var parents: [Int: FileDescriptor] = [:]
                defer {
                    for directory in copies.values { try? directory.fd.close() }
                    for parent in parents.values { try? parent.close() }
                }
                let snapshot: (root: FileDescriptor, cwd: FileDescriptor, source: DirEntry, destination: DirEntry)? =
                    try fdTable.withLock { table in
                        guard table.processRootDirectory != nil else { return nil }
                        guard !table.isClosed else { throw WASIAbi.Errno.EBADF }
                        guard sourceRoute == nil || !oldPath.utf8.contains(0),
                            destinationRoute == nil || !newPath.utf8.contains(0)
                        else { throw WASIAbi.Errno.EINVAL }
                        func duplicateDirectory(_ slot: UInt32) throws -> DirEntry {
                            if let existing = copies[slot] { return existing }
                            guard let directory = try table.pathDirectory(fd: slot) as? DirEntry else { throw WASIAbi.Errno.EBADF }
                            let fd = try valueOrErrno { fcntl(directory.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
                            let copy = DirEntry(
                                preopenPath: directory.preopenPath, fd: FileDescriptor(rawValue: fd),
                                confinesPaths: directory.confinesPaths, isHostRoot: directory.isHostRoot)
                            copies[slot] = copy
                            return copy
                        }
                        return (
                            try duplicateDirectory(WASIBridgeToHost.processRootSelector).fd,
                            try duplicateDirectory(FdTable.processCwdSelector).fd,
                            try duplicateDirectory(oldFd), try duplicateDirectory(newFd)
                        )
                    }
                guard let snapshot else { return false }
                func resolve(_ route: ProcessParentRoute?, directory: DirEntry, path: String) throws -> (DirEntry, String) {
                    guard let route else { return (directory, path) }
                    let parent: FileDescriptor
                    if let existing = parents[route.steps] {
                        parent = existing
                    } else {
                        parent = try resolveProcessParent(root: snapshot.root, cwd: snapshot.cwd, steps: route.steps)
                        parents[route.steps] = parent
                    }
                    return (DirEntry(preopenPath: nil, fd: parent, confinesPaths: true, usesProcessParentLookup: true), route.remainder)
                }
                let (source, sourcePath) = try resolve(sourceRoute, directory: snapshot.source, path: oldPath)
                let (destination, destinationPath) = try resolve(destinationRoute, directory: snapshot.destination, path: newPath)
                try source.rename(from: sourcePath, toDir: destination, to: destinationPath)
                return true
            }
        #else
            return false
        #endif
    }

    #if (os(macOS) || os(iOS)) && FileSystem
        private typealias ProcessParentRoute = (steps: Int, remainder: String)

        private func processParentRoute(directory slot: UInt32, path: String) -> ProcessParentRoute? {
            let bytes = path.utf8
            guard slot == FdTable.processCwdSelector, bytes.first == UInt8(ascii: ".") else { return nil }
            var components = bytes.split(separator: UInt8(ascii: "/"))[...]
            var steps = 0
            while let next = components.first {
                if next.elementsEqual([0x2E, 0x2E]) {
                    steps += 1
                } else if !next.elementsEqual([0x2E]) {
                    break
                }
                components.removeFirst()
            }
            guard steps > 0 else { return nil }
            let remainder = components.first.map { String(decoding: bytes[$0.startIndex...], as: UTF8.self) } ?? "."
            return (steps, remainder)
        }

        @available(macOS 26, iOS 26, *)
        private func resolveProcessParent(root: FileDescriptor, cwd: FileDescriptor, steps: Int) throws -> FileDescriptor {
            let rootIdentity = try WASIBridgeToHost.nativeStat(root.rawValue)
            var current = try WASIBridgeToHost.reopenProcessDirectory(root: root.rawValue, directory: cwd.rawValue).fd
            do {
                for _ in 0..<steps {
                    let identity = try WASIBridgeToHost.nativeStat(current)
                    guard identity.st_dev != rootIdentity.st_dev || identity.st_ino != rootIdentity.st_ino else {
                        throw WASIAbi.Errno.EPERM
                    }
                    // Use the live parent only after the kernel admits the same object beneath the held root.
                    let parent = try valueOrErrno { Darwin.openat(current, "..", O_SEARCH | O_CLOEXEC) }
                    defer { _ = Darwin.close(parent) }
                    let verified = try WASIBridgeToHost.reopenProcessDirectory(root: root.rawValue, directory: parent)
                    _ = Darwin.close(current)
                    current = verified.fd
                }
                return FileDescriptor(rawValue: current)
            } catch {
                _ = Darwin.close(current)
                throw error
            }
        }
    #endif
}
