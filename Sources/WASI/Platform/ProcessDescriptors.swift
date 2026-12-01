#if canImport(Darwin)
    import Darwin
#endif

// The command bridge must mask pthread cancellation through each ownership
// transfer, including receipt of any returned raw host descriptor.
extension WASIBridgeToHost {
    /// A distinguished directory argument for path operations, not an FD slot.
    @_spi(WASIPlatform) public static let processWorkingDirectorySlot = FdTable.processDirectorySlot

    @_spi(WASIPlatform) public var hasProcessWorkingDirectory: Bool {
        underlying.fdTable.withLock { $0.processDirectory != nil }
    }

    /// Initialize the private cwd from a borrowed, already open directory.
    /// The caller keeps ownership of the original descriptor.
    @_spi(WASIPlatform) public func installProcessWorkingDirectory(_ descriptor: CInt) throws {
        #if canImport(Darwin) && FileSystem
            try withDescriptorTransfer {
                guard try Self.fileType(descriptor) == S_IFDIR else { throw WASIAbi.Errno.ENOTDIR }
                let fd = try valueOrErrno { fcntl(descriptor, F_DUPFD_CLOEXEC, 5) }
                let directory = ProcessWorkingDirectory(fd: FileDescriptor(rawValue: fd))
                underlying.fdTable.withLock { $0.processDirectory = directory }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Resolve a new confined cwd through an open directory capability. A
    /// failure leaves the previous cwd untouched; closing `slot` has no effect
    /// on the new cwd. `slot` may be the distinguished cwd directory argument.
    @_spi(WASIPlatform) public func changeProcessDirectory(directory slot: UInt32, path: String) throws {
        #if canImport(Darwin) && FileSystem
            guard !path.isEmpty else { throw WASIAbi.Errno.ENOENT }
            guard !path.utf8.contains(0) else { throw WASIAbi.Errno.EINVAL }
            try withDescriptorTransfer {
                let base = try underlying.fdTable.withLock { try Self.duplicateProcessDirectory(in: $0, slot: slot) }
                defer { _ = Darwin.close(base) }
                let opened = try SandboxPrimitives.openAt(
                    start: FileDescriptor(rawValue: base), path: GuestPath(path),
                    mode: .readOnly, options: [.directory, .nonBlocking], permissions: [])
                defer { try? opened.close() }
                let fd = try valueOrErrno { fcntl(opened.rawValue, F_DUPFD_CLOEXEC, 5) }
                let directory = ProcessWorkingDirectory(fd: FileDescriptor(rawValue: fd))
                underlying.fdTable.withLock { $0.processDirectory = directory }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// An open native description projected into the guest descriptor namespace.
    /// The embedder keeps ownership of the incoming host descriptor.
    @_spi(WASIPlatform) public struct InheritedDescriptor: Sendable {
        public enum Kind: Sendable {
            case file
            /// The optional preopen name is only a guest namespace label.
            case directory(preopen: String?)
        }

        public let descriptor: CInt
        public let slot: UInt32
        public let closeOnExec: Bool
        public let kind: Kind
        /// May narrow the open description (e.g. read-only stdin on a socket).
        public let guestAccess: FileAccessMode?
        fileprivate let isEmulatedTerminal: Bool

        public init(descriptor: CInt, slot: UInt32, closeOnExec: Bool, kind: Kind = .file) {
            self.init(descriptor: descriptor, slot: slot, closeOnExec: closeOnExec, kind: kind, guestAccess: nil)
        }

        public init(descriptor: CInt, slot: UInt32, closeOnExec: Bool, kind: Kind, guestAccess: FileAccessMode?) {
            self.init(descriptor: descriptor, slot: slot, closeOnExec: closeOnExec,
                      kind: kind, guestAccess: guestAccess, isEmulatedTerminal: false)
        }

        fileprivate init(descriptor: CInt, slot: UInt32, closeOnExec: Bool, kind: Kind,
                         guestAccess: FileAccessMode?, isEmulatedTerminal: Bool) {
            self.descriptor = descriptor
            self.slot = slot
            self.closeOnExec = closeOnExec
            self.kind = kind
            self.guestAccess = guestAccess
            self.isEmulatedTerminal = isEmulatedTerminal
        }
    }

    /// Duplicate a native FD snapshot into vacant guest slots, atomically.
    /// Accepts only the built-in file and directory capability representations.
    @_spi(WASIPlatform) public func installInheritedProcessDescriptors(_ inherited: [InheritedDescriptor]) throws {
        #if canImport(Darwin)
            guard inherited.count <= 256 else { throw WASIAbi.Errno.E2BIG }
            try withDescriptorTransfer {
                try underlying.fdTable.withLock { table in
                    var seen: Set<UInt32> = []
                    for item in inherited {
                        guard item.slot < Self.processWorkingDirectorySlot, seen.insert(item.slot).inserted else {
                            throw WASIAbi.Errno.EINVAL
                        }
                        guard table[item.slot] == nil else { throw WASIAbi.Errno.EBUSY }
                        // Validate all native descriptor numbers before any dup
                        // can fill a hole in the host table.
                        try valueOrErrno { fcntl(item.descriptor, F_GETFD) }
                    }
                    var prepared: [(slot: UInt32, entry: FdEntry, fd: CInt, closeOnExec: Bool)] = []
                    do {
                        for item in inherited {
                            let entry: FdEntry
                            let fd: CInt
                            switch item.kind {
                            case .file:
                                let hostAccess = try Self.transferableFileMode(item.descriptor)
                                let accessMode = item.guestAccess ?? hostAccess
                                guard hostAccess.isSuperset(of: accessMode) else { throw WASIAbi.Errno.ENOTSUP }
                                fd = try valueOrErrno { fcntl(item.descriptor, F_DUPFD_CLOEXEC, 5) }
                                entry = .file(RegularFileEntry(fd: FileDescriptor(rawValue: fd), accessMode: accessMode,
                                                               isEmulatedTerminal: item.isEmulatedTerminal))
                            case .directory(let label):
                                guard item.guestAccess == nil else { throw WASIAbi.Errno.EINVAL }
                                guard try Self.fileType(item.descriptor) == S_IFDIR else { throw WASIAbi.Errno.ENOTDIR }
                                fd = try valueOrErrno { fcntl(item.descriptor, F_DUPFD_CLOEXEC, 5) }
                                entry = .directory(DirEntry(preopenPath: label, fd: FileDescriptor(rawValue: fd), confinesPaths: true))
                            }
                            prepared.append((item.slot, entry, fd, item.closeOnExec))
                        }
                    } catch {
                        for item in prepared { _ = Darwin.close(item.fd) }
                        throw error
                    }
                    for item in prepared {
                        table[item.slot] = item.entry
                        if item.closeOnExec { table.closeOnExec.insert(item.slot) }
                    }
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Borrow one coherent snapshot of every extra slot for synchronous handoff.
    /// Descriptors are valid only during `body`. No table lock is held there.
    /// The embedder must use its cancellation-safe command boundary around `body`.
    /// Directory preopens retain the open capability and its guest label; no
    /// path is reopened. Other resources are refused, not silently omitted.
    @_spi(WASIPlatform) public func withExtraProcessDescriptors<Result>(
        _ body: ([InheritedDescriptor]) throws -> Result
    ) throws -> Result {
        try withProcessDescriptorCopies(.extra) { entries, _ in try body(entries) }
    }

    /// Borrow the complete live table and its private cwd as one snapshot.
    /// Closed slots remain absent; guest access mode can be narrower than the
    /// native description. Copies are valid only for the synchronous callback.
    @_spi(WASIPlatform) public func withProcessDescriptorSnapshot<Result>(
        _ body: ([InheritedDescriptor], CInt) throws -> Result
    ) throws -> Result {
        try withProcessDescriptorCopies(.complete, body)
    }

    private enum ProcessDescriptorScope { case extra, complete, exec }

    private func withProcessDescriptorCopies<Result>(_ scope: ProcessDescriptorScope,
        _ body: ([InheritedDescriptor], CInt) throws -> Result
    ) throws -> Result {
        #if canImport(Darwin)
            try withDescriptorTransfer {
                var copies: [InheritedDescriptor] = []
                var cwd: CInt = -1
                defer {
                    if cwd >= 0 { _ = Darwin.close(cwd) }
                    for entry in copies { _ = Darwin.close(entry.descriptor) }
                }
                try underlying.fdTable.withLock { table in
                    let sources = try Self.processDescriptorSources(in: table, scope: scope)
                    if scope == .complete {
                        cwd = try Self.duplicateProcessDirectory(in: table, slot: Self.processWorkingDirectorySlot)
                    }
                    for entry in sources {
                        let fd = try valueOrErrno { fcntl(entry.descriptor, F_DUPFD_CLOEXEC, 5) }
                        copies.append(InheritedDescriptor(descriptor: fd, slot: entry.slot,
                            closeOnExec: entry.closeOnExec, kind: entry.kind, guestAccess: entry.guestAccess))
                    }
                }
                return try body(copies, cwd)
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Prepare the descriptor table for a new image in the same worker. The
    /// old image still owns its table and may continue if preparation fails.
    /// Stdio and preopens are inherited in their exact slots; closed and
    /// CLOEXEC slots stay vacant. The caller owns and must close the result.
    @_spi(WASIPlatform) public func makeProcessExecBridge(
        args: [String], environmentEntries: [String]
    ) throws -> WASIBridgeToHost {
        #if canImport(Darwin)
            try withDescriptorTransfer {
                let fs = underlying.fileSystem
                let replacement = try WASIBridgeToHost(args: args, environmentEntries: environmentEntries,
                                                       fileSystemOptions: .custom { fs })
                do {
                    // The replacement is private. Copy directly from the locked
                    // source into it, with no callback or RPC holding either lock.
                    try underlying.fdTable.withLock { table in
                        try replacement.installInheritedProcessDescriptors(Self.processDescriptorSources(in: table, scope: .exec))
                        replacement.underlying.fdTable.withLock { $0.processDirectory = table.processDirectory }
                    }
                    return replacement
                } catch {
                    try? replacement.close()
                    throw error
                }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    #if canImport(Darwin)
        private static func processDescriptorSources(in table: FdTable, scope: ProcessDescriptorScope) throws -> [InheritedDescriptor] {
            let slots = table.slots.filter { slot in
                switch scope {
                case .extra: slot >= 3
                case .complete: true
                case .exec: !table.closeOnExec.contains(slot)
                }
            }.sorted()
            guard slots.count <= 256 else { throw WASIAbi.Errno.E2BIG }
            return try slots.map { slot in
                guard slot <= UInt32(Int32.max), let entry = table[slot] else { throw WASIAbi.Errno.ENOTSUP }
                let fd: CInt
                let kind: InheritedDescriptor.Kind
                let guestAccess: FileAccessMode?
                let isEmulatedTerminal: Bool
                switch entry {
                case .file(let file as any FdWASIFile):
                    fd = file.fd.rawValue
                    let hostAccess = try transferableFileMode(fd)
                    guard scope == .extra ? hostAccess == file.accessMode : hostAccess.isSuperset(of: file.accessMode) else {
                        throw WASIAbi.Errno.ENOTSUP
                    }
                    guestAccess = scope == .extra ? nil : file.accessMode
                    kind = .file
                    isEmulatedTerminal = file.isEmulatedTerminal
                case .directory(let directory as DirEntry):
                    fd = directory.fd.rawValue
                    guard try fileType(fd) == S_IFDIR else { throw WASIAbi.Errno.ENOTDIR }
                    kind = .directory(preopen: directory.preopenPath)
                    guestAccess = nil
                    isEmulatedTerminal = false
                default:
                    throw WASIAbi.Errno.ENOTSUP
                }
                return InheritedDescriptor(
                    descriptor: fd, slot: slot, closeOnExec: table.closeOnExec.contains(slot),
                    kind: kind, guestAccess: guestAccess, isEmulatedTerminal: isEmulatedTerminal)
            }
        }
    #endif

    /// Borrow an executable image opened within a built-in guest directory.
    /// The caller resolves the virtual cwd or preopen to a guest slot and
    /// supplies a relative path. Lookup never consults the host cwd. The image
    /// must be a regular file marked executable; format validation belongs to
    /// the caller, which must read this descriptor instead of reopening a path.
    @_spi(WASIPlatform) public func withProcessExecutable<Result>(
        directory slot: UInt32, path: String, _ body: (CInt) throws -> Result
    ) throws -> Result {
        #if canImport(Darwin) && FileSystem
            guard !path.isEmpty else { throw WASIAbi.Errno.ENOENT }
            guard !path.utf8.contains(0) else { throw WASIAbi.Errno.EINVAL }
            return try withDescriptorTransfer {
                let (directory, legacyRoot) = try underlying.fdTable.withLock { table in
                    let entry = try Self.processDirectory(in: table, slot: slot)
                    let copy = try valueOrErrno { fcntl(entry.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
                    return (FileDescriptor(rawValue: copy), entry.preopenPath == "/" && !entry.confinesPaths)
                }
                defer { try? directory.close() }
                let guestPath = GuestPath(path)
                guard !guestPath.isAbsolute else { throw WASIAbi.Errno.EPERM }
                // Nonblocking prevents a FIFO from hanging admission before
                // we can inspect the opened file's type.
                var options: FileDescriptor.OpenOptions = [.nonBlocking]
                if path.hasSuffix("/") { options.insert(.directory) }
                let fd: FileDescriptor
                if legacyRoot && Self.isIOSHostRoot(directory) {
                    // iOS permits lookup of a file in the app's container
                    // without granting a readable FD for each ancestor (e.g.
                    // /private). Let the kernel walk from the verified root,
                    // never from the ambient cwd or a confined preopen.
                    fd = try directory.open(at: path, .readOnly, options: options, permissions: [])
                } else {
                    fd = try SandboxPrimitives.openAt(start: directory, path: guestPath,
                                                      mode: .readOnly, options: options, permissions: [])
                }
                defer { try? fd.close() }
                var attributes = stat()
                try valueOrErrno { Darwin.fstat(fd.rawValue, &attributes) }
                guard attributes.st_mode & S_IFMT == S_IFREG, attributes.st_mode & 0o111 != 0 else {
                    throw WASIAbi.Errno.EACCES
                }
                try valueOrErrno { fcntl(fd.rawValue, F_SETFD, FD_CLOEXEC) }
                return try body(fd.rawValue)
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    #if canImport(Darwin)
        private static func duplicateProcessDirectory(in table: FdTable, slot: UInt32) throws -> CInt {
            let directory = try processDirectory(in: table, slot: slot)
            return try valueOrErrno { fcntl(directory.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
        }

        private static func processDirectory(in table: FdTable, slot: UInt32) throws -> DirEntry {
            if slot == processWorkingDirectorySlot {
                guard let cwd = table.processDirectory else { throw WASIAbi.Errno.EBADF }
                return cwd.entry
            }
            guard let entry = table[slot] else { throw WASIAbi.Errno.EBADF }
            guard case .directory(let candidate) = entry else { throw WASIAbi.Errno.ENOTDIR }
            guard let builtin = candidate as? DirEntry else { throw WASIAbi.Errno.ENOTSUP }
            return builtin
        }

        private static func isIOSHostRoot(_ fd: FileDescriptor) -> Bool {
            #if os(iOS)
                var directory = stat()
                var root = stat()
                return Darwin.fstat(fd.rawValue, &directory) == 0 && fstatat(AT_FDCWD, "/", &root, AT_SYMLINK_NOFOLLOW) == 0
                    && directory.st_dev == root.st_dev && directory.st_ino == root.st_ino
            #else
                return false
            #endif
        }

        private static func fileType(_ fd: CInt) throws -> mode_t {
            var attributes = stat()
            try valueOrErrno { Darwin.fstat(fd, &attributes) }
            return attributes.st_mode & S_IFMT
        }

        private static func transferableFileMode(_ fd: CInt) throws -> FileAccessMode {
            switch try fileType(fd) {
            case S_IFREG, S_IFCHR, S_IFIFO, S_IFSOCK: break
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
    #endif

    /// Internal process metadata, independent of Preview 1 fdstat flags.
    @_spi(WASIPlatform) public func processCloseOnExec(_ slot: UInt32) throws -> Bool {
        try processDescriptorFlags(slot, value: -1) == 1
    }

    /// Query (-1) or change (0/1) the per-slot flag; status flags are independent.
    @_spi(WASIPlatform) public func processDescriptorFlags(_ slot: UInt32, value: Int32) throws -> Int32 {
        try underlying.fdTable.withLock { table in
            guard table[slot] != nil else { throw WASIAbi.Errno.EBADF }
            switch value {
            case -1: return table.closeOnExec.contains(slot) ? 1 : 0
            case 0: table.closeOnExec.remove(slot)
            case 1: table.closeOnExec.insert(slot)
            default: throw WASIAbi.Errno.EINVAL
            }
            return 0
        }
    }

    /// Install the two owned ends of a pipe in the guest's actual Preview 1 table.
    @_spi(WASIPlatform) public func createProcessPipe() throws -> (read: Int32, write: Int32) {
        #if canImport(Darwin)
            try underlying.fdTable.withLock { table in
                let read = try firstFreeProcessDescriptor(in: table)
                let write = try firstFreeProcessDescriptor(in: table, excluding: read)
                var pair: [CInt] = [-1, -1]
                try valueOrErrno { Darwin.pipe(&pair) }
                do {
                    for index in pair.indices {
                        let fd = pair[index]
                        // a-Shell's WASI layer reserves host fd 4 for /dev/tty.
                        if fd < 5 {
                            pair[index] = try valueOrErrno { fcntl(fd, F_DUPFD_CLOEXEC, 5) }
                            _ = Darwin.close(fd)
                        } else {
                            try valueOrErrno { fcntl(fd, F_SETFD, FD_CLOEXEC) }
                        }
                    }
                    try valueOrErrno { fcntl(pair[1], F_SETNOSIGPIPE, 1) }
                } catch {
                    for fd in pair { _ = Darwin.close(fd) }
                    throw error
                }
                table[read] = .file(RegularFileEntry(fd: FileDescriptor(rawValue: pair[0]), accessMode: .read))
                table[write] = .file(RegularFileEntry(fd: FileDescriptor(rawValue: pair[1]), accessMode: .write))
                return (Int32(read), Int32(write))
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// POSIX `dup2` in the guest namespace. This never moves or consumes `source`.
    @_spi(WASIPlatform) public func duplicateProcessDescriptor(_ source: UInt32, to target: UInt32) throws {
        #if canImport(Darwin)
            guard target != Self.processWorkingDirectorySlot else { throw WASIAbi.Errno.EBADF }
            let displaced = try underlying.fdTable.withLock { table -> (any WASIEntry)? in
                guard let original = table[source] else { throw WASIAbi.Errno.EBADF }
                guard source != target else { return nil }
                guard let file = original.asFile() as? any FdWASIFile else { throw WASIAbi.Errno.ENOTSUP }
                let fd = try valueOrErrno { fcntl(file.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
                let prior = table[target]?.asEntry()
                table[target] = .file(RegularFileEntry(fd: FileDescriptor(rawValue: fd), accessMode: file.accessMode,
                                                       isEmulatedTerminal: file.isEmulatedTerminal))
                return prior
            }
            // POSIX does not report an error closing the displaced descriptor.
            if let displaced, !displaced.isBorrowed, displaced.hostFileDescriptor != 4 {
                try? displaced.close()
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    /// Check whether the guest has a descriptor before applying a spawn action.
    @_spi(WASIPlatform) public func containsProcessDescriptor(_ descriptor: UInt32) -> Bool {
        underlying.fdTable.withLock { $0[descriptor] != nil }
    }

    /// Duplicate a guest file for one child stdio stream. The caller owns the result.
    @_spi(WASIPlatform) public func duplicateProcessHostDescriptor(_ descriptor: UInt32, writing: Bool) throws -> CInt {
        #if canImport(Darwin)
            try underlying.fdTable.withLock { table in
                guard let entry = table[descriptor] else { throw WASIAbi.Errno.EBADF }
                guard let file = entry.asFile() as? any FdWASIFile else { throw WASIAbi.Errno.ENOTSUP }
                guard file.accessMode.contains(writing ? .write : .read) else { throw WASIAbi.Errno.EBADF }
                return try valueOrErrno { fcntl(file.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    private func firstFreeProcessDescriptor(in table: FdTable, excluding: UInt32? = nil) throws -> UInt32 {
        for descriptor in 0...UInt32(Int32.max) where descriptor != excluding && table[descriptor] == nil {
            return descriptor
        }
        throw WASIAbi.Errno.EMFILE
    }
}
