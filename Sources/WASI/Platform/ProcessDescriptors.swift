#if canImport(Darwin)
    import Darwin
#endif

// The command bridge must mask pthread cancellation through each ownership
// transfer, including receipt of any returned raw host descriptor.
extension WASIBridgeToHost {
    /// An open native description projected into the guest descriptor namespace.
    /// The embedder keeps ownership of the incoming host descriptor.
    @_spi(WASIPlatform) public struct InheritedDescriptor: Sendable {
        public let descriptor: CInt
        public let slot: UInt32
        public let closeOnExec: Bool

        public init(descriptor: CInt, slot: UInt32, closeOnExec: Bool) {
            self.descriptor = descriptor
            self.slot = slot
            self.closeOnExec = closeOnExec
        }
    }

    /// Duplicate a native FD snapshot into vacant guest slots, atomically.
    /// This does not reconstruct WASI-specific rights, directory preopens,
    /// socket resources, or closures belonging to another WASI instance.
    @_spi(WASIPlatform) public func installInheritedProcessDescriptors(_ inherited: [InheritedDescriptor]) throws {
        #if canImport(Darwin)
            guard inherited.count <= 256 else { throw WASIAbi.Errno.E2BIG }
            try withDescriptorTransfer {
                try underlying.fdTable.withLock { table in
                    var prepared: [(UInt32, RegularFileEntry, Bool)] = []
                    var seen: Set<UInt32> = []
                    do {
                        for item in inherited {
                            guard item.slot <= UInt32(Int32.max), seen.insert(item.slot).inserted else {
                                throw WASIAbi.Errno.EINVAL
                            }
                            guard table[item.slot] == nil else { throw WASIAbi.Errno.EBUSY }
                            let accessMode = try Self.transferableFileMode(item.descriptor)
                            let fd = try valueOrErrno { fcntl(item.descriptor, F_DUPFD_CLOEXEC, 5) }
                            prepared.append((item.slot, RegularFileEntry(
                                fd: FileDescriptor(rawValue: fd), accessMode: accessMode), item.closeOnExec))
                        }
                    } catch {
                        for (_, entry, _) in prepared { _ = Darwin.close(entry.fd.rawValue) }
                        throw error
                    }
                    for (slot, entry, closeOnExec) in prepared {
                        table[slot] = .file(entry)
                        if closeOnExec { table.closeOnExec.insert(slot) }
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
    /// Directory preopens and other capabilities not representable on this wire
    /// are refused, not dropped or reconstructed from paths.
    @_spi(WASIPlatform) public func withExtraProcessDescriptors<Result>(
        _ body: ([InheritedDescriptor]) throws -> Result
    ) throws -> Result {
        #if canImport(Darwin)
            try withDescriptorTransfer {
                var copies: [InheritedDescriptor] = []
                defer { for entry in copies { _ = Darwin.close(entry.descriptor) } }
                try underlying.fdTable.withLock { table in
                    let slots = table.slots.filter { $0 >= 3 }.sorted()
                    guard slots.count <= 256 else { throw WASIAbi.Errno.E2BIG }
                    let sources = try slots.map { slot -> InheritedDescriptor in
                        guard slot <= UInt32(Int32.max),
                            let file = table[slot]?.asFile() as? RegularFileEntry,
                            try Self.transferableFileMode(file.fd.rawValue) == file.accessMode
                        else { throw WASIAbi.Errno.ENOTSUP }
                        return InheritedDescriptor(
                            descriptor: file.fd.rawValue, slot: slot, closeOnExec: table.closeOnExec.contains(slot))
                    }
                    for entry in sources {
                        let fd = try valueOrErrno { fcntl(entry.descriptor, F_DUPFD_CLOEXEC, 5) }
                        copies.append(InheritedDescriptor(descriptor: fd, slot: entry.slot, closeOnExec: entry.closeOnExec))
                    }
                }
                return try body(copies)
            }
        #else
            throw WASIAbi.Errno.ENOTSUP
        #endif
    }

    #if canImport(Darwin)
        private static func transferableFileMode(_ fd: CInt) throws -> FileAccessMode {
            var attributes = stat()
            try valueOrErrno { Darwin.fstat(fd, &attributes) }
            switch attributes.st_mode & S_IFMT {
            case S_IFREG, S_IFCHR, S_IFIFO: break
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
            let displaced = try underlying.fdTable.withLock { table -> (any WASIEntry)? in
                guard let original = table[source] else { throw WASIAbi.Errno.EBADF }
                guard source != target else { return nil }
                guard let file = original.asFile() as? any FdWASIFile else { throw WASIAbi.Errno.ENOTSUP }
                let fd = try valueOrErrno { fcntl(file.fd.rawValue, F_DUPFD_CLOEXEC, 5) }
                let prior = table[target]?.asEntry()
                table[target] = .file(RegularFileEntry(fd: FileDescriptor(rawValue: fd), accessMode: file.accessMode))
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
