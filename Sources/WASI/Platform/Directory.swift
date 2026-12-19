import Foundation
import WasmTypes

#if os(iOS)
    import Darwin

    private typealias OpenNullDevice = @convention(c) (CInt, UnsafeMutablePointer<CInt>) -> CInt
    private func nullDeviceCallback(_ name: String) -> OpenNullDevice? {
        dlsym(UnsafeMutableRawPointer(bitPattern: -2), name).map { unsafeBitCast($0, to: OpenNullDevice.self) }
    }
    private let openWorkerNullDevice = nullDeviceCallback("herdr_worker_open_null_device")
    private let openSceneNullDevice = nullDeviceCallback("ashell_scene_open_null_device")
#endif

struct DirEntry {
    let preopenPath: String?
    let fd: FileDescriptor
    var confinesPaths = false
    var isHostRoot = false
    var usesProcessParentLookup = false
}

extension DirEntry: WASIDir, FdWASIEntry {
    #if os(iOS)
        func isSyntheticTTY(path: String) -> Bool {
            guard !confinesPaths else { return false }
            return (preopenPath == "/dev" && path == "tty") || (preopenPath == "/" && (path == "dev/tty" || path == "/dev/tty"))
        }
    #endif

    private func operationParent(path: String, ignoreTrailingSlash: Bool = false) throws -> SplitPath {
        #if (os(macOS) || os(iOS)) && FileSystem
            if #available(macOS 26, iOS 26, *), usesProcessParentLookup {
                return try SandboxPrimitives.openProcessParent(start: fd, path: path, ignoreTrailingSlash: ignoreTrailingSlash)
            }
        #endif
        return try SandboxPrimitives.openParent(start: fd, path: path)
    }

    func readlink(atPath path: String) throws -> [UInt8] {
        let leaf = try operationParent(path: path)
        return try leaf.withFields(SandboxPrimitives.readlink)
    }

    func openFile(
        symlinkFollow: Bool,
        path: String,
        oflags: WASIAbi.Oflags,
        accessMode: FileAccessMode,
        fdflags: WASIAbi.Fdflags,
        beneathPermissions: FileDescriptor.FilePermissions? = nil,
        forSpawn: Bool = false
    ) throws -> FileDescriptor {
        var options: FileDescriptor.OpenOptions = []
        if !symlinkFollow {
            options.insert(.noFollow)
        }

        if oflags.contains(.DIRECTORY) {
            options.insert(.directory)
        } else {
            // For regular file
            if oflags.contains(.CREAT) {
                options.insert(.create)
            }
            if oflags.contains(.EXCL) {
                options.insert(.exclusiveCreate)
            }
            if oflags.contains(.TRUNC) {
                options.insert(.truncate)
            }
        }

        // A trailing "/" is dropped by guest path parsing, but it means the
        // last component is expected to be a directory, so check it here
        // before parsing the path string.
        if SandboxPrimitives.pathHasTrailingSlash(path) {
            options.insert(.directory)
        }

        if fdflags.contains(.APPEND) {
            options.insert(.append)
        }

        let mode: FileDescriptor.AccessMode
        switch (accessMode.contains(.read), accessMode.contains(.write)) {
        case (true, true): mode = .readWrite
        case (true, false): mode = .readOnly
        case (false, true): mode = .writeOnly
        case (false, false):
            // If not opened for neither write nor read, set read mode by default
            // because underlying `openat` requires mode but WASI's
            // `path_open` can omit FD_READ.
            // https://man7.org/linux/man-pages/man2/open.2.html
            // > The argument flags must include one of the following access
            // > modes: O_RDONLY, O_WRONLY, or O_RDWR.  These request opening the
            // > file read-only, write-only, or read/write, respectively.
            mode = .readOnly
        }

        #if os(iOS)
            // A worker broker error must never fall back to the scene.
            let openNullDevice = openWorkerNullDevice ?? (forSpawn ? openSceneNullDevice : nil)
            let isNull = confinesPaths && preopenPath == "/" && (forSpawn
                ? GuestPath(path).components.filter { $0 != .currentDirectory } == [.regular("dev"), .regular("null")]
                : path == "dev/null" || path == "/dev/null")
            let nullOpenFlags: WASIAbi.Oflags = accessMode.contains(.write) ? [.CREAT, .TRUNC] : []
            let nullFdFlags: WASIAbi.Fdflags = accessMode.contains(.write) ? [.APPEND] : []
            let ordinaryNull = oflags.isSubset(of: nullOpenFlags) && fdflags.isSubset(of: nullFdFlags)
            if isNull, forSpawn, openNullDevice == nil { throw WASIAbi.Errno.ENOTSUP }
            if isNull, let openNullDevice, forSpawn || ordinaryNull {
                // Spawn must not fall through and create a file behind the device.
                if forSpawn {
                    if options.contains(.directory) || path.hasSuffix("/.") { throw WASIAbi.Errno.ENOTDIR }
                    if oflags.contains([.CREAT, .EXCL]) { throw WASIAbi.Errno.EEXIST }
                    guard oflags.isSubset(of: [.CREAT, .TRUNC]), fdflags.isSubset(of: [.APPEND, .NONBLOCK]) else {
                        throw WASIAbi.Errno.ENOTSUP
                    }
                }
                let access: CInt = mode == .readWrite ? O_RDWR : (mode == .writeOnly ? O_WRONLY : O_RDONLY)
                var opened: CInt = -1
                let error = openNullDevice(access, &opened)
                if error != 0 { throw _wasiError(fromErrno: error) }
                guard opened >= 0 else { throw WASIAbi.Errno.EIO }
                let device = FileDescriptor(rawValue: opened)
                if forSpawn, !fdflags.isEmpty {
                    do {
                        try device.setStatus(try device.status().union(fdflags.platformOpenOptions))
                    } catch {
                        throw CleanupFailure.preserving(error, cleanup: device.close)
                    }
                }
                return device
            }
            if !confinesPaths {
                if isSyntheticTTY(path: path) {
                    if oflags.contains(.DIRECTORY) { throw WASIAbi.Errno.ENOTDIR }
                    if oflags.contains([.CREAT, .EXCL]) { throw WASIAbi.Errno.EEXIST }
                    if !fdflags.subtracting(.APPEND).isEmpty { throw WASIAbi.Errno.ENOTSUP }
                    // CREAT, TRUNC and APPEND do not modify a terminal. Do not
                    // mutate the shared socket's open-file description.
                    typealias SessionTTY = @convention(c) () -> CInt
                    let global = UnsafeMutableRawPointer(bitPattern: -2)
                    let commandTTY = dlsym(global, "ios_getCommandTTY").map {
                        unsafeBitCast($0, to: SessionTTY.self)()
                    } ?? -1
                    let splitInput = dlsym(global, "ios_getSplitCommandTTYInput").map {
                        unsafeBitCast($0, to: SessionTTY.self)()
                    } ?? -1
                    // The cooked input relay owns the raw socket's read side.
                    // A single guest descriptor cannot represent both streams.
                    if splitInput >= 0, mode == .readWrite { throw WASIAbi.Errno.ENOTSUP }
                    var tty = splitInput >= 0 && mode == .readOnly ? splitInput : commandTTY
                    if tty < 0, mode == .readOnly, let symbol = dlsym(global, "ios_gettty") {
                        tty = unsafeBitCast(symbol, to: SessionTTY.self)()
                    }
                    guard tty >= 0 else { throw WASIAbi.Errno.ENXIO }
                    let flags = try valueOrErrno { fcntl(tty, F_GETFL) }
                    let access: CInt = mode == .readWrite ? O_RDWR : (mode == .writeOnly ? O_WRONLY : O_RDONLY)
                    // The app's input stream cannot acquire write rights just
                    // because the guest requested O_RDWR. Dash falls back to
                    // a live stdio TTY when the dedicated open is unavailable.
                    guard (flags & O_ACCMODE) == O_RDWR || (flags & O_ACCMODE) == access else {
                        throw WASIAbi.Errno.EACCES
                    }
                    return FileDescriptor(rawValue: try valueOrErrno { fcntl(tty, F_DUPFD_CLOEXEC, 5) })
                }
                let permissions = FileDescriptor.FilePermissions(rawValue: 0o644)
                if preopenPath == "/" && !path.hasPrefix("/") {
                    do {
                        return try FileDescriptor.open(path, mode, options: options, permissions: permissions)
                    } catch let error as WASIAbi.Errno {
                        guard error == .ENOENT else { throw error }
                    }
                }
                return try fd.open(at: path, mode, options: options, permissions: permissions)
            }
        #endif
        if confinesPaths { options.insert(.closeOnExec) }
        #if (os(macOS) || os(iOS)) && FileSystem
            // Preview 1 must be able to reopen what the process API created.
            // Walking each ancestor with O_RDONLY also requires directory listing rights.
            if #available(macOS 26, iOS 26, *), confinesPaths, beneathPermissions == nil {
                // A symlink can hide a terminal dot (alias -> d/.). Preserve the
                // walker's directory semantics for write and creation flags.
                if accessMode.contains(.write) || !oflags.isEmpty {
                    do {
                        return try SandboxPrimitives.openAt(
                            start: fd, path: GuestPath(path), mode: mode, options: options, permissions: .ownerReadWrite)
                    } catch WASIAbi.Errno.EACCES, WASIAbi.Errno.EPERM {
                        // A search-only ancestor can deny the walk. Let Darwin check the full path below.
                    }
                }
                // Preview 1 used to walk every component with O_NOFOLLOW when
                // following was disabled. Darwin's O_NOFOLLOW alone checks only the leaf.
                let target = path.isEmpty ? "." : path
                do {
                    return try fd.openBeneath(
                        at: target, mode, options: options, permissions: .ownerReadWrite, noFollowAny: !symlinkFollow)
                } catch WASIAbi.Errno.ENAMETOOLONG {
                    // A symlink can expand a short path beyond PATH_MAX. Walk it component by component below.
                }
            }
            if let beneathPermissions {
                guard #available(macOS 26, iOS 26, *) else { throw WASIAbi.Errno.ENOTSUP }
                // Even a nonblocking open can wake a waiting FIFO peer. Check
                // beneath the grant first, then inspect the opened descriptor
                // as well in case the target changed during lookup.
                if forSpawn, !options.contains(.directory), !fdflags.contains(.NONBLOCK), !oflags.contains([.CREAT, .EXCL]) {
                    do {
                        let info = try WASIBridgeToHost.confinedStat(
                            directory: fd.rawValue, path: path, symlinkFollow: symlinkFollow)
                        guard info.st_mode & S_IFMT != S_IFIFO else { throw WASIAbi.Errno.ENOTSUP }
                    } catch WASIAbi.Errno.ENOENT where oflags.contains(.CREAT) {
                        // Let the confined open create the missing file.
                    }
                }
                if forSpawn || fdflags.contains(.NONBLOCK) { options.insert(.nonBlocking) }
                if forSpawn || options.contains(.create) {
                    options.formUnion(fdflags.platformOpenOptions.intersection([.dataSync, .fileSync]))
                }
                let opened = try fd.openBeneath(at: path, mode, options: options, permissions: beneathPermissions)
                guard forSpawn, !fdflags.contains(.NONBLOCK) else { return opened }
                do {
                    var info = stat()
                    try valueOrErrno { fstat(opened.rawValue, &info) }
                    guard info.st_mode & S_IFMT != S_IFIFO else {
                        throw options.contains(.directory) ? WASIAbi.Errno.ENOTDIR : WASIAbi.Errno.ENOTSUP
                    }
                    try opened.setStatus(try opened.status().subtracting(.nonBlocking))
                    return opened
                } catch {
                    throw CleanupFailure.preserving(error, cleanup: opened.close)
                }
            }
        #endif
        return try SandboxPrimitives.openAt(
            start: fd, path: GuestPath(path), mode: mode, options: options,
            permissions: .ownerReadWrite
        )
    }

    func setFilestatTimes(
        path: String,
        atim: WASIAbi.Timestamp, mtim: WASIAbi.Timestamp,
        fstFlags: WASIAbi.FstFlags, symlinkFollow: Bool
    ) throws {
        if confinesPaths {
            let (access, modification) = try WASIAbi.Timestamp.platformTimeSpec(
                atim: atim, mtim: mtim, fstFlags: fstFlags
            )
            func update(_ parent: FileDescriptor, _ name: String) throws {
                try parent.setTimes(at: name, access: access, modification: modification)
            }
            if symlinkFollow {
                return try SandboxPrimitives.withMetadataTarget(start: fd, path: path, update)
            }
            let parent = try SandboxPrimitives.openParent(start: fd, path: path)
            return try parent.withFields(update)
        }
        let fd = try openFile(
            symlinkFollow: symlinkFollow, path: path,
            oflags: [], accessMode: .write, fdflags: []
        )
        try withThrowing {
            let (access, modification) = try WASIAbi.Timestamp.platformTimeSpec(
                atim: atim, mtim: mtim, fstFlags: fstFlags
            )
            try fd.setTimes(access: access, modification: modification)
        } defer: {
            try fd.close()
        }
    }

    func removeFile(atPath path: String) throws {
        let result = try fileMutationParent(path: path)
        try result.withFields { dir, basename in
            try dir.remove(at: basename, options: [])
        }
    }

    func removeDirectory(atPath path: String) throws {
        let path = SandboxPrimitives.stripDirSuffix(path)
        let result = try operationParent(path: path)
        try result.withFields { dir, basename in
            try dir.remove(at: basename, options: .removeDirectory)
        }
    }

    func symlink(from sourcePath: String, to destPath: String) throws {
        let result = try SandboxPrimitives.openParent(
            start: fd, path: destPath
        )
        try result.withFields { destDir, destBasename in
            try destDir.createSymlink(original: sourcePath, link: destBasename)
        }
    }

    private func fileMutationParent(path: String) throws -> SplitPath {
        #if (os(macOS) || os(iOS)) && FileSystem
            if #available(macOS 26, iOS 26, *), confinesPaths {
                do {
                    return try SandboxPrimitives.openProcessParent(start: fd, path: path)
                } catch WASIAbi.Errno.ENAMETOOLONG {
                    return try SandboxPrimitives.openParent(start: fd, path: path)
                }
            }
        #endif
        return try operationParent(path: path)
    }

    private func renameParent(path: String) throws -> SplitPath {
        #if os(iOS)
            if confinesPaths { return try fileMutationParent(path: path) }
            guard let (parent, basename) = splitParent(path: path) else {
                throw WASIAbi.Errno.ENOENT
            }
            let parentPath = parent.isEmpty ? "." : parent.string
            guard !isSyntheticTTY(path: parentPath) else {
                throw WASIAbi.Errno.ENOTDIR
            }
            let parentFd = try openFile(
                symlinkFollow: true, path: parentPath,
                oflags: .DIRECTORY, accessMode: .read, fdflags: []
            )
            return SplitPath(parentFd: parentFd, basename: basename.string, isTemporary: true)
        #else
            return try fileMutationParent(path: path)
        #endif
    }

    func rename(from sourcePath: String, toDir newDir: any WASIDir, to destPath: String) throws {
        guard let newDir = newDir as? Self else {
            throw WASIAbi.Errno.EBADF
        }

        // As a special case, rename ignores a trailing slash rather than treating
        // it as equivalent to a trailing slash-dot, so strip any trailing slashes
        // for the purposes of openParent.
        let oldHasTrailingSlash = SandboxPrimitives.pathHasTrailingSlash(sourcePath)
        let newHasTrailingSlash = SandboxPrimitives.pathHasTrailingSlash(destPath)

        let oldPath = SandboxPrimitives.stripDirSuffix(sourcePath)
        let newPath = SandboxPrimitives.stripDirSuffix(destPath)

        let sourceResult = try renameParent(path: oldPath)
        try sourceResult.withFields { sourceDir, sourceBasename in
            let destResult = try newDir.renameParent(path: newPath)
            try destResult.withFields { destDir, destBasename in
                // Re-append a slash if the original path had one
                let finalSourceBasename = oldHasTrailingSlash ? sourceBasename + "/" : sourceBasename
                let finalDestBasename = newHasTrailingSlash ? destBasename + "/" : destBasename

                try sourceDir.rename(
                    at: finalSourceBasename,
                    to: destDir,
                    at: finalDestBasename
                )
            }
        }
    }

    struct HostDirectoryIterator: WASIReaddirIterator {
        let fd: FileDescriptor
        let stream: FileDescriptor.DirectoryStream
        var entryIndex: Int

        init(
            fd: FileDescriptor,
            cookie: WASIAbi.DirCookie
        ) throws {
            // Duplicate fd because readdir takes the ownership of
            // the given fd and closedir also close the underlying fd
            let newFd = try fd.open(at: ".", .readOnly)
            let stream = try newFd.contentsOfDirectory()

            self.fd = fd
            self.entryIndex = 0
            self.stream = stream

            // The cookie is a `u64` the guest chooses; one past the last entry
            // simply skips everything.
            let skippedCount = Int(clamping: cookie)
            while entryIndex < skippedCount {
                guard let entry = next() else { break }
                _ = try entry.get()
            }
        }

        mutating func next() -> Result<ReaddirElement, any Error>? {
            guard let entry = stream.next() else {
                return nil
            }
            defer { entryIndex += 1 }
            return Result(catching: { () -> ReaddirElement in
                let entry = try entry.get()
                let name = entry.name
                let stat = try fd.attributes(at: name, options: [.noFollow])
                let dirent = WASIAbi.Dirent(
                    // We can't use telldir and seekdir because the location data
                    // is valid for only the same dirp but and there is no way to
                    // share dirp among fd_readdir calls.
                    dNext: WASIAbi.DirCookie(entryIndex + 1),
                    dIno: stat.inode,
                    dirNameLen: WASIAbi.DirNameLen(name.utf8.count),
                    dType: WASIAbi.FileType(platformFileType: entry.fileType)
                )
                return (dirent, name)
            })
        }

        mutating func close() {
            stream.close()
        }
    }
    func readEntries(
        cookie: WASIAbi.DirCookie
    ) throws -> WASIReaddirEntries {
        return WASIReaddirEntries(try HostDirectoryIterator(fd: fd, cookie: cookie))
    }

    func createDirectory(atPath path: String) throws {
        let result = try operationParent(path: path, ignoreTrailingSlash: true)
        try result.withFields { dir, basename in
            try dir.createDirectory(at: basename, permissions: .ownerReadWriteExecute)
        }
    }

    func attributes(path: String, symlinkFollow: Bool) throws -> WASIAbi.Filestat {
        #if (os(macOS) || os(iOS)) && FileSystem
            if #available(macOS 26, iOS 26, *), confinesPaths {
                do {
                    let info = try WASIBridgeToHost.confinedStat(directory: fd.rawValue, path: path, symlinkFollow: symlinkFollow)
                    return WASIAbi.Filestat(stat: FileDescriptor.Attributes(rawValue: info))
                } catch WASIAbi.Errno.ENAMETOOLONG {
                    // Fall through to the component walker, as in openFile.
                }
            }
        #endif
        if confinesPaths && symlinkFollow {
            return try SandboxPrimitives.withMetadataTarget(start: fd, path: path) { parent, name in
                try WASIAbi.Filestat(stat: parent.attributes(at: name, options: [.noFollow]))
            }
        }
        var options: FileDescriptor.AtOptions = []
        if !symlinkFollow {
            options.insert(.noFollow)
        }
        let result = try SandboxPrimitives.openParent(start: fd, path: path)
        return try result.withFields { dir, basename in
            let attributes = try dir.attributes(at: basename, options: options)

            return WASIAbi.Filestat(stat: attributes)
        }
    }
}
