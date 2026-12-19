#if (os(macOS) || os(iOS)) && FileSystem
    import Darwin
    import Foundation
    import Synchronization
    import Testing

    @_spi(WASIPlatform) import WASI
    import WasmTypes

    #if os(iOS)
        @_cdecl("ashell_scene_open_null_device")
        public func testSceneOpenNullDevice(_ access: CInt, _ result: UnsafeMutablePointer<CInt>) -> CInt {
            result.pointee = Darwin.open("/dev/null", access | O_CLOEXEC)
            return result.pointee < 0 ? errno : 0
        }
    #endif

    @Suite struct ProcessPermissionsTests {
        private func permissions(_ url: URL) throws -> mode_t {
            var attributes = stat()
            try #require(stat(url.path, &attributes) == 0)
            return attributes.st_mode & 0o7777
        }

        private func nativeCreationMode(in root: URL, mode: mode_t, directory: Bool = false) throws -> mode_t {
            let url = root.appendingPathComponent(UUID().uuidString)
            if directory {
                try #require(mkdir(url.path, mode) == 0)
            } else {
                let fd = open(url.path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, mode)
                try #require(fd >= 0)
                _ = close(fd)
            }
            defer { try? FileManager.default.removeItem(at: url) }
            return try permissions(url)
        }

        private func openGuestFile(
            _ path: String, in bridge: WASIBridgeToHost, rights: WASIAbi.Rights, flags: WASIAbi.Oflags = []
        ) throws -> UInt32 {
            let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(
                capabilities: [.fileSystem], stubUnlinked: false)
            let open = try #require(functions["path_open"])
            let memory = TestSupport.TestGuestMemory()
            memory.write(Array(path.utf8), at: 0)
            try #require(
                open.implementation(
                    memory,
                    [
                        .i32(3), .i32(0), .i32(0), .i32(UInt32(path.utf8.count)), .i32(UInt32(flags.rawValue)),
                        .i64(rights.rawValue), .i64(0), .i32(0), .i32(64),
                    ]) == [.i32(0)])
            return memory.read(count: 4, at: 64).withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
        }

        @Test func snapshotsHeldAndConfinedPathMetadata() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = base.appendingPathComponent("root")
            let cwd = root.appendingPathComponent("cwd")
            try fm.createDirectory(at: cwd, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: base) }
            let file = cwd.appendingPathComponent("key")
            try Data("original".utf8).write(to: file)
            try #require(chmod(file.path, 0o600) == 0)
            let outside = base.appendingPathComponent("outside")
            try Data().write(to: outside)
            try fm.createSymbolicLink(atPath: cwd.appendingPathComponent("link").path, withDestinationPath: "key")
            try fm.createSymbolicLink(atPath: cwd.appendingPathComponent("escape").path, withDestinationPath: "../../outside")
            try fm.createSymbolicLink(atPath: cwd.appendingPathComponent("up").path, withDestinationPath: "../..")
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("dir-link").path, withDestinationPath: "cwd")
            let fileFD = open(file.path, O_RDONLY | O_CLOEXEC)
            try #require(fileFD >= 0)
            defer { _ = close(fileFD) }
            let cwdFD = open(cwd.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(cwdFD >= 0)
            defer { _ = close(cwdFD) }
            let rootFD = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFD >= 0)
            defer { _ = close(rootFD) }

            let rootSelector = WASIBridgeToHost.processRootSelector
            let cwdSelector = UInt32(Int32.max)
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors(
                    [
                        .init(descriptor: cwdFD, slot: 3, closeOnExec: false, kind: .directory(preopen: nil)),
                        .init(descriptor: fileFD, slot: 5, closeOnExec: false),
                        .init(descriptor: rootFD, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/")),
                    ], workingDirectory: cwdFD)
                try fm.moveItem(at: file, to: cwd.appendingPathComponent("saved"))
                try Data("new".utf8).write(to: file)
                let held = try bridge.processStat(at: 5)
                #expect(held.st_mode == S_IFREG | 0o600)
                #expect(held.st_size == 8)
                #expect(held.st_uid == geteuid())
                #expect(try bridge.processStat(at: 3).st_mode & S_IFMT == S_IFDIR)
                #expect(throws: WASIAbi.Errno.EBADF) { try bridge.processStat(at: rootSelector) }

                let throughLink = try bridge.processStat(directory: cwdSelector, path: "link", symlinkFollow: true)
                let fromRoot = try bridge.processStat(directory: rootSelector, path: "cwd/key", symlinkFollow: false)
                #expect(throughLink.st_dev == fromRoot.st_dev && throughLink.st_ino == fromRoot.st_ino)
                #expect(fromRoot.st_size == 3 && fromRoot.st_ino != held.st_ino)
                #expect(try bridge.processStat(directory: 3, path: "link", symlinkFollow: false).st_mode & S_IFMT == S_IFLNK)
                #expect(try bridge.processStat(directory: rootSelector, path: "dir-link/", symlinkFollow: false).st_mode & S_IFMT == S_IFDIR)
                #expect(try bridge.processStat(directory: cwdSelector, path: "escape", symlinkFollow: false).st_mode & S_IFMT == S_IFLNK)
                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.processStat(directory: cwdSelector, path: "escape", symlinkFollow: true) }
                #expect(throws: WASIAbi.Errno.ENOTDIR) { try bridge.processStat(directory: 5, path: ".", symlinkFollow: true) }
                #expect(throws: WASIAbi.Errno.ENOENT) { try bridge.processStat(directory: 3, path: "", symlinkFollow: true) }
                #expect(throws: WASIAbi.Errno.EINVAL) { try bridge.processStat(directory: 3, path: "key\0suffix", symlinkFollow: true) }
                for path in ["../../outside", "up/outside", outside.path] {
                    #expect(throws: WASIAbi.Errno.EPERM) { try bridge.processStat(directory: 3, path: path, symlinkFollow: false) }
                }

                let child = try WASIBridgeToHost(fileSystem: .host())
                try child.runAndClose { child in
                    try bridge.withExactProcessSnapshot { entries, workingDirectory in
                        try child.installExactProcessDescriptors(entries, workingDirectory: #require(workingDirectory))
                    }
                    let inherited = try child.processStat(at: 5)
                    #expect(inherited.st_ino == held.st_ino && inherited.st_dev == held.st_dev)
                    #expect(inherited.st_uid == held.st_uid && inherited.st_gid == held.st_gid && inherited.st_mode == held.st_mode)
                    let childRoot = try child.processStat(directory: rootSelector, path: "cwd/key", symlinkFollow: true)
                    #expect(childRoot.st_ino == fromRoot.st_ino && childRoot.st_dev == fromRoot.st_dev)
                }
            }
            let withStdio = try WASIBridgeToHost(fileSystem: .host().withStdio(stdin: fileFD, stdout: fileFD, stderr: fileFD))
            try withStdio.runAndClose { bridge in
                let stdin = try bridge.processStat(at: 0)
                #expect(stdin.st_size == 8)
                #expect(stdin.st_mode & S_IFMT == S_IFREG)
            }
        }

        @Test func confinedCreationKeepsPrivateDefaultModes() throws {
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: "."))
                ])
                _ = try openGuestFile("key", in: bridge, rights: .FD_WRITE, flags: [.CREAT, .EXCL])
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(
                    capabilities: [.fileSystem], stubUnlinked: false)
                let mkdir = try #require(functions["path_create_directory"])
                let memory = TestSupport.TestGuestMemory()
                memory.write(Array("keys".utf8), at: 0)
                try #require(mkdir.implementation(memory, [.i32(3), .i32(0), .i32(4)]) == [.i32(0)])
                let fileMode = try nativeCreationMode(in: root, mode: 0o600)
                let directoryMode = try nativeCreationMode(in: root, mode: 0o700, directory: true)
                #expect(try permissions(root.appendingPathComponent("key")) == fileMode)
                #expect(try permissions(root.appendingPathComponent("keys")) == directoryMode)
            }
        }

        @Test func processCreationUsesEffectiveModesWithoutChangingExistingModes() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = base.appendingPathComponent("root")
            try fm.createDirectory(at: root, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: base) }
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("dangling").path, withDestinationPath: "target")
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("escape").path, withDestinationPath: "..")
            let rootFD = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFD >= 0)
            defer { _ = close(rootFD) }
            let selector = WASIBridgeToHost.processRootSelector
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors(
                    [.init(descriptor: rootFD, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/"))],
                    workingDirectory: rootFD)
                func create(_ path: String, flags: WASIAbi.Oflags, follow: Bool = true, mode: UInt32 = 0o600) throws -> UInt32 {
                    try bridge.openProcessFile(
                        directory: selector, path: path, oflags: flags, accessMode: .write,
                        fdflags: [.APPEND, .NONBLOCK], symlinkFollow: follow, mode: mode)
                }
                let requestedFileMode: UInt32 = 0o666 & ~0o027
                let fileMode = try nativeCreationMode(in: root, mode: mode_t(requestedFileMode))
                let fd = try create("key", flags: [.CREAT, .EXCL], mode: requestedFileMode)
                #expect(try bridge.processStat(at: fd).st_mode & 0o7777 == fileMode)
                let hostCopy = try bridge.duplicateProcessFileDescriptor(at: fd)
                defer { _ = close(hostCopy) }
                let status = fcntl(hostCopy, F_GETFL)
                #expect(status & (O_ACCMODE | O_APPEND | O_NONBLOCK) == O_WRONLY | O_APPEND | O_NONBLOCK)
                let file = root.appendingPathComponent("key")
                try Data("before truncation".utf8).write(to: file)
                let reopened = try create("key", flags: [.CREAT, .TRUNC], mode: 0o400)
                #expect(try bridge.processStat(at: reopened).st_size == 0)
                #expect(try permissions(file) == fileMode)
                #expect(throws: WASIAbi.Errno.EEXIST) { try create("dangling", flags: [.CREAT, .EXCL]) }
                #expect(throws: WASIAbi.Errno.ELOOP) { try create("dangling", flags: .CREAT, follow: false) }
                #expect(!fm.fileExists(atPath: root.appendingPathComponent("target").path))
                _ = try create("dangling", flags: .CREAT)
                let targetMode = try nativeCreationMode(in: root, mode: 0o600)
                #expect(try permissions(root.appendingPathComponent("target")) == targetMode)
                #expect(throws: WASIAbi.Errno.EPERM) { try create("escape/outside", flags: .CREAT) }
                #expect(throws: WASIAbi.Errno.EINVAL) { try create("special", flags: .CREAT, mode: 0o4600) }
                #expect(throws: WASIAbi.Errno.EINVAL) { try create("directory", flags: [.CREAT, .DIRECTORY]) }
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.openProcessFile(
                        directory: selector, path: "unsupported-sync", oflags: .CREAT, accessMode: .write,
                        fdflags: .RSYNC, symlinkFollow: true, mode: 0o600)
                }
                #expect(!fm.fileExists(atPath: root.appendingPathComponent("unsupported-sync").path))

                let requestedDirectoryMode: UInt32 = 0o777 & ~0o027
                let directoryMode = try nativeCreationMode(in: root, mode: mode_t(requestedDirectoryMode), directory: true)
                try bridge.createProcessDirectory(directory: UInt32(Int32.max), path: "keys/", mode: requestedDirectoryMode)
                #expect(throws: WASIAbi.Errno.EEXIST) { try bridge.createProcessDirectory(directory: selector, path: "keys", mode: 0o700) }
                #expect(try permissions(root.appendingPathComponent("keys")) == directoryMode)
                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.createProcessDirectory(directory: selector, path: "escape/outside", mode: 0o700) }
                #expect(!fm.fileExists(atPath: base.appendingPathComponent("outside").path))
            }
        }

        @Test(arguments: [
            (WASIAbi.Fdflags.DSYNC, O_DSYNC),
            (WASIAbi.Fdflags.SYNC, O_SYNC),
            (WASIAbi.Fdflags([.DSYNC, .SYNC]), O_DSYNC | O_SYNC),
        ])
        func processCreationPreservesNativeSyncFlags(fdflags: WASIAbi.Fdflags, nativeFlags: CInt) throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let rootFD = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFD >= 0)
            defer { _ = close(rootFD) }

            let mode: mode_t = 0o640
            let native = openat(rootFD, "native", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_RESOLVE_BENEATH | nativeFlags, mode)
            try #require(native >= 0)
            defer { _ = close(native) }
            let statusMask = O_ACCMODE | O_DSYNC | O_SYNC
            let nativeStatus = fcntl(native, F_GETFL)
            try #require(nativeStatus >= 0)
            #expect(nativeStatus & statusMask == O_WRONLY | nativeFlags)
            let nativeMode = try permissions(root.appendingPathComponent("native"))

            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors(
                    [.init(descriptor: rootFD, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/"))],
                    workingDirectory: rootFD)
                let fd = try bridge.openProcessFile(
                    directory: WASIBridgeToHost.processRootSelector, path: "log",
                    oflags: [.CREAT, .EXCL], accessMode: .write, fdflags: fdflags, symlinkFollow: true, mode: UInt32(mode))
                #expect(try bridge.processStat(at: fd).st_mode & 0o7777 == nativeMode)
                let hostCopy = try bridge.duplicateProcessFileDescriptor(at: fd)
                defer { _ = close(hostCopy) }
                let status = fcntl(hostCopy, F_GETFL)
                try #require(status >= 0)
                #expect(status & statusMask == nativeStatus & statusMask)
            }
        }

        @Test func processMkdirNeedsSearchAndWriteWithoutReadPermission() throws {
            guard #available(macOS 26, iOS 26, *), geteuid() != 0 else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let parent = root.appendingPathComponent("write-search")
            let ancestor = root.appendingPathComponent("search")
            let nested = ancestor.appendingPathComponent("write-search")
            try fm.createDirectory(at: nested, withIntermediateDirectories: true)
            defer {
                _ = chmod(ancestor.path, 0o700)
                _ = chmod(nested.path, 0o700)
                _ = chmod(parent.path, 0o700)
                try? fm.removeItem(at: root)
            }
            try fm.createDirectory(at: parent, withIntermediateDirectories: false)
            try #require(chmod(parent.path, 0o300) == 0)
            try #require(chmod(nested.path, 0o300) == 0)
            try #require(chmod(ancestor.path, 0o100) == 0)
            let fd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: nil))
                ])
                for path in ["write-search", "search/write-search"] {
                    let control = "\(path)/native/"
                    let guest = "\(path)/guest/"
                    try #require(mkdirat(fd, control, 0o750) == 0)
                    try bridge.createProcessDirectory(directory: 3, path: guest, mode: 0o750)
                    #expect(try permissions(root.appendingPathComponent(guest)) == permissions(root.appendingPathComponent(control)))
                }
            }
        }

        @Test func preview1CanUseAProcessDirectoryThroughSearchOnlyAncestors() throws {
            guard #available(macOS 26, iOS 26, *), geteuid() != 0 else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let ancestor = root.appendingPathComponent("search")
            try fm.createDirectory(at: ancestor.appendingPathComponent("home"), withIntermediateDirectories: true)
            defer {
                _ = chmod(ancestor.path, 0o700)
                try? fm.removeItem(at: root)
            }
            try #require(chmod(ancestor.path, 0o100) == 0)
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: "."))
                ])
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(
                    capabilities: [.fileSystem], stubUnlinked: false)
                let filestat = try #require(functions["path_filestat_get"])
                let memory = TestSupport.TestGuestMemory()
                func lookup(_ path: String, follow: Bool = true) throws -> [Value] {
                    memory.write(Array(path.utf8), at: 0)
                    return try filestat.implementation(memory, [
                        .i32(3), .i32(follow ? 1 : 0), .i32(0), .i32(UInt32(path.utf8.count)), .i32(128),
                    ])
                }

                try fm.createSymbolicLink(atPath: root.appendingPathComponent("link").path, withDestinationPath: "search/home")
                let openPath = try #require(functions["path_open"])
                func openDirectory(_ path: String, follow: Bool) throws -> [Value] {
                    memory.write(Array(path.utf8), at: 0)
                    return try openPath.implementation(memory, [
                        .i32(3), .i32(follow ? 1 : 0), .i32(0), .i32(UInt32(path.utf8.count)), .i32(0),
                        .i64(WASIAbi.Rights.FD_READ.rawValue), .i64(0), .i32(0), .i32(64),
                    ])
                }
                #expect(try openDirectory("link", follow: false) == [.i32(UInt32(WASIAbi.Errno.ELOOP.rawValue))])
                #expect(try openDirectory("link/", follow: false) == [.i32(UInt32(WASIAbi.Errno.ELOOP.rawValue))])
                #expect(try openDirectory("link/", follow: true) == [.i32(0)])
                #expect(try openDirectory("link/.", follow: false) == [.i32(UInt32(WASIAbi.Errno.ELOOP.rawValue))])
                #expect(try openDirectory("link/.", follow: true) == [.i32(0)])
                #expect(try openDirectory("", follow: false) == [.i32(0)])
                let directory = "search/home/.gnupg"
                let file = directory + "/pubring.kbx"
                try bridge.createProcessDirectory(directory: 3, path: directory, mode: 0o700)
                #expect(try lookup(directory) == [.i32(0)])
                #expect(try lookup(directory, follow: false) == [.i32(0)])
                #expect(try lookup(file) == [.i32(UInt32(WASIAbi.Errno.ENOENT.rawValue))])
                _ = try openGuestFile(file, in: bridge, rights: .FD_WRITE, flags: [.CREAT, .EXCL])
                _ = try openGuestFile(file, in: bridge, rights: .FD_READ)
                #expect(try lookup(file) == [.i32(0)])
                let rename = try #require(functions["path_rename"])
                let backup = file + ".bak"
                memory.write(Array(file.utf8), at: 0)
                memory.write(Array(backup.utf8), at: 64)
                #expect(try rename.implementation(memory, [
                    .i32(3), .i32(0), .i32(UInt32(file.utf8.count)), .i32(3), .i32(64), .i32(UInt32(backup.utf8.count)),
                ]) == [.i32(0)])
                #expect(try lookup(backup) == [.i32(0)])
                #expect(try lookup(file) == [.i32(UInt32(WASIAbi.Errno.ENOENT.rawValue))])
                // GnuPG must unlink its temporary lock before it can reopen the keybox.
                let unlink = try #require(functions["path_unlink_file"])
                memory.write(Array(backup.utf8), at: 0)
                #expect(try unlink.implementation(memory, [
                    .i32(3), .i32(0), .i32(UInt32(backup.utf8.count)),
                ]) == [.i32(0)])
                #expect(try lookup(backup) == [.i32(UInt32(WASIAbi.Errno.ENOENT.rawValue))])
                try #require(chmod(ancestor.path, 0) == 0)
                #expect(try lookup(directory) == [.i32(UInt32(WASIAbi.Errno.EACCES.rawValue))])
            }
        }

        @Test func preview1KeepsDirectorySemanticsForTerminalDot() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root.appendingPathComponent("d"), withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: root) }
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: "."))
                ])
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(
                    capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                try fm.createSymbolicLink(atPath: root.appendingPathComponent("alias").path, withDestinationPath: "d/.")
                let openPath = try #require(functions["path_open"])
                let stat = try #require(functions["fd_fdstat_get"])
                let memory = TestSupport.TestGuestMemory()
                for path in ["d/.", "alias"] {
                    for rights: WASIAbi.Rights in [.FD_WRITE, [.FD_READ, .FD_WRITE]] {
                        memory.write(Array(path.utf8), at: 0)
                        try #require(try openPath.implementation(memory, [
                            .i32(3), .i32(path == "alias" ? 1 : 0), .i32(0), .i32(UInt32(path.utf8.count)), .i32(0),
                            .i64(rights.rawValue), .i64(0), .i32(0), .i32(64),
                        ]) == [.i32(0)])
                        let slot = memory.read(count: 4, at: 64).withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
                        #expect(try stat.implementation(memory, [.i32(slot), .i32(0)]) == [.i32(0)])
                        #expect(memory.read(count: 1) == [WASIAbi.FileType.DIRECTORY.rawValue])
                    }
                }
            }
        }

        @Test func preview1ResolvesPathsLongerThanOneHostCall() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            var parent = dup(fd)
            try #require(parent >= 0)
            defer { _ = close(parent) }
            let component = String(repeating: "d", count: 140)
            var path = ""
            while path.utf8.count <= Int(PATH_MAX) {
                try #require(mkdirat(parent, component, 0o700) == 0)
                let next = openat(parent, component, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                try #require(next >= 0)
                _ = close(parent)
                parent = next
                path += component + "/"
            }
            path += "file"
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: "."))
                ])
                _ = try openGuestFile(path, in: bridge, rights: .FD_WRITE, flags: [.CREAT, .EXCL])
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(
                    capabilities: [.fileSystem], stubUnlinked: false)
                let filestat = try #require(functions["path_filestat_get"])
                let rename = try #require(functions["path_rename"])
                let memory = TestSupport.TestGuestMemory()
                // A short guest path can exceed the same limit after a symlink expands.
                let prefix = String(repeating: component + "/", count: 5)
                try #require(symlinkat(prefix, fd, "short") == 0)
                let alias = "short/" + path.dropFirst(prefix.count)
                try #require(alias.utf8.count < Int(PATH_MAX))
                let openPath = try #require(functions["path_open"])
                for name in [path, alias] {
                    let length = UInt32(name.utf8.count)
                    memory.write(Array(name.utf8), at: 0)
                    #expect(try filestat.implementation(memory, [
                        .i32(3), .i32(1), .i32(0), .i32(length), .i32(4096),
                    ]) == [.i32(0)])
                    #expect(try openPath.implementation(memory, [
                        .i32(3), .i32(1), .i32(0), .i32(length), .i32(0),
                        .i64(WASIAbi.Rights.FD_READ.rawValue), .i64(0), .i32(0), .i32(4096),
                    ]) == [.i32(0)])
                }
                let length = UInt32(alias.utf8.count)
                memory.write(Array(alias.utf8), at: 0)
                memory.write(Array("moved".utf8), at: UInt(length))
                #expect(try rename.implementation(memory, [
                    .i32(3), .i32(0), .i32(length), .i32(3), .i32(length), .i32(5),
                ]) == [.i32(0)])
                _ = try openGuestFile("moved", in: bridge, rights: .FD_READ)
            }
        }

        @Test func processMkdirResolvesOnlyConfinedParents() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let fixture = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = fixture.appendingPathComponent("root")
            let parent = root.appendingPathComponent("parent")
            try fm.createDirectory(at: parent, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: fixture) }
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("inside").path, withDestinationPath: "parent")
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("outside").path, withDestinationPath: "..")
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("absolute").path, withDestinationPath: parent.path)
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("dangling").path, withDestinationPath: "missing")
            let fd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: nil))
                ])
                try bridge.createProcessDirectory(directory: 3, path: "./inside//created///", mode: 0o700)
                #expect(fm.fileExists(atPath: parent.appendingPathComponent("created").path))
                let combiningName = "\u{0301}child"
                try bridge.createProcessDirectory(directory: 3, path: "parent/\(combiningName)", mode: 0o700)
                #expect(fm.fileExists(atPath: parent.appendingPathComponent(combiningName).path))
                try bridge.createProcessDirectory(directory: 3, path: "parent/../local", mode: 0o700)
                #expect(fm.fileExists(atPath: root.appendingPathComponent("local").path))
                for (path, error): (String, WASIAbi.Errno) in [
                    ("", .ENOENT), ("parent/absent/.", .ENOENT), ("dangling/child", .ENOENT),
                    (".", .EEXIST), ("parent/.", .EEXIST), ("parent/../", .EEXIST),
                    ("inside/", .EEXIST), ("dangling/", .EEXIST),
                    ("../escaped", .EPERM), ("..", .EPERM), ("outside/escaped", .EPERM),
                    ("absolute/rejected", .EPERM), ("/escaped", .EPERM), ("leaf\0suffix", .EINVAL),
                ] {
                    #expect(throws: error) { try bridge.createProcessDirectory(directory: 3, path: path, mode: 0o700) }
                }
                #expect(!fm.fileExists(atPath: fixture.appendingPathComponent("escaped").path))
                #expect(!fm.fileExists(atPath: parent.appendingPathComponent("rejected").path))
                #expect(!fm.fileExists(atPath: root.appendingPathComponent("missing").path))
            }
        }

        private func requireWaitingThread(_ port: mach_port_t) throws {
            let deadline = ContinuousClock.now + .seconds(5)
            var waiting = false
            repeat {
                var info = thread_basic_info()
                var count = mach_msg_type_number_t(MemoryLayout<thread_basic_info>.size / MemoryLayout<integer_t>.size)
                let status = withUnsafeMutablePointer(to: &info) {
                    $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                        thread_info(port, thread_flavor_t(THREAD_BASIC_INFO), $0, &count)
                    }
                }
                try #require(status == KERN_SUCCESS)
                waiting = info.run_state == TH_STATE_WAITING || info.run_state == TH_STATE_UNINTERRUPTIBLE
                if !waiting { Thread.sleep(forTimeInterval: 0.001) }
            } while !waiting && ContinuousClock.now < deadline
            try #require(waiting)
        }

        #if os(iOS)
            @Test func nonblockingSpawnRedirectUsesTheSceneNullDevice() throws {
                guard #available(iOS 26, *) else { return }
                let fm = FileManager.default
                let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                try fm.createDirectory(at: root.appendingPathComponent("dev"), withIntermediateDirectories: true)
                defer { try? fm.removeItem(at: root) }
                let fd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
                try #require(fd >= 0)
                defer { _ = close(fd) }
                let bridge = try WASIBridgeToHost(fileSystem: .host())
                try bridge.runAndClose { bridge in
                    try bridge.installExactProcessDescriptors(
                        [.init(descriptor: fd, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/"))],
                        workingDirectory: fd)
                    try bridge.withExactProcessSnapshot { _, _ in
                        for name in ["dev/null", "./dev/null", "dev//null", "dev/./null"] {
                            #expect(throws: WASIAbi.Errno.EEXIST) {
                                let created = try bridge.openSpawnFile(
                                    directory: WASIBridgeToHost.processRootSelector, path: name, oflags: [.CREAT, .EXCL],
                                    accessMode: .write, fdflags: [], symlinkFollow: true, mode: 0o600, target: 1)
                                _ = close(created.descriptor)
                            }
                            #expect(!fm.fileExists(atPath: root.appendingPathComponent("dev/null").path))
                            let opened = try bridge.openSpawnFile(
                                directory: WASIBridgeToHost.processRootSelector, path: name, oflags: [],
                                accessMode: .read, fdflags: .NONBLOCK, symlinkFollow: true, mode: 0, target: 0)
                            defer { _ = close(opened.descriptor) }
                            let flags = fcntl(opened.descriptor, F_GETFL)
                            try #require(flags >= 0)
                            #expect(flags & O_NONBLOCK != 0)
                            var byte: UInt8 = 0
                            let count = Darwin.read(opened.descriptor, &byte, 1)
                            #expect(count == 0)

                        }

                        let output = try bridge.openSpawnFile(
                            directory: WASIBridgeToHost.processRootSelector, path: "dev/null", oflags: .CREAT,
                            accessMode: .write, fdflags: [.APPEND, .NONBLOCK], symlinkFollow: true, mode: 0o600, target: 1)
                        defer { _ = close(output.descriptor) }
                        let outputFlags = fcntl(output.descriptor, F_GETFL)
                        try #require(outputFlags >= 0)
                        #expect(outputFlags & (O_APPEND | O_NONBLOCK) == (O_APPEND | O_NONBLOCK))
                    }
                }
            }
        #endif

        @Test func spawnRedirectDoesNotWaitForAFIFOPeer() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let fifo = root.appendingPathComponent("fifo")
            try #require(mkfifo(fifo.path, 0o600) == 0)
            let fd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            defer { try? bridge.close() }
            try bridge.installExactProcessDescriptors([
                .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: nil))
            ])

            func checkRejectedFIFO(_ access: FileAccessMode, target: UInt32) throws {
                let done = DispatchGroup()
                let result = Mutex<Result<Void, any Error>?>(nil)
                DispatchQueue.global().async(group: done) {
                    let attempt = Result {
                        try bridge.withExactProcessSnapshot { _, _ in
                            let opened = try bridge.openSpawnFile(
                                directory: 3, path: "fifo", oflags: [], accessMode: access,
                                fdflags: [], symlinkFollow: true, mode: 0, target: target)
                            _ = close(opened.descriptor)
                        }
                    }
                    result.withLock { $0 = attempt }
                }
                if done.wait(timeout: .now() + 2) != .success {
                    // Keep the peer open even if the worker has not been scheduled yet.
                    Issue.record("spawn waited for a FIFO peer")
                    let peer = open(fifo.path, O_RDWR | O_NONBLOCK | O_CLOEXEC)
                    try #require(peer >= 0)
                    done.notify(queue: .global()) { _ = close(peer) }
                    try #require(done.wait(timeout: .now() + 2) == .success)
                    return
                }
                #expect(throws: WASIAbi.Errno.ENOTSUP) { try result.withLock { try $0?.get() } }
            }
            try checkRejectedFIFO(.read, target: 0)
            try checkRejectedFIFO(.write, target: 1)
            try bridge.withExactProcessSnapshot { _, _ in
                #expect(throws: WASIAbi.Errno.ENOTDIR) {
                    let opened = try bridge.openSpawnFile(
                        directory: 3, path: "fifo", oflags: .DIRECTORY, accessMode: .read,
                        fdflags: [], symlinkFollow: true, mode: 0, target: 0)
                    _ = close(opened.descriptor)
                }
                #expect(throws: WASIAbi.Errno.EEXIST) {
                    let opened = try bridge.openSpawnFile(
                        directory: 3, path: "fifo", oflags: [.CREAT, .EXCL], accessMode: .write,
                        fdflags: [], symlinkFollow: true, mode: 0o600, target: 1)
                    _ = close(opened.descriptor)
                }
            }

            // A rejected read must not briefly open the FIFO and release a waiting writer.
            let started = DispatchSemaphore(value: 0)
            let writer = DispatchGroup()
            let writerPort = Mutex<mach_port_t>(0)
            writer.enter()
            Thread {
                defer { writer.leave() }
                let port = mach_thread_self()
                defer { mach_port_deallocate(mach_task_self_, port) }
                writerPort.withLock { $0 = port }
                started.signal()
                let fd = open(fifo.path, O_WRONLY | O_CLOEXEC)
                if fd >= 0 { _ = close(fd) }
            }.start()
            do {
                defer {
                    let peer = open(fifo.path, O_RDWR | O_NONBLOCK | O_CLOEXEC)
                    if peer >= 0 { writer.notify(queue: .global()) { _ = close(peer) } }
                }
                try #require(started.wait(timeout: .now() + 5) == .success)
                try requireWaitingThread(writerPort.withLock { $0 })
                try checkRejectedFIFO(.read, target: 0)
                #expect(writer.wait(timeout: .now() + 0.1) == .timedOut)
            }
            try #require(writer.wait(timeout: .now() + 2) == .success)

            // A missing NONBLOCK flag must fail the assertion without hanging this test.
            let peer = open(fifo.path, O_RDWR | O_NONBLOCK | O_CLOEXEC)
            try #require(peer >= 0)
            defer { _ = close(peer) }
            try bridge.withExactProcessSnapshot { _, _ in
                let reader = try bridge.openSpawnFile(
                    directory: 3, path: "fifo", oflags: [], accessMode: .read,
                    fdflags: .NONBLOCK, symlinkFollow: true, mode: 0, target: 0)
                defer { _ = close(reader.descriptor) }
                let readerFlags = fcntl(reader.descriptor, F_GETFL)
                try #require(readerFlags >= 0)
                #expect(readerFlags & O_NONBLOCK != 0)

                let log = try bridge.openSpawnFile(
                    directory: 3, path: "log", oflags: .CREAT, accessMode: .write,
                    fdflags: .APPEND, symlinkFollow: true, mode: 0o600, target: 1)
                defer { _ = close(log.descriptor) }
                let flags = fcntl(log.descriptor, F_GETFL)
                try #require(flags >= 0)
                #expect(flags & (O_APPEND | O_NONBLOCK) == O_APPEND)
            }
        }

        @Test func closingTheTableDoesNotWaitForFIFOOpen() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let fifo = root.appendingPathComponent("fifo")
            try #require(mkfifo(fifo.path, 0o600) == 0)
            let fd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.installExactProcessDescriptors([
                .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: nil))
            ])
            let started = DispatchSemaphore(value: 0)
            let opened = DispatchGroup()
            let closed = DispatchGroup()
            let openerPort = Mutex<mach_port_t>(0)
            let openResult = Mutex<Result<UInt32, any Error>?>(nil)
            let closeResult = Mutex<Result<Void, any Error>?>(nil)

            opened.enter()
            Thread {
                defer { opened.leave() }
                let port = mach_thread_self()
                defer { mach_port_deallocate(mach_task_self_, port) }
                openerPort.withLock { $0 = port }
                started.signal()
                let result = Result {
                    try bridge.openProcessFile(
                        directory: 3, path: "fifo", oflags: .CREAT, accessMode: .read,
                        fdflags: [], symlinkFollow: true, mode: 0o600)
                }
                openResult.withLock { $0 = result }
            }.start()

            func closeBridge() {
                DispatchQueue.global().async(group: closed) {
                    let result = Result { try bridge.close() }
                    closeResult.withLock { $0 = result }
                }
            }

            var closeStarted = false
            var writer: CInt = -1
            defer {
                // A read/write peer can release a late opener even when no reader has arrived yet.
                if writer < 0 { writer = open(fifo.path, O_RDWR | O_NONBLOCK | O_CLOEXEC) }
                if !closeStarted { closeBridge() }
                _ = opened.wait(timeout: .now() + 5)
                _ = closed.wait(timeout: .now() + 5)
                if writer >= 0 { _ = close(writer) }
            }
            try #require(started.wait(timeout: .now() + 5) == .success)
            let port = openerPort.withLock { $0 }
            try requireWaitingThread(port)

            closeBridge()
            closeStarted = true
            let closeBeforeWriter = closed.wait(timeout: .now() + 2)
            // The kernel accepts a write-only nonblocking peer only once the reader is in open.
            // A guest call that observes EBADF before entering the FIFO would leave this at ENXIO.
            writer = open(fifo.path, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
            try #require(writer >= 0)
            try #require(opened.wait(timeout: .now() + 5) == .success)
            try #require(closed.wait(timeout: .now() + 5) == .success)
            #expect(closeBeforeWriter == .success)
            try #require(closeResult.withLock { $0 }).get()
            let result = try #require(openResult.withLock { $0 })
            #expect(throws: WASIAbi.Errno.EBADF) { try result.get() }
        }

        #if os(macOS)
            @Test func pendingCancellationClosesTheFIFOOpenDirectory() throws {
                guard #available(macOS 26, *) else { return }
                let fm = FileManager.default
                let fixture = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
                let root = fixture.appendingPathComponent("root")
                let moved = fixture.appendingPathComponent("renamed")
                try fm.createDirectory(at: root, withIntermediateDirectories: true)
                defer { try? fm.removeItem(at: fixture) }
                try #require(mkfifo(root.appendingPathComponent("fifo").path, 0o600) == 0)
                let bridge = try WASIBridgeToHost(fileSystem: .host())
                do {
                    let fd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
                    try #require(fd >= 0)
                    defer { _ = close(fd) }
                    try bridge.installExactProcessDescriptors([
                        .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: nil))
                    ])
                }

                try fm.moveItem(at: root, to: moved)
                try fm.createDirectory(at: root, withIntermediateDirectories: false)
                let fifo = moved.appendingPathComponent("fifo")
                let nativeRoot = try TestSupport.realPath(moved.path)
                let nativeFIFO = try TestSupport.realPath(fifo.path)
                var handle: pthread_t?
                try #require(
                    pthread_create(
                        &handle, nil,
                        { data in
                            let bridge = Unmanaged<WASIBridgeToHost>.fromOpaque(data).takeUnretainedValue()
                            _ = try? bridge.openProcessFile(
                                directory: 3, path: "fifo", oflags: .CREAT, accessMode: .read,
                                fdflags: [], symlinkFollow: true, mode: 0o600)
                            pthread_testcancel()
                            return nil
                        }, Unmanaged.passUnretained(bridge).toOpaque()) == 0)
                let thread = try #require(handle)
                let port = pthread_mach_thread_np(thread)
                let address = UInt(bitPattern: thread)
                let joined = DispatchGroup()
                let result = Mutex<(code: CInt, canceled: Bool)?>(nil)
                func joinThread() {
                    DispatchQueue.global().async(group: joined) {
                        withExtendedLifetime(bridge) {
                            var value: UnsafeMutableRawPointer?
                            let code = pthread_join(pthread_t(bitPattern: address)!, &value)
                            // The entry point returns nil on its normal return path.
                            result.withLock { $0 = (code, value != nil) }
                        }
                    }
                }

                let closed = DispatchGroup()
                var joinStarted = false
                var writer: CInt = -1
                defer {
                    if !joinStarted { joinThread() }
                    if writer < 0, joined.wait(timeout: .now()) == .timedOut {
                        writer = open(fifo.path, O_RDWR | O_NONBLOCK | O_CLOEXEC)
                    }
                    if joined.wait(timeout: .now() + 5) == .success { try? bridge.close() }
                    _ = closed.wait(timeout: .now() + 5)
                    if writer >= 0 { _ = close(writer) }
                }
                try requireWaitingThread(port)
                try #require(pthread_cancel(thread) == 0)
                joinThread()
                joinStarted = true
                // Closing before pairing also exercises cleanup of an uninstalled FIFO descriptor.
                let closeError = Mutex<(any Error)?>(nil)
                DispatchQueue.global().async(group: closed) {
                    do { try bridge.close() } catch { closeError.withLock { $0 = error } }
                }
                try #require(closed.wait(timeout: .now() + 5) == .success)
                try #require(closeError.withLock { $0 == nil })
                writer = open(fifo.path, O_WRONLY | O_NONBLOCK | O_CLOEXEC)
                #expect(writer >= 0)
                try #require(joined.wait(timeout: .now() + 5) == .success)
                let outcome = try #require(result.withLock { $0 })
                #expect(outcome.code == 0)
                #expect(outcome.canceled)
                if writer >= 0 {
                    _ = close(writer)
                    writer = -1
                }
                let remaining = try TestSupport.openDescriptorPaths()
                #expect(!remaining.contains(nativeRoot))
                #expect(!remaining.contains(nativeFIFO))
            }
        #endif

        @Test func changesDirectoryPermissionsBeneathGuestRoot() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let keys = root.appendingPathComponent("private-keys-v1.d")
            try fm.createDirectory(at: keys, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: root) }
            try #require(chmod(keys.path, 0o755) == 0)
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 50, closeOnExec: false, kind: .directory(preopen: "."))
                ])
                try #require(permissions(keys) == 0o755)
                try bridge.setProcessPermissions(directory: 50, path: "private-keys-v1.d", mode: 0o700)
                #expect(try permissions(keys) == 0o700)
                try #require(chmod(root.path, 0o755) == 0)
                try #require(permissions(root) == 0o755)
                try bridge.setProcessPermissions(at: 50, mode: 0o700)
                #expect(try permissions(root) == 0o700)
            }
        }

        @Test func distinguishesDirectorySearchDenialFromAnEscape() throws {
            guard #available(macOS 26, iOS 26, *), geteuid() != 0 else { return }
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = base.appendingPathComponent("root")
            let home = root.appendingPathComponent("home")
            try fm.createDirectory(at: home, withIntermediateDirectories: true)
            defer {
                _ = chmod(home.path, 0o700)
                try? fm.removeItem(at: base)
            }
            try Data().write(to: home.appendingPathComponent("key"))
            try Data().write(to: base.appendingPathComponent("outside"))
            let fd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let selector = WASIBridgeToHost.processRootSelector
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors(
                    [.init(descriptor: fd, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/"))],
                    workingDirectory: fd)
                try bridge.setProcessPermissions(directory: selector, path: "home", mode: 0)
                for directory in [selector, UInt32(Int32.max)] {
                    for symlinkFollow in [true, false] {
                        #expect(throws: WASIAbi.Errno.EACCES) {
                            try bridge.processStat(directory: directory, path: "home/key", symlinkFollow: symlinkFollow)
                        }
                        #expect(throws: WASIAbi.Errno.EPERM) {
                            try bridge.processStat(directory: directory, path: "../outside", symlinkFollow: symlinkFollow)
                        }
                    }
                }
            }
        }

        @Test(arguments: [mode_t(0o1777), 0o4644, 0o2644])
        func refusesToClearSpecialBits(mode: mode_t) throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let target = root.appendingPathComponent("target")
            let directory = mode == 0o1777
            if directory {
                try fm.createDirectory(at: target, withIntermediateDirectories: false)
            } else {
                try Data().write(to: target)
            }
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: "."))
                ])
                let slot = try openGuestFile("target", in: bridge, rights: directory ? .FD_READ : .FD_WRITE)
                for byPath in [true, false] {
                    try #require(chmod(target.path, mode) == 0)
                    try #require(permissions(target) == mode)
                    #expect(throws: WASIAbi.Errno.ENOTSUP) {
                        if byPath {
                            try bridge.setProcessPermissions(directory: 3, path: "target", mode: 0o700)
                        } else {
                            try bridge.setProcessPermissions(at: slot, mode: 0o700)
                        }
                    }
                    #expect(try permissions(target) == mode)
                }
            }
        }

        #if os(macOS)
            @Test func rejectsTerminalWithoutAcquiringIt() async {
                guard #available(macOS 26, *) else { return }
                await #expect(processExitsWith: .success) {
                    var master: CInt = -1
                    var slave: CInt = -1
                    var name = [CChar](repeating: 0, count: Int(PATH_MAX))
                    guard openpty(&master, &slave, &name, nil, nil) == 0 else { exit(1) }
                    defer {
                        _ = close(slave)
                        _ = close(master)
                    }
                    // Only a session leader without a controlling terminal can acquire one.
                    guard setsid() != -1 || getsid(0) == getpid() else { exit(2) }
                    func detached() -> Bool {
                        let fd = open("/dev/tty", O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC)
                        if fd < 0 { return errno == ENXIO }
                        _ = close(fd)
                        return false
                    }
                    guard detached() else { exit(3) }
                    let path = name.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
                    let target = URL(fileURLWithPath: path)
                    let fd = open(target.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                    guard fd >= 0 else { exit(4) }
                    defer { _ = close(fd) }
                    let bridge = try WASIBridgeToHost(fileSystem: .host())
                    try bridge.runAndClose { bridge in
                        try bridge.installExactProcessDescriptors([
                            .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: "."))
                        ])
                        do {
                            try bridge.setProcessPermissions(directory: 3, path: target.lastPathComponent, mode: 0o600)
                            exit(5)
                        } catch WASIAbi.Errno.ENOTSUP {}
                    }
                    guard detached() else { exit(6) }
                }
            }
        #endif

        @Test func refusesNamedPipeWithoutChangingPermissions() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let fifo = root.appendingPathComponent("fifo")
            try #require(mkfifo(fifo.path, 0o600) == 0)
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installInheritedProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: false, kind: .directory(preopen: "."))
                ])
                try #require(permissions(fifo) == 0o600)
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.setProcessPermissions(directory: 3, path: "fifo", mode: 0o640)
                }
                #expect(try permissions(fifo) == 0o600)
                // A failed chmod must not connect a waiting writer to a transient reader.
                let started = DispatchSemaphore(value: 0)
                let finished = DispatchGroup()
                DispatchQueue.global().async(group: finished) {
                    started.signal()
                    let writer = open(fifo.path, O_WRONLY | O_CLOEXEC)
                    if writer >= 0 { _ = close(writer) }
                }
                try #require(started.wait(timeout: .now() + 5) == .success)
                #expect(finished.wait(timeout: .now() + 0.05) == .timedOut)
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.setProcessPermissions(directory: 3, path: "fifo", mode: 0o640)
                }
                #expect(finished.wait(timeout: .now() + 0.1) == .timedOut)
                // Release the waiting writer and keep a reader for the guest open.
                let reader = open(fifo.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
                try #require(reader >= 0)
                defer { _ = close(reader) }
                try #require(finished.wait(timeout: .now() + 5) == .success)
                let slot = try openGuestFile("fifo", in: bridge, rights: .FD_WRITE)
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.setProcessPermissions(at: slot, mode: 0o640)
                }
                #expect(try permissions(fifo) == 0o600)
            }
        }

        @Test func changesTheOpenFileAfterRename() throws {
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let file = root.appendingPathComponent("key")
            let moved = root.appendingPathComponent("moved")
            try Data().write(to: file)
            try #require(chmod(file.path, 0o644) == 0)
            let fd = open(file.path, O_RDWR | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                let directory = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                try #require(directory >= 0)
                defer { _ = close(directory) }
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: directory, slot: 3, closeOnExec: false, kind: .directory(preopen: ".")),
                    .init(descriptor: fd, slot: 51, closeOnExec: false, kind: .file, guestAccess: .write),
                    .init(descriptor: fd, slot: 52, closeOnExec: false, kind: .file, guestAccess: .read),
                ])
                let writable = try openGuestFile("key", in: bridge, rights: .FD_WRITE)
                let readable = try openGuestFile("key", in: bridge, rights: .FD_READ)
                try bridge.duplicateProcessDescriptor(writable, to: 53)
                try fm.moveItem(at: file, to: moved)
                try Data().write(to: file)
                try #require(chmod(file.path, 0o644) == 0)
                try #require(permissions(moved) == 0o644)
                for slot in [readable, 52, 51] {
                    #expect(throws: WASIAbi.Errno.EBADF) {
                        try bridge.setProcessPermissions(at: slot, mode: 0o600)
                    }
                    #expect(try permissions(moved) == 0o644)
                }
                try bridge.setProcessPermissions(at: writable, mode: 0o640)
                #expect(try permissions(moved) == 0o640)
                let child = try WASIBridgeToHost(fileSystem: .host())
                try child.runAndClose { child in
                    try bridge.withExactProcessDescriptors { try child.installExactProcessDescriptors($0) }
                    try child.setProcessPermissions(at: 53, mode: 0o600)
                }
                #expect(try permissions(moved) == 0o600)
                #expect(try permissions(file) == 0o644)
            }
        }

        @Test func borrowedOutputDoesNotGrantPermissionChanges() throws {
            let fm = FileManager.default
            let file = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try Data().write(to: file)
            defer { try? fm.removeItem(at: file) }
            try #require(chmod(file.path, 0o644) == 0)
            let fd = open(file.path, O_RDWR | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host().withStdio(stdin: fd, stdout: fd, stderr: fd))
            func checkOutput(_ bridge: WASIBridgeToHost) throws {
                for slot: UInt32 in [1, 50] {
                    try #require(permissions(file) == 0o644)
                    #expect(throws: WASIAbi.Errno.EBADF) {
                        try bridge.setProcessPermissions(at: slot, mode: 0o600)
                    }
                    #expect(try permissions(file) == 0o644)
                }
            }
            try bridge.runAndClose { bridge in
                try bridge.installInheritedProcessDescriptors([], confinePaths: true)
                try bridge.duplicateProcessDescriptor(1, to: 50)
                try checkOutput(bridge)
                let child = try WASIBridgeToHost(fileSystem: .host())
                try child.runAndClose { child in
                    try bridge.withExactProcessDescriptors { entries in
                        // A fork can transport only the public fields of each record.
                        try child.installExactProcessDescriptors(
                            entries.map {
                                .init(
                                    descriptor: $0.descriptor, slot: $0.slot, closeOnExec: $0.closeOnExec,
                                    kind: $0.kind, guestAccess: $0.guestAccess)
                            })
                    }
                    try checkOutput(child)
                }
            }
        }

        @Test func legacyPreopenDoesNotGrantPermissionChanges() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            try #require(chmod(root.path, 0o755) == 0)
            let bridge = try WASIBridgeToHost(fileSystem: .host().withPreopens([.init(guestPath: "/", hostPath: root.path)]))
            try bridge.runAndClose { bridge in
                try #require(permissions(root) == 0o755)
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.setProcessPermissions(directory: 3, path: ".", mode: 0o700)
                }
                #expect(try permissions(root) == 0o755)
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.setProcessPermissions(at: 3, mode: 0o700)
                }
                #expect(try permissions(root) == 0o755)
            }
        }

        @Test func rejectedLookupsLeaveBothSidesOfTheGrantUnchanged() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = base.appendingPathComponent("root")
            try fm.createDirectory(at: root, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: base) }
            let inside = root.appendingPathComponent("inside")
            let outside = base.appendingPathComponent("outside")
            for file in [inside, outside] {
                try Data().write(to: file)
                try #require(chmod(file.path, 0o644) == 0)
            }
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("link").path, withDestinationPath: "../outside")
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("parent").path, withDestinationPath: "..")
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = close(fd) }
            let file = open(inside.path, O_RDWR | O_CLOEXEC)
            try #require(file >= 0)
            defer { _ = close(file) }

            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors(
                    [
                        .init(descriptor: fd, slot: 50, closeOnExec: false, kind: .directory(preopen: ".")),
                        .init(descriptor: file, slot: 51, closeOnExec: false),
                    ], workingDirectory: fd)
                let cwd = UInt32(Int32.max)
                for (slot, path, error): (UInt32, String, WASIAbi.Errno) in [
                    (50, "../outside", .EPERM),
                    (50, outside.path, .EPERM),
                    (50, "link", .EPERM),
                    (cwd, "parent/outside", .EPERM),
                    (50, "inside\0suffix", .EINVAL),
                    (50, "missing", .ENOENT),
                    (50, "", .ENOENT),
                    (51, "inside", .ENOTDIR),
                    (52, "inside", .EBADF),
                ] {
                    try #require(permissions(inside) == 0o644)
                    try #require(permissions(outside) == 0o644)
                    #expect(throws: error) {
                        try bridge.setProcessPermissions(directory: slot, path: path, mode: 0o600)
                    }
                    #expect(try permissions(inside) == 0o644)
                    #expect(try permissions(outside) == 0o644)
                }
                #expect(throws: WASIAbi.Errno.EBADF) { try bridge.setProcessPermissions(at: 52, mode: 0o600) }
                #expect(try permissions(inside) == 0o644)
                for mode: UInt32 in [0o4600, 0o2600, 0o1600, .max] {
                    #expect(throws: WASIAbi.Errno.EINVAL) {
                        try bridge.setProcessPermissions(directory: 50, path: "inside", mode: mode)
                    }
                    #expect(try permissions(inside) == 0o644)
                    #expect(throws: WASIAbi.Errno.EINVAL) { try bridge.setProcessPermissions(at: 51, mode: mode) }
                    #expect(try permissions(inside) == 0o644)
                }
                try bridge.setProcessPermissions(directory: cwd, path: "inside", mode: 0o600)
                #expect(try permissions(inside) == 0o600)
                #expect(try permissions(outside) == 0o644)
            }
        }
    }
#endif
