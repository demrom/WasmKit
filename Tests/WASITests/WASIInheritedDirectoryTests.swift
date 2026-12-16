#if canImport(Darwin) && FileSystem
    import Darwin
    import Foundation
    import Testing
    @_spi(WASIPlatform) import WASI
    import WasmTypes

    @Suite struct WASIInheritedDirectoryTests {
        @Test(arguments: [UInt32(4), 2_147_483_646])
        func exactSnapshotKeepsRootSelectorAcrossDescriptorReplacement(rootSlot: UInt32) throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = base.appendingPathComponent("root")
            let sub = root.appendingPathComponent("sub")
            try fm.createDirectory(at: sub, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: base) }
            let outside = base.appendingPathComponent("outside", isDirectory: true)
            try fm.createDirectory(at: outside, withIntermediateDirectories: false)
            try fm.createSymbolicLink(atPath: root.appendingPathComponent("escape").path, withDestinationPath: "../outside")
            let rootFD = Darwin.open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFD >= 0)
            defer { _ = Darwin.close(rootFD) }
            let subFD = Darwin.open(sub.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(subFD >= 0)
            defer { _ = Darwin.close(subFD) }
            let file = root.appendingPathComponent("file")
            try Data("ab".utf8).write(to: file)
            let fileFD = Darwin.open(file.path, O_RDONLY | O_CLOEXEC)
            try #require(fileFD >= 0)
            defer { _ = Darwin.close(fileFD) }

            let snapshotSlot = rootSlot == 4 ? rootSlot : WASIBridgeToHost.processRootRecordSlot
            let parent = try WASIBridgeToHost(fileSystem: .host())
            try parent.runAndClose { parent in
                try parent.installExactProcessDescriptors(
                    [
                        .init(descriptor: fileFD, slot: 0, closeOnExec: true),
                        .init(descriptor: subFD, slot: 3, closeOnExec: false, kind: .directory(preopen: ".")),
                        .init(descriptor: rootFD, slot: snapshotSlot, closeOnExec: false, kind: .directory(preopen: "/")),
                    ], workingDirectory: subFD)
                try parent.changeProcessDirectory(directory: rootSlot, path: "sub")
                for slot in UInt32(3)...9 {
                    try parent.duplicateProcessDescriptor(0, to: slot)
                    #expect(try parent.processDescriptorFlags(slot, value: -1) == 0)
                }

                let child = try WASIBridgeToHost(fileSystem: .host())
                try child.runAndClose { child in
                    try parent.withExactProcessSnapshot { entries, cwd in
                        #expect(entries.contains { $0.slot == WASIBridgeToHost.processRootRecordSlot } == (rootSlot != 4))
                        #expect(!entries.contains { $0.slot == WASIBridgeToHost.processRootSelector })
                        try child.installExactProcessDescriptors(entries, workingDirectory: #require(cwd))
                    }
                    let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = child.hostFunctions(
                        capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                    let prestat = try #require(functions["fd_prestat_dir_name"])
                    let close = try #require(functions["fd_close"])
                    let read = try #require(functions["fd_read"])
                    let fdstat = try #require(functions["fd_fdstat_get"])
                    let stat = try #require(functions["path_filestat_get"])
                    let memory = TestSupport.TestGuestMemory()
                    let badFD: [Value] = [.i32(UInt32(WASIAbi.Errno.EBADF.rawValue))]
                    #expect(try child.processDescriptorFlags(0, value: -1) == 1)
                    child.commitProcessExec(try .init(arguments: [], environment: []))
                    #expect(child.hasProcessRootDirectory == (rootSlot != 4))
                    #expect(try close.implementation(memory, [.i32(0)]) == badFD)
                    memory.write([32, 0, 0, 0, 1, 0, 0, 0], at: 0)
                    #expect(try read.implementation(memory, [.i32(4), .i32(0), .i32(1), .i32(8)]) == [.i32(0)])
                    #expect(memory.read(count: 1, at: 32) == Array("a".utf8))
                    #expect(try read.implementation(memory, [.i32(9), .i32(0), .i32(1), .i32(8)]) == [.i32(0)])
                    #expect(memory.read(count: 1, at: 32) == Array("b".utf8))
                    #expect(try prestat.implementation(memory, [.i32(4), .i32(0), .i32(1)]) == badFD)
                    let selector = WASIBridgeToHost.processRootSelector
                    if rootSlot == 4 {
                        #expect(try fdstat.implementation(memory, [.i32(selector), .i32(64)]) == badFD)
                        memory.write(Array("file".utf8), at: 0)
                        #expect(try stat.implementation(memory, [.i32(selector), .i32(0), .i32(0), .i32(4), .i32(64)]) == badFD)
                        #expect(throws: WASIAbi.Errno.ENOTDIR) {
                            try child.changeProcessDirectory(directory: 4, path: ".")
                        }
                    } else {
                        try #require(prestat.implementation(memory, [.i32(rootSlot), .i32(0), .i32(1)]) == badFD)
                        #expect(try close.implementation(memory, [.i32(rootSlot)]) == badFD)
                        #expect(try read.implementation(memory, [.i32(rootSlot), .i32(0), .i32(1), .i32(8)]) == badFD)
                        let renumber = try #require(functions["fd_renumber"])
                        #expect(try renumber.implementation(memory, [.i32(4), .i32(rootSlot)]) == badFD)
                        #expect(throws: WASIAbi.Errno.EBADF) { try child.duplicateProcessDescriptor(4, to: rootSlot) }
                        #expect(throws: WASIAbi.Errno.EBADF) { try child.processDescriptorFlags(rootSlot, value: 1) }
                        for directory in [rootSlot, UInt32(Int32.max)] {
                            try #require(fdstat.implementation(memory, [.i32(directory), .i32(64)]) == [.i32(0)])
                            let info = try WASIAbi.FdStat.readFromGuest(.init(offset: 64), in: memory)
                            #expect(info.fsFileType == .DIRECTORY)
                            #expect(info.fsFlags.isEmpty)
                            #expect(info.fsRightsBase == .DIRECTORY_BASE_RIGHTS)
                            #expect(info.fsRightsInheriting == .DIRECTORY_INHERITING_RIGHTS)
                        }
                        try child.changeProcessDirectory(directory: rootSlot, path: ".")
                        memory.write(Array("file".utf8), at: 0)
                        #expect(try stat.implementation(memory, [.i32(rootSlot), .i32(0), .i32(0), .i32(4), .i32(64)]) == [.i32(0)])
                        let open = try #require(functions["path_open"])
                        try #require(
                            open.implementation(
                                memory,
                                [
                                    .i32(rootSlot), .i32(0), .i32(0), .i32(4), .i32(0), .i64(WASIAbi.Rights.FD_READ.rawValue),
                                    .i64(0), .i32(0), .i32(64),
                                ]) == [.i32(0)])
                        let opened = memory.read(count: 4, at: 64).withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
                        #expect(try close.implementation(memory, [.i32(opened)]) == [.i32(0)])
                        for path in ["..", "escape"] {
                            #expect(throws: WASIAbi.Errno.EPERM) {
                                try child.changeProcessDirectory(directory: rootSlot, path: path)
                            }
                        }
                    }
                    for slot in UInt32(3)...9 {
                        #expect(try close.implementation(memory, [.i32(slot)]) == [.i32(0)])
                        #expect(try close.implementation(memory, [.i32(slot)]) == badFD)
                    }
                }
            }
        }

        @Test(arguments: [false, true], [false, true])
        func legacyHighSlotRoundTripsAsAnOrdinaryDescriptor(exact: Bool, directory: Bool) throws {
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let file = root.appendingPathComponent("file")
            try Data([42]).write(to: file)
            let native = Darwin.open(directory ? root.path : file.path, O_RDONLY | O_CLOEXEC)
            try #require(native >= 0)
            defer { _ = Darwin.close(native) }
            let high = UInt32(Int32.max - 1)
            let grant = WASIBridgeToHost.InheritedDescriptor(
                descriptor: native, slot: high, closeOnExec: !directory, kind: directory ? .directory(preopen: "/") : .file)
            let configuration: WASIBridgeToHost.FileSystemOptions = exact ? .host() : .host().withStdio()
            let parent = try WASIBridgeToHost(fileSystem: configuration)
            let child = try WASIBridgeToHost(fileSystem: configuration)
            try child.runAndClose { child in
                try parent.runAndClose { parent in
                    if exact {
                        try parent.installExactProcessDescriptors([grant])
                        try parent.withExactProcessDescriptors { records in
                            try #require(records.map(\.slot) == [high])
                            try child.installExactProcessDescriptors(records)
                        }
                    } else {
                        try parent.installInheritedProcessDescriptors([grant])
                        try parent.withExtraProcessDescriptors { records in
                            try #require(records.map(\.slot) == [high])
                            try child.installInheritedProcessDescriptors(records)
                        }
                    }
                    #expect(!parent.hasProcessRootDirectory)
                }
                #expect(!child.hasProcessRootDirectory)
                #expect(try child.processDescriptorFlags(high, value: -1) == (directory ? 0 : 1))
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = child.hostFunctions(
                    capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                let fdstat = try #require(functions["fd_fdstat_get"])
                let close = try #require(functions["fd_close"])
                let pathStat = try #require(functions["path_filestat_get"])
                let prestat = try #require(functions["fd_prestat_dir_name"])
                let memory = TestSupport.TestGuestMemory()
                let ok: [Value] = [.i32(0)]
                let badFD: [Value] = [.i32(UInt32(WASIAbi.Errno.EBADF.rawValue))]
                let notDir: [Value] = [.i32(UInt32(WASIAbi.Errno.ENOTDIR.rawValue))]
                try #require(fdstat.implementation(memory, [.i32(high), .i32(64)]) == ok)
                let info = try WASIAbi.FdStat.readFromGuest(.init(offset: 64), in: memory)
                #expect(info.fsFileType == (directory ? .DIRECTORY : .REGULAR_FILE))
                #expect(try child.processStat(at: high).st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG))
                if directory {
                    #expect(try prestat.implementation(memory, [.i32(high), .i32(32), .i32(1)]) == ok)
                    #expect(memory.read(count: 1, at: 32) == Array("/".utf8))
                }
                memory.write(Array("file".utf8), at: 0)
                #expect(try pathStat.implementation(memory, [.i32(high), .i32(0), .i32(0), .i32(4), .i32(64)]) == (directory ? ok : notDir))
                try child.duplicateProcessDescriptor(high, to: 7)
                try child.duplicateProcessDescriptor(high, to: high)
                #expect(try child.processDescriptorFlags(high, value: -1) == (directory ? 0 : 1))
                #expect(try close.implementation(memory, [.i32(high)]) == ok)
                #expect(try fdstat.implementation(memory, [.i32(high), .i32(64)]) == badFD)
                #expect(try child.duplicateProcessDescriptor(7, minimum: high) == Int32(high))
                #expect(throws: WASIAbi.Errno.EMFILE) { try child.duplicateProcessDescriptor(7, minimum: high) }
                try child.duplicateProcessDescriptor(7, to: high)
                #expect(try child.processDescriptorFlags(high, value: -1) == 0)
                #expect(try close.implementation(memory, [.i32(high)]) == ok)
            }
        }

        @Test func processRootRequiresAValidExactGrant() throws {
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: base, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: base) }
            let file = base.appendingPathComponent("file")
            try Data().write(to: file)
            let rootFD = Darwin.open(base.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFD >= 0)
            defer { _ = Darwin.close(rootFD) }
            let fileFD = Darwin.open(file.path, O_RDONLY | O_CLOEXEC)
            try #require(fileFD >= 0)
            defer { _ = Darwin.close(fileFD) }
            let selector = WASIBridgeToHost.processRootSelector
            let recordSlot = WASIBridgeToHost.processRootRecordSlot
            let root = WASIBridgeToHost.InheritedDescriptor(
                descriptor: rootFD, slot: recordSlot, closeOnExec: false, kind: .directory(preopen: "/"))
            let ordinary = WASIBridgeToHost.InheritedDescriptor(
                descriptor: rootFD, slot: selector, closeOnExec: false, kind: .directory(preopen: "/"))
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                #expect(throws: WASIAbi.Errno.EINVAL) { try bridge.installInheritedProcessDescriptors([root]) }
                for records in [[root, ordinary], [ordinary, root], [root, root]] {
                    #expect(throws: WASIAbi.Errno.EINVAL) { try bridge.installExactProcessDescriptors(records) }
                }
                #expect(throws: WASIAbi.Errno.EINVAL) {
                    try bridge.installExactProcessDescriptors([
                        .init(descriptor: rootFD, slot: recordSlot, closeOnExec: true, kind: .directory(preopen: "/"))
                    ])
                }
                #expect(throws: WASIAbi.Errno.ENOTDIR) {
                    try bridge.installExactProcessDescriptors([
                        root, .init(descriptor: fileFD, slot: 3, closeOnExec: false, kind: .directory(preopen: nil)),
                    ])
                }
                #expect(!bridge.hasProcessRootDirectory)
                try bridge.installExactProcessDescriptors([root])
                #expect(bridge.hasProcessRootDirectory)
                #expect(throws: WASIAbi.Errno.EINVAL) { try bridge.installInheritedProcessDescriptors([ordinary]) }
            }
            #expect(fcntl(rootFD, F_GETFD) >= 0)
            #expect(!bridge.hasProcessRootDirectory)
        }

        @Test func inheritedPreopenPreservesTheLabelAndConfinesLookups() throws {
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let opened = base.appendingPathComponent("opened")
            let moved = base.appendingPathComponent("moved")
            try fm.createDirectory(at: opened.appendingPathComponent("nested"), withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: base) }
            let original = opened.appendingPathComponent("file")
            try Data("kept".utf8).write(to: original)
            try #require(chmod(original.path, 0o400) == 0)
            try Data("outside".utf8).write(to: base.appendingPathComponent("outside"))
            try fm.createSymbolicLink(atPath: opened.appendingPathComponent("inside").path, withDestinationPath: "file")
            try fm.createSymbolicLink(atPath: opened.appendingPathComponent("escape").path, withDestinationPath: "../outside")
            try fm.createSymbolicLink(atPath: opened.appendingPathComponent("file-slash").path, withDestinationPath: "file/")
            try fm.createSymbolicLink(atPath: opened.appendingPathComponent("nested/escape").path, withDestinationPath: "../../outside")
            try fm.createSymbolicLink(atPath: opened.appendingPathComponent("outside-dir").path, withDestinationPath: "..")

            let child = try WASIBridgeToHost(fileSystem: .host().withStdio())
            try child.runAndClose { child in
                let directory = Darwin.open(opened.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
                try #require(directory >= 0)
                defer { _ = Darwin.close(directory) }
                let parent = try WASIBridgeToHost(fileSystem: .host().withStdio())
                try parent.runAndClose { parent in
                    try parent.installInheritedProcessDescriptors([
                        .init(descriptor: directory, slot: 3, closeOnExec: false, kind: .directory(preopen: "/guest"))
                    ])
                    try fm.moveItem(at: opened, to: moved)
                    try fm.createDirectory(at: opened, withIntermediateDirectories: false)
                    try Data("wrong".utf8).write(to: opened.appendingPathComponent("file"))
                    try parent.withExtraProcessDescriptors { receipt in
                        #expect(receipt.map(\.slot) == [3])
                        try child.installInheritedProcessDescriptors(receipt)
                    }
                }
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = child.hostFunctions(capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                let prestat = try #require(functions["fd_prestat_dir_name"])
                let open = try #require(functions["path_open"])
                let filestat = try #require(functions["path_filestat_get"])
                let rename = try #require(functions["path_rename"])
                let memory = TestSupport.TestGuestMemory()
                #expect(try prestat.implementation(memory, [.i32(3), .i32(64), .i32(6)]) == [.i32(0)])
                #expect(memory.read(count: 6, at: 64) == Array("/guest".utf8))

                func getStat(_ path: String, slot: UInt32 = 3, follow: Bool = true) throws -> [Value] {
                    let bytes = Array(path.utf8)
                    memory.write(bytes, at: 0)
                    return try filestat.implementation(memory, [.i32(slot), .i32(follow ? 1 : 0), .i32(0), .i32(UInt32(bytes.count)), .i32(128)])
                }
                #expect(try getStat("inside") == [.i32(0)])
                #expect(try getStat("escape", follow: false) == [.i32(0)])
                let denied: [Value] = [.i32(UInt32(WASIAbi.Errno.EPERM.rawValue))]
                #expect(try getStat("escape") == denied)
                #expect(try getStat("file-slash") == [.i32(UInt32(WASIAbi.Errno.ENOTDIR.rawValue))])
                for path in ["../outside", base.appendingPathComponent("outside").path, "nested/../../outside", "outside-dir/outside"] {
                    #expect(try getStat(path, follow: false) == denied)
                }
                let readlink = try #require(functions["path_readlink"])
                memory.write(Array("inside".utf8), at: 0)
                #expect(try readlink.implementation(memory, [.i32(3), .i32(0), .i32(6), .i32(32), .i32(16), .i32(64)]) == [.i32(0)])
                #expect(memory.read(count: 4, at: 32) == Array("file".utf8))

                let setTimes = try #require(functions["path_filestat_set_times"])
                let timestamp: UInt64 = 1_700_000_000_000_000_000
                func updateTime(_ path: String, follow: Bool) throws -> [Value] {
                    let bytes = Array(path.utf8)
                    memory.write(bytes, at: 0)
                    return try setTimes.implementation(
                        memory,
                        [
                            .i32(3), .i32(follow ? 1 : 0), .i32(0), .i32(UInt32(bytes.count)), .i64(0), .i64(timestamp), .i32(4),
                        ])
                }
                for (path, follow) in [("inside", true), ("nested", true), ("escape", false)] {
                    #expect(try updateTime(path, follow: follow) == [.i32(0)])
                    var attrs = stat()
                    let target = moved.appendingPathComponent(path).path
                    try #require(Darwin.fstatat(AT_FDCWD, target, &attrs, follow ? 0 : AT_SYMLINK_NOFOLLOW) == 0)
                    #expect(attrs.st_mtimespec.tv_sec == 1_700_000_000)
                }
                #expect(try updateTime("escape", follow: true) == denied)
                #expect(try updateTime("..", follow: false) == denied)

                func openPath(_ path: String, options: WASIAbi.Oflags) throws -> UInt32 {
                    let bytes = Array(path.utf8)
                    memory.write(bytes, at: 0)
                    try #require(
                        open.implementation(
                            memory,
                            [
                                .i32(3), .i32(1), .i32(0), .i32(UInt32(bytes.count)), .i32(UInt32(options.rawValue)),
                                .i64(WASIAbi.Rights.FD_READ.rawValue), .i64(0), .i32(0), .i32(64),
                            ]) == [.i32(0)])
                    return memory.read(count: 4, at: 64).enumerated().reduce(0) { $0 | UInt32($1.element) << ($1.offset * 8) }
                }
                let nested = try openPath("nested", options: .DIRECTORY)
                #expect(try getStat("escape", slot: nested) == denied)
                let file = try openPath("inside", options: [])
                let read = try #require(functions["fd_read"])
                memory.write([32, 0, 0, 0, 4, 0, 0, 0], at: 0)
                #expect(try read.implementation(memory, [.i32(file), .i32(0), .i32(1), .i32(8)]) == [.i32(0)])
                #expect(memory.read(count: 4, at: 32) == Array("kept".utf8))
                memory.write(Array("file".utf8), at: 0)
                memory.write(Array("renamed".utf8), at: 32)
                #expect(try rename.implementation(memory, [.i32(3), .i32(0), .i32(4), .i32(3), .i32(32), .i32(7)]) == [.i32(0)])
                #expect(try Data(contentsOf: moved.appendingPathComponent("renamed")) == Data("kept".utf8))
                #expect(try Data(contentsOf: opened.appendingPathComponent("file")) == Data("wrong".utf8))
                #if os(iOS)
                    let link = try #require(functions["path_link"])
                    #expect(try link.implementation(memory, [.i32(3), .i32(0), .i32(32), .i32(7), .i32(3), .i32(0), .i32(4)]) == [.i32(UInt32(WASIAbi.Errno.ENOTSUP.rawValue))])
                #endif
                let close = try #require(functions["fd_close"])
                #expect(try close.implementation(memory, [.i32(3)]) == [.i32(0)])
                #expect(try getStat(base.appendingPathComponent("outside").path, follow: false) == [.i32(UInt32(WASIAbi.Errno.EBADF.rawValue))])
                #expect(try close.implementation(memory, [.i32(nested)]) == [.i32(0)])
                // A file-only extra receipt cannot encode the remaining confinement.
                #expect(throws: WASIAbi.Errno.ENOTSUP) { try child.withExtraProcessDescriptors { _ in } }
            }
        }

        @Test func rejectsMixedPreopensAndDoesNotPublishAnInvalidGrant() throws {
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: base, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: base) }
            var directory = Darwin.open(base.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(directory >= 0)
            defer { if directory >= 0 { _ = Darwin.close(directory) } }
            let file = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
            try #require(file >= 0)
            defer { _ = Darwin.close(file) }
            let grant = WASIBridgeToHost.InheritedDescriptor(descriptor: directory, slot: 8, closeOnExec: false, kind: .directory(preopen: "/grant"))
            let invalid = WASIBridgeToHost.InheritedDescriptor(descriptor: file, slot: 9, closeOnExec: false, kind: .directory(preopen: nil))
            let legacy = try WASIBridgeToHost(
                fileSystem: .host().withStdio().withPreopens([
                    .init(guestPath: "/legacy", hostPath: base.path)
                ]))
            try legacy.runAndClose { legacy in
                #expect(throws: WASIAbi.Errno.ENOTSUP) { try legacy.installInheritedProcessDescriptors([grant]) }
                #if os(iOS)
                    #expect(throws: WASIAbi.Errno.ENOTSUP) { try legacy.withExtraProcessDescriptors { _ in } }
                #else
                    try legacy.withExtraProcessDescriptors { #expect($0.map(\.slot) == [3]) }
                #endif
            }
            let child = try WASIBridgeToHost(fileSystem: .host().withStdio())
            try child.runAndClose { child in
                #expect(throws: WASIAbi.Errno.ENOTDIR) { try child.installInheritedProcessDescriptors([grant, invalid]) }
                try child.withExtraProcessDescriptors { #expect($0.isEmpty) }
                try child.installInheritedProcessDescriptors([grant])
                try child.withExtraProcessDescriptors { #expect($0.map(\.slot) == [8]) }
            }
            #expect(fcntl(directory, F_GETFD) == FD_CLOEXEC)
            #if os(macOS)
                try #require(Darwin.close(directory) == 0)
                directory = -1
                let path = try TestSupport.realPath(base.path)
                #expect(try !TestSupport.openDescriptorPaths().contains(path))
            #endif
        }
    }
#endif
