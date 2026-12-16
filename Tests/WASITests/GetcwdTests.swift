import Foundation
import Testing
@_spi(WASIPlatform) import WASI
import WasmTypes

@Suite struct GetcwdTests {
    @Test func reportsShortBufferAndWritesOnlyThePath() throws {
        let cwd = FileManager.default.currentDirectoryPath
        let expected = Array(cwd.utf8) + [0]
        let bridge = try WASIBridgeToHost(fileSystem: .host())
        try bridge.runAndClose { bridge in
            let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(capabilities: WASICapability<TestSupport.TestGuestMemory>.all)
            let getcwd = try #require(functions["ashell_getcwd"])
            let memory = TestSupport.TestGuestMemory()
            let result: UInt32 = 8192
            memory.write([0xAB], at: 0)
            let short = try getcwd.implementation(memory, [.i32(0), .i32(1), .i32(result)])
            #expect(short == [.i32(UInt32(WASIAbi.Errno.ERANGE.rawValue))])
            #expect(memory.read(count: 1, at: 0) == [0xAB])
            memory.write([0xCD], at: UInt(expected.count))
            let status = try getcwd.implementation(memory, [.i32(0), .i32(4096), .i32(result)])
            #expect(status == [.i32(0)])
            #expect(memory.read(count: expected.count + 1) == expected + [0xCD])
            let used = try UnsafeGuestPointer<WASIAbi.Size>(offset: result).read(from: memory)
            #expect(used == UInt32(expected.count))
        }
    }
}

#if (os(macOS) || os(iOS)) && FileSystem
    import Darwin

    @Suite struct ProcessWorkingDirectoryPathTests {
        @Test func reportsTheLiveGuestPathAcrossRenameRedirectionAndSnapshot() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let sub = root.appendingPathComponent("sub")
            try fm.createDirectory(at: sub, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: root) }
            let output = root.appendingPathComponent("output")
            let outputFd = open(output.path, O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL, 0o600)
            try #require(outputFd >= 0)
            defer { _ = close(outputFd) }
            let rootFd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFd >= 0)
            defer { _ = close(rootFd) }
            let rootSelector = WASIBridgeToHost.processRootSelector
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors(
                    [
                        .init(descriptor: rootFd, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/")),
                        .init(descriptor: rootFd, slot: 4, closeOnExec: false, kind: .directory(preopen: ".")),
                        .init(descriptor: outputFd, slot: 5, closeOnExec: false, kind: .file),
                    ], workingDirectory: rootFd)
                #expect(try bridge.processWorkingDirectoryPath() == "/")
                try bridge.changeProcessDirectory(directory: 4, path: "sub")
                #expect(try bridge.processWorkingDirectoryPath() == "/sub")
                try fm.moveItem(at: sub, to: root.appendingPathComponent("renamed"))
                try fm.createDirectory(at: sub, withIntermediateDirectories: false)
                #expect(try bridge.processWorkingDirectoryPath() == "/renamed")
                try bridge.duplicateProcessDescriptor(5, to: 4)
                #expect(throws: WASIAbi.Errno.ENOTDIR) { try bridge.changeProcessDirectory(directory: 4, path: ".") }
                #expect(try bridge.processWorkingDirectoryPath() == "/renamed")
                try bridge.withExactProcessSnapshot { descriptors, workingDirectory in
                    let child = try WASIBridgeToHost(fileSystem: .host())
                    try child.runAndClose { child in
                        try child.installExactProcessDescriptors(descriptors, workingDirectory: #require(workingDirectory))
                        #expect(try child.processWorkingDirectoryPath() == "/renamed")
                        try child.changeProcessDirectory(directory: rootSelector, path: ".")
                        #expect(try child.processWorkingDirectoryPath() == "/")
                    }
                }
            }
            #expect(throws: WASIAbi.Errno.EBADF) { try bridge.processWorkingDirectoryPath() }
        }

        @Test func creationRequiresDirectoryGrantsBeforeSlotLookup() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.createProcessDirectory(directory: 9, path: "unavailable", mode: 0o700)
                }
            }
        }

        @Test func parentLookupFollowsTheHeldCwdAcrossAncestorReplacement() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let fixture = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = fixture.appendingPathComponent("root")
            let parent = root.appendingPathComponent("parent")
            let moved = root.appendingPathComponent("moved")
            try fm.createDirectory(at: parent.appendingPathComponent("cwd"), withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: fixture) }
            try Data([42]).write(to: parent.appendingPathComponent("marker"))
            try Data([99]).write(to: fixture.appendingPathComponent("marker"))
            try fm.createSymbolicLink(atPath: parent.appendingPathComponent("escape").path, withDestinationPath: "../../marker")
            let rootFD = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFD >= 0)
            defer { _ = close(rootFD) }

            let rootSlot = WASIBridgeToHost.processRootSelector
            let cwdSlot = UInt32(Int32.max)
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors(
                    [
                        .init(descriptor: rootFD, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/")),
                        .init(descriptor: rootFD, slot: 4, closeOnExec: false, kind: .directory(preopen: nil)),
                    ],
                    workingDirectory: rootFD)
                try bridge.changeProcessDirectory(directory: rootSlot, path: "parent/cwd")
                try bridge.changeProcessDirectory(directory: cwdSlot, path: "..")
                #expect(try bridge.processWorkingDirectoryPath() == "/parent")
                try bridge.changeProcessDirectory(directory: cwdSlot, path: "cwd")
                try fm.moveItem(at: parent, to: moved)
                try fm.createDirectory(at: parent.appendingPathComponent("cwd"), withIntermediateDirectories: true)
                try Data([99, 99]).write(to: parent.appendingPathComponent("marker"))

                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(capabilities: [.stdio, .fileSystem])
                let pathOpen = try #require(functions["path_open"])
                let pathStat = try #require(functions["path_filestat_get"])
                let read = try #require(functions["fd_read"])
                let memory = TestSupport.TestGuestMemory()
                let path = Array("../marker".utf8)
                memory.write(path, at: 0)
                let pathLength = UInt32(path.count)
                try #require(pathStat.implementation(memory, [.i32(cwdSlot), .i32(1), .i32(0), .i32(pathLength), .i32(64)]) == [.i32(0)])
                let info = try WASIAbi.Filestat.readFromGuest(.init(offset: 64), in: memory)
                #expect(info.size == 1)
                try #require(
                    pathOpen.implementation(
                        memory,
                        [.i32(cwdSlot), .i32(1), .i32(0), .i32(pathLength), .i32(0), .i64(WASIAbi.Rights.FD_READ.rawValue), .i64(0), .i32(0), .i32(64)])
                        == [.i32(0)])
                let opened = memory.read(count: 4, at: 64).withUnsafeBytes { UInt32(littleEndian: $0.loadUnaligned(as: UInt32.self)) }
                memory.write([32, 0, 0, 0, 1, 0, 0, 0], at: 0)
                try #require(read.implementation(memory, [.i32(opened), .i32(0), .i32(1), .i32(64)]) == [.i32(0)])
                #expect(memory.read(count: 1, at: 32) == [42])

                let denied: [Value] = [.i32(UInt32(WASIAbi.Errno.EPERM.rawValue))]
                let escape = Array("../escape".utf8)
                memory.write(escape, at: 0)
                let escapeLength = UInt32(escape.count)
                #expect(try pathStat.implementation(memory, [.i32(cwdSlot), .i32(1), .i32(0), .i32(escapeLength), .i32(64)]) == denied)
                #expect(
                    try pathOpen.implementation(
                        memory,
                        [.i32(cwdSlot), .i32(1), .i32(0), .i32(escapeLength), .i32(0), .i64(WASIAbi.Rights.FD_READ.rawValue), .i64(0), .i32(0), .i32(64)])
                        == denied)
                #expect(try bridge.processStat(directory: cwdSlot, path: "../marker", symlinkFollow: true).st_size == 1)
                try bridge.setProcessPermissions(directory: cwdSlot, path: "../marker", mode: 0o700)
                try bridge.withProcessExecutable(directory: cwdSlot, path: "../marker") { fd in
                    var byte: UInt8 = 0
                    #expect(Darwin.read(fd, &byte, 1) == 1)
                    #expect(byte == 42)
                }
                func openForWrite(_ name: String, _ flags: WASIAbi.Oflags) throws {
                    let bytes = Array(name.utf8)
                    memory.write(bytes, at: 0)
                    try #require(
                        pathOpen.implementation(
                            memory,
                            [.i32(cwdSlot), .i32(1), .i32(0), .i32(UInt32(bytes.count)), .i32(UInt32(flags.rawValue)),
                             .i64(WASIAbi.Rights.FD_WRITE.rawValue), .i64(0), .i32(0), .i32(64)]) == [.i32(0)])
                }
                try openForWrite("../marker", .TRUNC)
                #expect(try Data(contentsOf: moved.appendingPathComponent("marker")).isEmpty)
                #expect(try Data(contentsOf: parent.appendingPathComponent("marker")) == Data([99, 99]))
                try openForWrite("../new", [.CREAT, .EXCL])
                #expect(fm.fileExists(atPath: moved.appendingPathComponent("new").path))
                #expect(!fm.fileExists(atPath: parent.appendingPathComponent("new").path))
                try bridge.createProcessDirectory(directory: cwdSlot, path: "../out", mode: 0o700)
                let file = try bridge.openProcessFile(
                    directory: cwdSlot, path: "../out/created", oflags: [.CREAT, .EXCL], accessMode: .write,
                    fdflags: [], symlinkFollow: false, mode: 0o600)
                #expect(try bridge.processStat(at: file).st_mode & 0o777 == 0o600)
                #expect(fm.fileExists(atPath: moved.appendingPathComponent("out/created").path))
                #expect(!fm.fileExists(atPath: parent.appendingPathComponent("out").path))

                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.processStat(directory: cwdSlot, path: "../escape", symlinkFollow: true) }
                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.changeProcessDirectory(directory: cwdSlot, path: "../../..") }
                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.changeProcessDirectory(directory: 4, path: "..") }
                try bridge.changeProcessDirectory(directory: cwdSlot, path: "./../")
                #expect(try bridge.processWorkingDirectoryPath() == "/moved")

                try bridge.changeProcessDirectory(directory: cwdSlot, path: "cwd")
                try fm.moveItem(at: moved, to: fixture.appendingPathComponent("outside"))
                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.changeProcessDirectory(directory: cwdSlot, path: "..") }
                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.processStat(directory: cwdSlot, path: "../marker", symlinkFollow: true) }
            }
        }

        @Test(arguments: [
            "path_create_directory", "path_unlink_file", "path_remove_directory", "path_readlink", "path_rename",
        ])
        func preview1ParentOperationsUseTheOriginalAncestor(functionName: String) throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let fixture = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = fixture.appendingPathComponent("root")
            let parent = root.appendingPathComponent("parent")
            let moved = root.appendingPathComponent("moved")
            try fm.createDirectory(at: parent.appendingPathComponent("cwd"), withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: fixture) }
            let rootFD = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFD >= 0)
            defer { _ = close(rootFD) }

            func makeEntries(in directory: URL, payload: UInt8) throws {
                try fm.createDirectory(at: directory.appendingPathComponent("empty"), withIntermediateDirectories: false)
                try Data([payload]).write(to: directory.appendingPathComponent("file"))
                try fm.createSymbolicLink(atPath: directory.appendingPathComponent("link").path, withDestinationPath: "target-\(payload)")
            }
            try makeEntries(in: parent, payload: 42)
            try makeEntries(in: fixture, payload: 99)
            try fm.createSymbolicLink(atPath: parent.appendingPathComponent("escape").path, withDestinationPath: "../..")

            let rootSelector = WASIBridgeToHost.processRootSelector
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: rootFD, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/")),
                    .init(descriptor: rootFD, slot: 4, closeOnExec: false, kind: .directory(preopen: nil)),
                ])
                try bridge.changeProcessDirectory(directory: rootSelector, path: "parent/cwd")
                try fm.moveItem(at: parent, to: moved)
                try fm.createDirectory(at: parent.appendingPathComponent("cwd"), withIntermediateDirectories: true)
                try makeEntries(in: parent, payload: 99)

                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(capabilities: [.fileSystem])
                let operation = try #require(functions[functionName])
                let memory = TestSupport.TestGuestMemory()
                let ok: [Value] = [.i32(0)]
                let denied: [Value] = [.i32(UInt32(WASIAbi.Errno.EPERM.rawValue))]
                func call(_ path: String, destination: String = "../renamed", destinationFD: Value = .i32(UInt32(Int32.max)), sourceFD: Value = .i32(UInt32(Int32.max))) throws -> [Value] {
                    let bytes = Array(path.utf8)
                    memory.write(bytes, at: 0)
                    var arguments: [Value] = [sourceFD, .i32(0), .i32(UInt32(bytes.count))]
                    if functionName == "path_rename" {
                        let target = Array(destination.utf8)
                        memory.write(target, at: 256)
                        arguments += [destinationFD, .i32(256), .i32(UInt32(target.count))]
                    } else if functionName == "path_readlink" {
                        arguments += [.i32(256), .i32(64), .i32(512)]
                    }
                    return try operation.implementation(memory, arguments)
                }
                let name: String
                switch functionName {
                case "path_create_directory": name = "out"
                case "path_remove_directory": name = "empty"
                case "path_readlink": name = "link"
                default: name = "file"
                }
                #expect(try call("../../../\(name)") == denied)
                #expect(try call("../escape/\(name)") == denied)
                if functionName == "path_rename" {
                    #expect(try call("../file", destination: "../../../renamed") == denied)
                    #expect(try call("../file", destination: "../escape/renamed") == denied)
                    #expect(try Data(contentsOf: moved.appendingPathComponent("file")) == Data([42]))
                }
                try #require(call("../\(name)") == ok)
                switch functionName {
                case "path_create_directory":
                    #expect(fm.fileExists(atPath: moved.appendingPathComponent("out").path))
                    #expect(!fm.fileExists(atPath: parent.appendingPathComponent("out").path))
                    try #require(call("../new/") == ok)
                    #expect(fm.fileExists(atPath: moved.appendingPathComponent("new").path))
                    #expect(!fm.fileExists(atPath: parent.appendingPathComponent("new").path))
                case "path_rename":
                    #expect(try Data(contentsOf: moved.appendingPathComponent("renamed")) == Data([42]))
                    #expect(try Data(contentsOf: parent.appendingPathComponent("file")) == Data([99]))
                    let rootSlot = Value.i32(rootSelector)
                    try #require(call("../renamed", destination: "mixed", destinationFD: .i32(4)) == ok)
                    try #require(call("mixed", destination: "../restored", sourceFD: rootSlot) == ok)
                    #expect(try Data(contentsOf: moved.appendingPathComponent("restored")) == Data([42]))
                    let source = "source\u{0600}"
                    let destination = "destination\u{0600}"
                    let sourceDirectory = moved.appendingPathComponent(source)
                    try fm.createDirectory(at: sourceDirectory, withIntermediateDirectories: false)
                    try Data([42]).write(to: sourceDirectory.appendingPathComponent("marker"))
                    try #require(call("../\(source)///", destination: "../intermediate") == ok)
                    try #require(call("../intermediate", destination: "../\(destination)/") == ok)
                    #expect(try Data(contentsOf: moved.appendingPathComponent(destination).appendingPathComponent("marker")) == Data([42]))
                    #expect(!fm.fileExists(atPath: sourceDirectory.path))
                    #expect(!fm.fileExists(atPath: parent.appendingPathComponent(destination).path))
                case "path_readlink":
                    let count = try UnsafeGuestPointer<WASIAbi.Size>(offset: 512).read(from: memory)
                    #expect(memory.read(count: Int(count), at: 256) == Array("target-42".utf8))
                default:
                    #expect(!fm.fileExists(atPath: moved.appendingPathComponent(name).path))
                    #expect(fm.fileExists(atPath: parent.appendingPathComponent(name).path))
                }
                #expect(try Data(contentsOf: fixture.appendingPathComponent("file")) == Data([99]))
                #expect(fm.fileExists(atPath: fixture.appendingPathComponent("empty").path))
                #expect(!fm.fileExists(atPath: fixture.appendingPathComponent("out").path))
                #expect(!fm.fileExists(atPath: fixture.appendingPathComponent("renamed").path))
            }
        }

        @Test func preview1RenameUsesOneCwdDuringConcurrentChdir() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try fm.createDirectory(at: root, withIntermediateDirectories: false)
            defer { try? fm.removeItem(at: root) }
            let directories = ["first", "second"]
            let count = 96
            for directory in directories {
                let parent = root.appendingPathComponent(directory)
                try fm.createDirectory(at: parent.appendingPathComponent("cwd"), withIntermediateDirectories: true)
                for index in 0..<count {
                    try Data(directory.utf8).write(to: parent.appendingPathComponent("source-\(index)"))
                }
            }
            let rootFD = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFD >= 0)
            defer { _ = close(rootFD) }

            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                let rootSlot = WASIBridgeToHost.processRootSelector
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: rootFD, slot: WASIBridgeToHost.processRootRecordSlot, closeOnExec: false, kind: .directory(preopen: "/"))
                ])
                try bridge.changeProcessDirectory(directory: rootSlot, path: "first/cwd")
                let started = DispatchSemaphore(value: 0)
                let stop = DispatchSemaphore(value: 0)
                let stopped = DispatchGroup()
                DispatchQueue.global().async(group: stopped) {
                    var next = 1
                    started.signal()
                    while stop.wait(timeout: .now()) == .timedOut {
                        do {
                            try bridge.changeProcessDirectory(directory: rootSlot, path: "\(directories[next])/cwd")
                        } catch {
                            Issue.record(error)
                            break
                        }
                        next = 1 - next
                    }
                }
                defer {
                    stop.signal()
                    #expect(stopped.wait(timeout: .now() + 5) == .success)
                }
                try #require(started.wait(timeout: .now() + 5) == .success)

                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(capabilities: [.fileSystem])
                let rename = try #require(functions["path_rename"])
                let memory = TestSupport.TestGuestMemory()
                let cwd = Value.i32(UInt32(Int32.max))
                for index in 0..<count {
                    let source = Array("../source-\(index)".utf8)
                    let destination = Array("../destination-\(index)".utf8)
                    memory.write(source, at: 0)
                    memory.write(destination, at: 256)
                    try #require(
                        rename.implementation(memory, [cwd, .i32(0), .i32(UInt32(source.count)), cwd, .i32(256), .i32(UInt32(destination.count))])
                            == [.i32(0)])
                }
                for index in 0..<count {
                    let destinations = directories.compactMap { directory -> (String, Data)? in
                        let path = root.appendingPathComponent(directory).appendingPathComponent("destination-\(index)")
                        return (try? Data(contentsOf: path)).map { (directory, $0) }
                    }
                    let (directory, contents) = try #require(destinations.first)
                    try #require(destinations.count == 1)
                    try #require(contents == Data(directory.utf8), "rename sampled cwd twice for file \(index)")
                }
            }
        }

        @Test func refusesMissingUnrelatedMovedAndRemovedDirectories() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let fixture = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            let root = fixture.appendingPathComponent("root")
            let sub = root.appendingPathComponent("sub")
            let sibling = fixture.appendingPathComponent("root-sibling")
            try fm.createDirectory(at: sub, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: fixture) }
            try fm.createDirectory(at: sibling, withIntermediateDirectories: false)
            let rootFd = open(root.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(rootFd >= 0)
            defer { _ = close(rootFd) }
            let siblingFd = open(sibling.path, O_SEARCH | O_DIRECTORY | O_CLOEXEC)
            try #require(siblingFd >= 0)
            defer { _ = close(siblingFd) }
            let rootGrant = WASIBridgeToHost.InheritedDescriptor(
                descriptor: rootFd, slot: WASIBridgeToHost.processRootRecordSlot,
                closeOnExec: false, kind: .directory(preopen: "/"))

            let missingRoot = try WASIBridgeToHost(fileSystem: .host())
            try missingRoot.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([], workingDirectory: siblingFd)
                #expect(throws: WASIAbi.Errno.EBADF) { try bridge.processWorkingDirectoryPath() }
            }
            let missingCwd = try WASIBridgeToHost(fileSystem: .host())
            try missingCwd.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([rootGrant])
                #expect(throws: WASIAbi.Errno.EBADF) { try bridge.processWorkingDirectoryPath() }
            }

            let unrelated = try WASIBridgeToHost(fileSystem: .host())
            try unrelated.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([rootGrant], workingDirectory: siblingFd)
                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.processWorkingDirectoryPath() }
            }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([rootGrant], workingDirectory: rootFd)
                try bridge.changeProcessDirectory(directory: WASIBridgeToHost.processRootSelector, path: "sub")
                try fm.moveItem(at: sub, to: sibling.appendingPathComponent("moved"))
                try fm.createDirectory(at: sub, withIntermediateDirectories: false)
                #expect(throws: WASIAbi.Errno.EPERM) { try bridge.processWorkingDirectoryPath() }
                try bridge.changeProcessDirectory(directory: WASIBridgeToHost.processRootSelector, path: "sub")
                try fm.removeItem(at: sub)
                try fm.createDirectory(at: sub, withIntermediateDirectories: false)
                #expect(throws: WASIAbi.Errno.ENOENT) { try bridge.processWorkingDirectoryPath() }
            }
        }
    }
#endif
