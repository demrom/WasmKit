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
