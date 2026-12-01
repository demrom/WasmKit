#if canImport(Darwin) && FileSystem
    import Darwin
    import Foundation
    import Testing
    import WasmKit
    @_spi(WASIPlatform) import WASI

    @Suite struct ProcessWorkingDirectoryTests {
        @Test func replacementKeepsTheDirectoryOpenWithoutInheritingTheSourceSlot() throws {
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            let child = root.appendingPathComponent("child", isDirectory: true)
            let moved = root.appendingPathComponent("renamed", isDirectory: true)
            try fm.createDirectory(at: child, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: root) }
            func put(_ value: UInt8, in directory: URL) throws {
                let image = directory.appendingPathComponent("image")
                try Data([value]).write(to: image)
                try #require(chmod(image.path, 0o700) == 0)
            }
            try put(82, in: child)
            let fd = Darwin.open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = Darwin.close(fd) }
            let cwd = WASIBridgeToHost.processWorkingDirectorySlot
            let old = try WASIBridgeToHost(fileSystem: .host())
            try old.runAndClose { old in
                try old.installInheritedProcessDescriptors([
                    .init(descriptor: fd, slot: 3, closeOnExec: true, kind: .directory(preopen: nil)),
                ])
                try old.changeProcessDirectory(directory: 3, path: "child")
                try fm.moveItem(at: child, to: moved)
                try fm.createDirectory(at: child, withIntermediateDirectories: false)
                try put(88, in: child)
                #expect(throws: WASIAbi.Errno.ENOENT) { try old.changeProcessDirectory(directory: cwd, path: "absent") }
                #expect(throws: WASIAbi.Errno.EPERM) { try old.changeProcessDirectory(directory: cwd, path: "..") }
                let replacement = try old.makeProcessExecBridge(args: [], environmentEntries: [])
                try replacement.runAndClose { replacement in
                    try old.close()
                    #expect(!replacement.containsProcessDescriptor(3))
                    #expect(!replacement.containsProcessDescriptor(cwd))
                    try replacement.withProcessExecutable(directory: cwd, path: "image") { image in
                        var byte: UInt8 = 0
                        #expect(Darwin.read(image, &byte, 1) == 1 && byte == 82)
                    }

                    // (module (memory (export "memory") 1))
                    let module = try parseWasm(bytes: [0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1,
                                                       7, 10, 1, 6, 109, 101, 109, 111, 114, 121, 2, 0])
                    let instance = try module.instantiate(store: Store(engine: Engine()))
                    let memory = try #require(instance.exports[memory: "memory"])
                    try memory.withUnsafeMutableBufferPointer(offset: 16, count: 5) { image in
                        Array("image".utf8).withUnsafeBytes { image.copyMemory(from: $0) }
                    }
                    let calls = try #require(replacement.wasiHostModules(Memory.self)["wasi_snapshot_preview1"]?.functions)
                    let open = try #require(calls["path_open"])
                    let args: [Value] = [.i32(cwd), .i32(1), .i32(16), .i32(5), .i32(0),
                                         .i64(WASIAbi.Rights.FD_READ.rawValue), .i64(0), .i32(0), .i32(32)]
                    #expect(try open.implementation(memory, args) == [.i32(0)])
                    let slot = try memory.withUnsafeBufferPointer(offset: 32, count: 4) { $0.loadUnaligned(as: UInt32.self) }
                    let opened = try replacement.duplicateProcessHostDescriptor(slot, writing: false)
                    defer { _ = Darwin.close(opened) }
                    var byte: UInt8 = 0
                    #expect(Darwin.read(opened, &byte, 1) == 1 && byte == 82)
                    let close = try #require(calls["fd_close"])
                    #expect(try close.implementation(memory, [.i32(cwd)]) == [.i32(UInt32(WASIAbi.Errno.EBADF.rawValue))])
                    #expect(try open.implementation(memory, args) == [.i32(0)])
                }
            }
        }
    }
#endif
