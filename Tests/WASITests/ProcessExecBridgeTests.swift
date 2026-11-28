#if canImport(Darwin) && FileSystem
    import Darwin
    import Foundation
    import Testing
    import WasmKit

    @_spi(WASIPlatform) import WASI

    @Suite struct ProcessExecBridgeTests {
        @Test func completeSnapshotKeepsSocketViewsAndPrivateDirectory() throws {
            var sockets: [CInt] = [-1, -1]
            try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
            defer { for socket in sockets { _ = Darwin.close(socket) } }
            let directory = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(directory >= 0)
            defer { _ = Darwin.close(directory) }
            var identity = stat()
            try #require(fstat(directory, &identity) == 0)
            let parent = try WASIBridgeToHost(fileSystem: .host())
            try parent.runAndClose { parent in
                try parent.installInheritedProcessDescriptors([
                    .init(descriptor: sockets[0], slot: 0, closeOnExec: false, kind: .file, guestAccess: .read),
                    .init(descriptor: sockets[0], slot: 1, closeOnExec: true, kind: .file, guestAccess: .write)
                ])
                try parent.installProcessWorkingDirectory(directory)
                var borrowed: [(CInt, stat)] = []
                try parent.withProcessDescriptorSnapshot { entries, cwd in
                    #expect(entries.map(\.slot) == [0, 1])
                    #expect(entries.map(\.closeOnExec) == [false, true])
                    #expect(entries.map(\.guestAccess) == [.read, .write])
                    var observed = stat()
                    try #require(fstat(cwd, &observed) == 0)
                    #expect(observed.st_dev == identity.st_dev && observed.st_ino == identity.st_ino)
                    for fd in entries.map(\.descriptor) + [cwd] {
                        var attributes = stat()
                        try #require(fstat(fd, &attributes) == 0)
                        borrowed.append((fd, attributes))
                    }
                    let child = try WASIBridgeToHost(fileSystem: .host())
                    try child.runAndClose { child in
                        try child.installInheritedProcessDescriptors(entries)
                        #expect(!child.containsProcessDescriptor(2))
                        #expect(try child.processCloseOnExec(1))
                        #expect(throws: WASIAbi.Errno.EBADF) {
                            _ = try child.duplicateProcessHostDescriptor(0, writing: true)
                        }
                    }
                }
                for (fd, original) in borrowed {
                    // A concurrently running test can reuse the descriptor number.
                    var current = stat()
                    #expect(fstat(fd, &current) == -1 || current.st_dev != original.st_dev || current.st_ino != original.st_ino)
                }
            }
        }

        @Test func replacementKeepsOnlyLiveSlotsWithTheirOriginalAccessModes() throws {
            let path = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).path
            let fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0o600)
            try #require(fd >= 0)
            defer { _ = Darwin.close(fd) }
            try #require(unlink(path) == 0)

            let old = try WASIBridgeToHost(fileSystem: .host().withStdio(stdin: fd, stdout: fd, stderr: fd))
            try old.runAndClose { old in
                // (module (memory (export "memory") 1))
                let module = try parseWasm(bytes: [0, 97, 115, 109, 1, 0, 0, 0, 5, 3, 1, 0, 1,
                                                   7, 10, 1, 6, 109, 101, 109, 111, 114, 121, 2, 0])
                let instance = try module.instantiate(store: Store(engine: Engine()))
                let memory = try #require(instance.exports[memory: "memory"])
                let closeInput = try #require(old.wasiHostModules(Memory.self)["wasi_snapshot_preview1"]?.functions["fd_close"])
                #expect(try closeInput.implementation(memory, [.i32(0)]) == [.i32(0)])
                try old.duplicateProcessDescriptor(1, to: 60)
                try old.duplicateProcessDescriptor(60, to: 2)
                _ = try old.processDescriptorFlags(2, value: 1)
                let replacement = try old.makeProcessExecBridge(args: ["custom"], environmentEntries: [])
                try replacement.runAndClose { replacement in
                    #expect(!old.containsProcessDescriptor(0))
                    #expect(old.containsProcessDescriptor(2)) // Preparing a replacement does not consume the old image.
                    #expect(try old.processCloseOnExec(2))
                    #expect(!replacement.containsProcessDescriptor(0))
                    #expect(!replacement.containsProcessDescriptor(2))
                    #expect(!replacement.containsProcessDescriptor(3)) // No default preopen.
                    #expect(throws: WASIAbi.Errno.EBADF) {
                        _ = try replacement.duplicateProcessHostDescriptor(1, writing: false)
                    }
                    try old.close()
                    for (slot, byte): (UInt32, UInt8) in [(1, 65), (60, 66)] {
                        var byte = byte
                        let alias = try replacement.duplicateProcessHostDescriptor(slot, writing: true)
                        defer { _ = Darwin.close(alias) }
                        #expect(Darwin.write(alias, &byte, 1) == 1)
                    }
                }
            }
            #expect(lseek(fd, 0, SEEK_CUR) == 2)
            var bytes = [UInt8](repeating: 0, count: 2)
            #expect(pread(fd, &bytes, bytes.count, 0) == 2)
            #expect(bytes == [65, 66])
        }
    }
#endif
