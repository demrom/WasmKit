#if canImport(Darwin)
    import Darwin
    import Foundation
    import Testing
    @_spi(WASIPlatform) import WASI
    import WasmTypes

    @Suite(.serialized) struct WASIInheritedDescriptorTests {
        @Test func exactTableLeavesStdioHolesAndRejectsExistingEntries() throws {
            let host = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
            try #require(host >= 0)
            defer { _ = Darwin.close(host) }
            let entry = WASIBridgeToHost.InheritedDescriptor(descriptor: host, slot: 1, closeOnExec: false)
            let occupied = try WASIBridgeToHost(fileSystem: .host().withStdio())
            try occupied.runAndClose { bridge in
                #expect(throws: WASIAbi.Errno.EBUSY) { try bridge.installExactProcessDescriptors([entry]) }
            }
            for entries in [[], [entry]] {
                let bridge = try WASIBridgeToHost(fileSystem: .host())
                try bridge.runAndClose { bridge in
                    try bridge.installExactProcessDescriptors(entries)
                    #expect(throws: WASIAbi.Errno.EBUSY) { try bridge.installExactProcessDescriptors([]) }
                    let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                    let stat = try #require(functions["fd_fdstat_get"])
                    let memory = TestSupport.TestGuestMemory()
                    let bad = Value.i32(UInt32(WASIAbi.Errno.EBADF.rawValue))
                    #expect(try stat.implementation(memory, [.i32(0), .i32(0)]) == [bad])
                    #expect(try stat.implementation(memory, [.i32(1), .i32(0)]) == [entries.isEmpty ? bad : .i32(0)])
                    #expect(try stat.implementation(memory, [.i32(2), .i32(0)]) == [bad])
                    #expect(try stat.implementation(memory, [.i32(3), .i32(0)]) == [bad])
                    let pathStat = try #require(functions["path_filestat_get"])
                    let ambientPath = Array("/dev/null".utf8)
                    memory.write(ambientPath, at: 0)
                    #expect(
                        try pathStat.implementation(
                            memory,
                            [
                                .i32(3), .i32(0), .i32(0), .i32(UInt32(ambientPath.count)), .i32(32),
                            ]) == [bad])
                }
                #expect(fcntl(host, F_GETFD) == FD_CLOEXEC)
            }
        }

        @Test func exactSnapshotPreservesHolesAndNarrowedAccess() throws {
            let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try Data("x".utf8).write(to: url)
            defer { try? FileManager.default.removeItem(at: url) }
            let host = Darwin.open(url.path, O_RDWR | O_CLOEXEC)
            try #require(host >= 0)
            defer { _ = Darwin.close(host) }
            let readOnly = Darwin.open(url.path, O_RDONLY | O_CLOEXEC)
            try #require(readOnly >= 0)
            defer { _ = Darwin.close(readOnly) }
            let parent = try WASIBridgeToHost(fileSystem: .host())
            let child = try WASIBridgeToHost(fileSystem: .host())
            try child.runAndClose { child in
                try parent.runAndClose { parent in
                    #expect(throws: WASIAbi.Errno.ENOTSUP) {
                        try parent.installExactProcessDescriptors([.init(descriptor: readOnly, slot: 1, closeOnExec: false, kind: .file, guestAccess: .write)])
                    }
                    try parent.installExactProcessDescriptors([.init(descriptor: host, slot: 1, closeOnExec: true, kind: .file, guestAccess: .read)])
                    try parent.withExactProcessDescriptors { entries in
                        #expect(entries.map(\.slot) == [1])
                        #expect(entries.map(\.closeOnExec) == [true])
                        #expect(entries.first?.guestAccess == .read)
                        try child.installExactProcessDescriptors(entries)
                    }
                }
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = child.hostFunctions(capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                let read = try #require(functions["fd_read"])
                let write = try #require(functions["fd_write"])
                let pwrite = try #require(functions["fd_pwrite"])
                let truncate = try #require(functions["fd_filestat_set_size"])
                let memory = TestSupport.TestGuestMemory()
                memory.write([32, 0, 0, 0, 1, 0, 0, 0], at: 0)
                let bad = Value.i32(UInt32(WASIAbi.Errno.EBADF.rawValue))
                #expect(try read.implementation(memory, [.i32(0), .i32(0), .i32(1), .i32(8)]) == [bad])
                #expect(try read.implementation(memory, [.i32(1), .i32(0), .i32(1), .i32(8)]) == [.i32(0)])
                #expect(memory.read(count: 1, at: 32) == Array("x".utf8))
                memory.write(Array("y".utf8), at: 32)
                #expect(try write.implementation(memory, [.i32(1), .i32(0), .i32(1), .i32(8)]) == [bad])
                #expect(try pwrite.implementation(memory, [.i32(1), .i32(0), .i32(1), .i64(0), .i32(8)]) == [bad])
                #expect(try truncate.implementation(memory, [.i32(1), .i64(0)]) == [bad])
                #expect(try Data(contentsOf: url) == Data("x".utf8))
            }
        }

        @Test func exactSnapshotTransfersBorrowedUnixStreamStdin() throws {
            var stream: [CInt] = [-1, -1]
            try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &stream) == 0)
            defer { for descriptor in stream { _ = Darwin.close(descriptor) } }
            var datagram: [CInt] = [-1, -1]
            try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &datagram) == 0)
            defer { for descriptor in datagram { _ = Darwin.close(descriptor) } }

            let parent = try WASIBridgeToHost(fileSystem: .host().withStdio(stdin: stream[0]))
            let child = try WASIBridgeToHost(fileSystem: .host())
            try child.runAndClose { child in
                let datagramEntry = WASIBridgeToHost.InheritedDescriptor(descriptor: datagram[0], slot: 0, closeOnExec: false)
                #expect(throws: WASIAbi.Errno.ENOTSUP) { try child.installExactProcessDescriptors([datagramEntry]) }
                try parent.runAndClose { parent in
                    let streamEntry = WASIBridgeToHost.InheritedDescriptor(descriptor: stream[0], slot: 8, closeOnExec: false)
                    #expect(throws: WASIAbi.Errno.ENOTSUP) { try parent.installInheritedProcessDescriptors([streamEntry]) }
                    let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = parent.hostFunctions(capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                    let close = try #require(functions["fd_close"])
                    let memory = TestSupport.TestGuestMemory()
                    for slot in [UInt32(1), 2] {
                        try #require(close.implementation(memory, [.i32(slot)]) == [.i32(0)])
                    }
                    try parent.installInheritedProcessDescriptors([], confinePaths: true)
                    try parent.withExactProcessDescriptors { entries in
                        #expect(entries.map(\.slot) == [0])
                        #expect(entries.first?.guestAccess == .read)
                        try child.installExactProcessDescriptors(entries)
                    }
                }
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = child.hostFunctions(capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                let read = try #require(functions["fd_read"])
                let write = try #require(functions["fd_write"])
                let memory = TestSupport.TestGuestMemory()
                memory.write([32, 0, 0, 0, 1, 0, 0, 0], at: 0)
                var byte: UInt8 = 103
                try #require(Darwin.write(stream[1], &byte, 1) == 1)
                #expect(try read.implementation(memory, [.i32(0), .i32(0), .i32(1), .i32(8)]) == [.i32(0)])
                #expect(memory.read(count: 1, at: 32) == [byte])
                #expect(try write.implementation(memory, [.i32(0), .i32(0), .i32(1), .i32(8)]) == [.i32(UInt32(WASIAbi.Errno.EBADF.rawValue))])
            }
            #expect(fcntl(stream[0], F_GETFD) >= 0)
        }

        @Test func rejectsInvalidSnapshotsWithoutInstallingAnySlots() throws {
            let host = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
            try #require(host >= 0)
            defer { _ = Darwin.close(host) }
            let directory = Darwin.open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(directory >= 0)
            defer { _ = Darwin.close(directory) }

            let entry = WASIBridgeToHost.InheritedDescriptor(descriptor: host, slot: 8, closeOnExec: false)
            let bridge = try WASIBridgeToHost(fileSystem: .host().withStdio())
            try bridge.runAndClose { bridge in
                #expect(throws: WASIAbi.Errno.EINVAL) {
                    try bridge.installInheritedProcessDescriptors([entry, entry])
                }
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.installInheritedProcessDescriptors([entry, .init(descriptor: directory, slot: 9, closeOnExec: false)])
                }
                try bridge.withExtraProcessDescriptors { #expect($0.isEmpty) }
                try bridge.installInheritedProcessDescriptors([entry])
                #expect(throws: WASIAbi.Errno.EBUSY) {
                    try bridge.installInheritedProcessDescriptors([entry])
                }
            }
            #expect(throws: WASIAbi.Errno.EBADF) {
                try bridge.installInheritedProcessDescriptors([entry])
            }
            #expect(throws: WASIAbi.Errno.EBADF) {
                try bridge.withExtraProcessDescriptors { _ in }
            }
        }

        @Test func rejectsRenumberedOrClosedStdio() throws {
            let host = Darwin.open("/dev/null", O_WRONLY | O_CLOEXEC)
            try #require(host >= 0)
            defer { _ = Darwin.close(host) }
            let bridge = try WASIBridgeToHost(fileSystem: .host().withStdio())
            try bridge.runAndClose { bridge in
                try bridge.installInheritedProcessDescriptors([.init(descriptor: host, slot: 8, closeOnExec: false)])
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                let renumber = try #require(functions["fd_renumber"])
                let close = try #require(functions["fd_close"])
                let memory = TestSupport.TestGuestMemory()
                try #require(renumber.implementation(memory, [.i32(8), .i32(1)]) == [.i32(0)])
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.withExtraProcessDescriptors { _ in }
                }
                try #require(close.implementation(memory, [.i32(1)]) == [.i32(0)])
                #expect(throws: WASIAbi.Errno.ENOTSUP) {
                    try bridge.withExtraProcessDescriptors { _ in }
                }
                #expect(throws: WASIAbi.Errno.EINVAL) {
                    try bridge.installInheritedProcessDescriptors([.init(descriptor: host, slot: 1, closeOnExec: false)])
                }
            }
        }

        @Test func snapshotClosesCopiesWhenHandoffThrows() throws {
            enum HandoffError: Error { case aborted }
            let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try Data().write(to: url)
            defer { try? FileManager.default.removeItem(at: url) }
            let host = Darwin.open(url.path, O_RDONLY | O_CLOEXEC)
            try #require(host >= 0)
            defer { _ = Darwin.close(host) }

            let bridge = try WASIBridgeToHost(fileSystem: .host().withStdio())
            try bridge.runAndClose { bridge in
                try bridge.installInheritedProcessDescriptors([.init(descriptor: host, slot: 8, closeOnExec: false)])
                var original = stat()
                try #require(fstat(host, &original) == 0)
                var snapshotFD: CInt = -1
                #expect(throws: HandoffError.aborted) {
                    try bridge.withExtraProcessDescriptors { snapshot in
                        snapshotFD = try #require(snapshot.first).descriptor
                        var current = stat()
                        try #require(fstat(snapshotFD, &current) == 0)
                        #expect(current.st_dev == original.st_dev && current.st_ino == original.st_ino)
                        throw HandoffError.aborted
                    }
                }
                try #require(snapshotFD >= 5)
                var current = stat()
                if fstat(snapshotFD, &current) == 0 {
                    #expect(current.st_dev != original.st_dev || current.st_ino != original.st_ino)
                } else {
                    #expect(errno == EBADF)
                }
                #expect(fcntl(host, F_GETFD) >= 0)
            }
        }

        @Test func inheritedSlotsShareAnOffsetWithoutOwningTheHostDescriptor() throws {
            let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try Data("abcdef".utf8).write(to: url)
            defer { try? FileManager.default.removeItem(at: url) }
            let host = Darwin.open(url.path, O_RDONLY | O_CLOEXEC)
            try #require(host >= 0)
            defer { _ = Darwin.close(host) }

            let bridge = try WASIBridgeToHost(fileSystem: .host().withStdio())
            try bridge.runAndClose { bridge in
                try bridge.installInheritedProcessDescriptors([
                    .init(descriptor: host, slot: 8, closeOnExec: true),
                    .init(descriptor: host, slot: 9, closeOnExec: false),
                ])
                try bridge.withExtraProcessDescriptors { snapshot in
                    #expect(snapshot.map(\.slot) == [8, 9])
                    #expect(snapshot.map(\.closeOnExec) == [true, false])
                    for entry in snapshot {
                        let flags = fcntl(entry.descriptor, F_GETFD)
                        #expect(flags >= 0 && flags & FD_CLOEXEC != 0)
                    }
                }
                let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(capabilities: [.stdio, .fileSystem], stubUnlinked: false)
                let read = try #require(functions["fd_read"])
                let memory = TestSupport.TestGuestMemory()
                memory.write([32, 0, 0, 0, 2, 0, 0, 0], at: 0)  // iovec { buffer: 32, length: 2 }

                for (slot, expected) in [(UInt32(8), "ab"), (UInt32(9), "cd")] {
                    let result = try read.implementation(memory, [.i32(slot), .i32(0), .i32(1), .i32(8)])
                    try #require(result == [.i32(0)])
                    #expect(memory.read(count: 4, at: 8) == [2, 0, 0, 0])
                    #expect(memory.read(count: 2, at: 32) == Array(expected.utf8))
                }
                let renumber = try #require(functions["fd_renumber"])
                let close = try #require(functions["fd_close"])
                try #require(renumber.implementation(memory, [.i32(8), .i32(9)]) == [.i32(0)])
                try bridge.withExtraProcessDescriptors { snapshot in
                    #expect(snapshot.map(\.slot) == [9])
                    #expect(snapshot.map(\.closeOnExec) == [true])
                }
                try #require(close.implementation(memory, [.i32(9)]) == [.i32(0)])
                try bridge.installInheritedProcessDescriptors([.init(descriptor: host, slot: 9, closeOnExec: false)])
                try bridge.withExtraProcessDescriptors { #expect($0.map(\.closeOnExec) == [false]) }
            }
            var remaining = [UInt8](repeating: 0, count: 2)
            #expect(Darwin.read(host, &remaining, remaining.count) == 2)
            #expect(remaining == Array("ef".utf8))
        }
    }
#endif
