#if os(macOS)
    import Darwin
    import Foundation
    import Synchronization
    import Testing
    @_spi(WASIPlatform) import WASI
    import WasmKit
    import WasmKitWASI

    private struct TerminalProbe: Sendable {
        var inode: ino_t = 0
        var calls = 0
        var maxRead = 1
    }
    private let terminalProbe = Mutex(TerminalProbe())

    // The embedder owns terminal identity and one-shot EOF. Other descriptors
    // must be left to the stock WASI read, including pipe and file input.
    @_cdecl("ashell_command_terminal_read")
    public func testCommandTerminalRead(_ fd: CInt, _ buffer: UnsafeMutableRawPointer?, _ count: Int) -> Int {
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFSOCK else { return -2 }
        let maxRead = terminalProbe.withLock { probe -> Int? in
            guard probe.inode != 0, info.st_ino == probe.inode else { return nil }
            probe.calls += 1
            return probe.maxRead
        }
        guard let maxRead else { return -2 }
        guard count > 0, let buffer else { return 0 }
        let n = Darwin.read(fd, buffer, min(count, maxRead))
        if n == 1, buffer.load(as: UInt8.self) == 4 { return 0 }
        return n
    }

    @Suite struct WASICommandTerminalReadTests {
        @Test func exactGrantKeepsOneEOFAndEnforcesReadRights() throws {
            let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "ashell_command_terminal_read")
            try #require(symbol != nil, "test executable exports the embedder read hook")
            var stream: [CInt] = [-1, -1]
            try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &stream) == 0)
            defer { for fd in stream { _ = Darwin.close(fd) } }
            try #require(fcntl(stream[0], F_SETFL, O_NONBLOCK) == 0)
            var info = stat()
            try #require(fstat(stream[0], &info) == 0)
            try #require(info.st_ino != 0)
            let inode = info.st_ino
            terminalProbe.withLock { $0 = TerminalProbe(inode: inode) }
            defer { terminalProbe.withLock { $0 = TerminalProbe() } }

            let parent = try WASIBridgeToHost(fileSystem: .host())
            let restored = try WASIBridgeToHost(fileSystem: .host())
            try restored.runAndClose { bridge in
                try parent.runAndClose { parent in
                    try parent.installExactProcessDescriptors([
                        .init(descriptor: stream[0], slot: 8, closeOnExec: false, kind: .file, guestAccess: .read),
                        .init(descriptor: stream[0], slot: 9, closeOnExec: false, kind: .file, guestAccess: .write),
                    ])
                    try parent.withExactProcessDescriptors { try bridge.installExactProcessDescriptors($0) }
                }
                // One page and two exports: read(slot) calls fd_read with
                // iovecs [(32, 0), (32, 2), (40, 2)] and writes nread at 48;
                // load(offset) returns the i32 at that address.
                let bytes = try #require(Data(base64Encoded:
                    "AGFzbQEAAAABDgJgBH9/f38Bf2ABfwF/AiIBFndhc2lfc25hcHNob3RfcHJldmlldzEHZmRfcmVhZAAAAwMCAQEFAwEAAQcYAwZtZW1vcnkCAARyZWFkAAEEbG9hZAACChYCDAAgAEEAQQNBMBAACwcAIAAoAgALCx4BAEEACxggAAAAAAAAACAAAAACAAAAKAAAAAIAAAA="))
                let store = Store(engine: Engine())
                var imports = Imports()
                bridge.link(to: &imports, store: store, capabilities: [.stdio], stubUnlinked: false)
                let instance = try parseWasm(bytes: Array(bytes)).instantiate(store: store, imports: imports)
                let read = try #require(instance.exports[function: "read"])
                let load = try #require(instance.exports[function: "load"])
                // Keep enough input queued for the pre-hook baseline to fill both iovecs.
                let input: [UInt8] = [4, 82, 83, 84]
                try #require(input.withUnsafeBytes { Darwin.write(stream[1], $0.baseAddress, $0.count) } == input.count)
                #expect(try read([.i32(9)]) == [.i32(UInt32(WASIAbi.Errno.EBADF.rawValue))], "write-only grant cannot read")
                #expect(terminalProbe.withLock { $0.calls } == 0, "the hook never sees a write-only grant")
                try #require(try read([.i32(8)]) == [.i32(0)], "Ctrl-D completes the first read")
                try #require(try load([.i32(48)]) == [.i32(0)], "only one EOF")
                #expect(terminalProbe.withLock { $0.calls } == 1, "EOF and zero-length iovecs must not trigger another host read")
                try #require(try read([.i32(8)]) == [.i32(0)], "next fd_read receives queued input")
                #expect(try load([.i32(48)]) == [.i32(1)])
                #expect(try load([.i32(32)]) == [.i32(82)], "the queued byte remains intact")
                #expect(terminalProbe.withLock { $0.calls } == 2, "a short terminal read stops the whole fd_read")

                // The next two bytes fill an iovec exactly. VEOF belongs to the next syscall.
                terminalProbe.withLock { $0.maxRead = 2 }
                var eof: UInt8 = 4
                try #require(Darwin.write(stream[1], &eof, 1) == 1)
                try #require(try read([.i32(8)]) == [.i32(0)])
                #expect(try load([.i32(48)]) == [.i32(2)])
                #expect(terminalProbe.withLock { $0.calls } == 3, "a full terminal read stops the whole fd_read")
                try #require(try read([.i32(8)]) == [.i32(0)], "a full iovec must leave EOF for the next read")
                #expect(try load([.i32(48)]) == [.i32(0)])
                #expect(terminalProbe.withLock { $0.calls } == 4)
            }
        }
    }
#endif
