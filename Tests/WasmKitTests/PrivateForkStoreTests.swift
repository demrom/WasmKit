#if canImport(Darwin) && !$Embedded
import Darwin
import Testing
import WAT

@_spi(WASIPlatform) import WasmKit

@Suite struct PrivateForkStoreTests {
    @Test(arguments: [false, true])
    func mappedChildKeepsPrivateWritesAndAnonymousGrowth(softwareBounds: Bool) throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module
              (memory (export "memory") (export "__ashell_fork_v1_memory") 1 1025)
              (func (export "seed") i32.const 42 i32.const 71 i32.store8)
              (func (export "mutate") (result i32 i32 i32)
                i32.const 42 i32.load8_u
                i32.const 42 i32.const 82 i32.store8
                i32.const 1 memory.grow
                i32.const 65536 i32.load8_u)
              (func (export "read") (result i32) i32.const 42 i32.load8_u)
              (func (export "growPastReservation") (result i32 i32 i32)
                i32.const 1023 memory.grow
                i32.const 67108864 i32.load8_u
                i32.const 42 i32.load8_u))
            """))
        let digest = [UInt8](repeating: 42, count: 32)
        let parent = try module.instantiate(store: Store(engine: Engine()))
        try #require(parent.exports[function: "seed"]).invoke()
        try parent.withIndexedForkStoreMemory(imageSHA256: digest) { metadata, bytes in
            var name = Array("/tmp/ashell-private-snapshot.XXXXXXXX".utf8CString)
            var writeFD = mkstemp(&name)
            try #require(writeFD >= 0)
            defer { if writeFD >= 0 { _ = close(writeFD) } }
            let readFD = open(&name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)
            defer { if readFD >= 0 { _ = close(readFD) } }
            try #require(unlink(&name) == 0)
            try #require(readFD >= 0)
            let page = Int(getpagesize())
            try #require(ftruncate(writeFD, off_t(page + bytes.count)) == 0)
            try #require(pwrite(writeFD, bytes.baseAddress, bytes.count, off_t(page)) == bytes.count)
            #expect(throws: WasmKitError.self) {
                _ = try ForkStoreSnapshot.decodePrivateFile(metadata, imageSHA256: digest,
                    descriptor: writeFD, offset: page, count: bytes.count)
            }
            #expect(throws: WasmKitError.self) {
                _ = try ForkStoreSnapshot.decodePrivateFile(metadata, imageSHA256: digest,
                    descriptor: readFD, offset: page + 1, count: bytes.count)
            }
            let closing = writeFD
            writeFD = -1
            try #require(close(closing) == 0)
            let snapshot = try ForkStoreSnapshot.decodePrivateFile(metadata, imageSHA256: digest,
                descriptor: readFD, offset: page, count: bytes.count)
            let childEngine = Engine(configuration: EngineConfiguration(memoryBoundsChecking: softwareBounds ? .software : .mprotect))
            let child = try module.restoreIndexedForkStore(snapshot, imageSHA256: digest, store: Store(engine: childEngine))
            #expect(try #require(child.exports[function: "mutate"]).invoke() == [.i32(71), .i32(1), .i32(0)])
            if softwareBounds {
                #expect(try #require(child.exports[function: "growPastReservation"]).invoke() == [.i32(2), .i32(0), .i32(82)])
            }
            #expect(try #require(child.exports[function: "read"]).invoke() == [.i32(82)])
            #expect(try #require(parent.exports[function: "read"]).invoke() == [.i32(71)])
            var fileByte: UInt8 = 0
            try #require(pread(readFD, &fileByte, 1, off_t(page + 42)) == 1)
            #expect(fileByte == 71)
        }
    }
}
#endif
