#if (os(macOS) || os(iOS)) && !$Embedded
import Darwin
import Foundation
import Synchronization
import Testing
import WAT

@_spi(Fuzzing) @_spi(WASIPlatform) import WasmKit

@Suite struct PrivateForkStoreTests {
    @Test func rejectsInvalidUncalledFunctionBeforeResuming() throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module (memory (export "memory") (export "__ashell_fork_v1_memory") 1)
              (func (result i32) i32.const 0 i32.add))
            """))
        let digest = [UInt8](repeating: 19, count: 32)
        let parent = try module.instantiate(store: Store(engine: Engine()))
        let wire = try parent.captureIndexedForkStore(imageSHA256: digest).encode()
        let snapshot = try frozenSnapshot(wire, digest: digest)
        #expect(throws: WasmKitError.self) {
            _ = try module.restoreIndexedForkStore(snapshot, imageSHA256: digest, store: Store(engine: Engine())) { _ in
                Issue.record("An invalid child reached the library linker")
                return []
            }
        }
    }

    @Test func restoreFitsASingleMemoryAllocation() throws {
        final class SingleAllocation: ResourceLimiter {
            let allocated = Mutex(false)
            func limitMemoryGrowth(to desired: Int) throws -> Bool {
                allocated.withLock { used in
                    guard !used else { return false }
                    used = true
                    return true
                }
            }
        }
        let module = try parseWasm(bytes: wat2wasm("""
            (module (memory (export "memory") (export "__ashell_fork_v1_memory") 1))
            """))
        let digest = [UInt8](repeating: 19, count: 32)
        let parent = try module.instantiate(store: Store(engine: Engine()))
        let wire = try parent.captureIndexedForkStore(imageSHA256: digest).encode()
        let childStore = Store(engine: Engine())
        childStore.resourceLimiter = SingleAllocation()
        let snapshot = try frozenSnapshot(wire, digest: digest)
        _ = try module.restoreIndexedForkStore(snapshot, imageSHA256: digest, store: childStore)
    }

    @Test func rejectsInvalidImageAndTruncatedMemory() throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module (memory (export "memory") (export "__ashell_fork_v1_memory") 1))
            """))
        let digest = [UInt8](repeating: 19, count: 32)
        let instance = try module.instantiate(store: Store(engine: Engine()))
        let wire = try instance.captureIndexedForkStore(imageSHA256: digest).encode()
        #expect(throws: WasmKitError.self) {
            _ = try frozenSnapshot(wire, digest: [UInt8](repeating: 20, count: 32))
        }
        #expect(throws: WasmKitError.self) {
            _ = try frozenSnapshot(Array(wire.dropLast()), digest: digest)
        }
    }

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
        let wire = try parent.captureIndexedForkStore(imageSHA256: digest).encode()
        let snapshot = try frozenSnapshot(wire, digest: digest)
        #expect(snapshot.encode() == wire)
        #expect(snapshot.withProjection { memory, _, _ in memory[42] } == 71)
        let childEngine = Engine(configuration: EngineConfiguration(memoryBoundsChecking: softwareBounds ? .software : .mprotect))
        let child = try module.restoreIndexedForkStore(snapshot, imageSHA256: digest, store: Store(engine: childEngine))
        #expect(try #require(child.exports[function: "mutate"]).invoke() == [.i32(71), .i32(1), .i32(0)])
        if softwareBounds {
            #expect(try #require(child.exports[function: "growPastReservation"]).invoke() == [.i32(2), .i32(0), .i32(82)])
        }
        #expect(try #require(child.exports[function: "read"]).invoke() == [.i32(82)])
        #expect(try #require(parent.exports[function: "read"]).invoke() == [.i32(71)])
        #expect(snapshot.encode() == wire)
    }
}

// Drop the source before restore. The receiver must not borrow a mutable
// continuation, even when it came through an already open descriptor.
func frozenSnapshot(_ bytes: [UInt8], digest: [UInt8]) throws -> ForkStoreSnapshot {
    let directory = NSTemporaryDirectory()
    var name = Array((directory + "/ashell-private-snapshot.XXXXXXXX").utf8CString)
    let fd = mkostemp(&name, O_CLOEXEC)
    try #require(fd >= 0)
    defer { _ = close(fd) }
    try #require(unlink(&name) == 0)
    let amount = bytes.withUnsafeBytes { pwrite(fd, $0.baseAddress, $0.count, 17) }
    try #require(amount == bytes.count)
    let snapshot = try ForkStoreSnapshot.decodeFile(fd, offset: 17, count: bytes.count,
        imageSHA256: digest, temporaryDirectory: directory)
    try #require(ftruncate(fd, 0) == 0)
    return snapshot
}
#endif
