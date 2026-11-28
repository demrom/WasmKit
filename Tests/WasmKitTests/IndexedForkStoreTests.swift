import Testing
import WAT

@_spi(WASIPlatform) import WasmKit

@Suite struct IndexedForkStoreTests {
    @Test func restoresGrownMemoryAndRebindsTableEntriesWithoutEnteringStart() throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module
              (type $returnsInt (func (result i32)))
              (import "ashell_v1" "startup_witness" (func $startup))
              (memory (export "memory") (export "__ashell_fork_v1_memory") 1 3)
              (global $counter (export "counter") (mut i32) (i32.const 0))
              (global $wide (export "wide") (mut i64) (i64.const 0))
              (table (export "table") 1 4 funcref)
              (elem (i32.const 0) $a)
              (elem declare func $b)
              (func $a (type $returnsInt) i32.const 17)
              (func $b (type $returnsInt) i32.const 49)
              (func (export "__ashell_fork_v1_start") call $startup)
              (func (export "seed")
                i32.const 1 memory.grow drop
                i32.const 65536 i32.const 82 i32.store8
                i32.const 23 global.set $counter
                i64.const 9007199254740993 global.set $wide
                ref.null func i32.const 2 table.grow 0 drop
                i32.const 2 ref.func $b table.set 0)
              (func (export "indirect") (result i32)
                i32.const 2 call_indirect (type $returnsInt)))
            """))
        let imageDigest = [UInt8](repeating: 0x52, count: 32)
        var startupCalls = 0
        func imports(_ store: Store) -> Imports {
            ["ashell_v1": ["startup_witness": Function(store: store, parameters: []) { _, _ in
                startupCalls += 1
                return []
            }]]
        }
        let parentStore = Store(engine: Engine())
        let parent = try module.instantiate(store: parentStore, imports: imports(parentStore))
        try #require(parent.exports[function: "__ashell_fork_v1_start"]).invoke()
        try #require(parent.exports[function: "seed"]).invoke()
        let snapshot = try parent.captureIndexedForkStore(imageSHA256: imageDigest)
        let childStore = Store(engine: Engine())
        let child = try module.restoreIndexedForkStore(snapshot, imageSHA256: imageDigest,
                                                       store: childStore, imports: imports(childStore))
        #expect(startupCalls == 1)
        let parentTable = try #require(parent.exports[table: "table"])
        let childTable = try #require(child.exports[table: "table"])
        #expect(parentTable[2] != childTable[2])
        #expect(childTable[1] == .function(nil))
        #expect(try #require(child.exports[function: "indirect"]).invoke() == [.i32(49)])
        #expect(child.exports[global: "counter"]?.value == .i32(23))
        #expect(child.exports[global: "wide"]?.value == .i64(9007199254740993))
        let parentMemory = try #require(parent.exports[memory: "memory"])
        let childMemory = try #require(child.exports[memory: "memory"])
        #expect(childMemory.byteCount == 131072)
        childMemory.withUnsafeMutableBufferPointer(offset: 65536, count: 1) { bytes in
            #expect(bytes[0] == 82)
            bytes[0] = 88
        }
        #expect(parentMemory.withUnsafeBufferPointer(offset: 65536, count: 1) { $0[0] } == 82)
        #expect(throws: WasmKitError.self) {
            _ = try module.restoreIndexedForkStore(snapshot, imageSHA256: [UInt8](repeating: 1, count: 32),
                                                    store: childStore, imports: imports(childStore))
        }
        #expect(startupCalls == 1)
    }

    @Test func rejectsImplicitStartAndPassiveStateBeforeEnteringGuest() throws {
        let prefix = #"(module (import "ashell_v1" "startup_witness" (func $startup))"#
        let memory = #"(memory (export "memory") (export "__ashell_fork_v1_memory") 1)"#
        let module = try parseWasm(bytes: wat2wasm(prefix + memory + ")"))
        let digest = [UInt8](repeating: 0x32, count: 32)
        var started = 0
        func imports(_ store: Store) -> Imports {
            ["ashell_v1": ["startup_witness": Function(store: store, parameters: []) { _, _ in
                started += 1
                return []
            }]]
        }
        let parentStore = Store(engine: Engine())
        let parent = try module.instantiate(store: parentStore, imports: imports(parentStore))
        let snapshot = try parent.captureIndexedForkStore(imageSHA256: digest)
        for suffix in ["(func $entry call $startup)(start $entry)", "(data \"passive\")"] {
            // Reuse the fixture identity deliberately to exercise the engine's
            // shape check independently of the caller's byte authentication.
            let unsupported = try parseWasm(bytes: wat2wasm(prefix + memory + suffix + ")"))
            let childStore = Store(engine: Engine())
            #expect(throws: WasmKitError.self) {
                _ = try unsupported.restoreIndexedForkStore(snapshot, imageSHA256: digest,
                                                            store: childStore, imports: imports(childStore))
            }
        }
        #expect(started == 0)
    }
}
