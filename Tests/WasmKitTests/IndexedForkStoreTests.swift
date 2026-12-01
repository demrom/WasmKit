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
        let wire = snapshot.encode()
        let restored = try ForkStoreSnapshot.decode(wire, imageSHA256: imageDigest)
        try module.validateIndexedForkProjection()
        restored.withProjection { memory, globals, tables in
            #expect(memory.count == 131072 && memory[65536] == 82)
            #expect(globals == [.i32(23), .i64(9007199254740993)])
            #expect(tables == [[1, nil, 2]])
        }
        let childStore = Store(engine: Engine())
        let child = try module.restoreIndexedForkStore(restored, imageSHA256: imageDigest,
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
        try childMemory.withUnsafeMutableBufferPointer(offset: 65536, count: 1) { bytes in
            #expect(bytes[0] == 82)
            bytes[0] = 88
        }
        #expect(try parentMemory.withUnsafeBufferPointer(offset: 65536, count: 1) { $0[0] } == 82)
        #expect(throws: WasmKitError.self) {
            _ = try module.restoreIndexedForkStore(snapshot, imageSHA256: [UInt8](repeating: 1, count: 32),
                                                    store: childStore, imports: imports(childStore))
        }
        #expect(startupCalls == 1)
    }

    @Test func preservesPassiveSegmentAvailabilityInTheChild() throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module
              (type $number (func (result i32)))
              (memory (export "memory") (export "__ashell_fork_v1_memory") 1)
              (table 1 funcref)
              (data $keepBytes "R")
              (data $dropBytes "X")
              (elem $keepFunction func $entry)
              (elem $dropFunction func $entry)
              (func $entry (type $number) i32.const 59)
              (func (export "seed") data.drop $dropBytes elem.drop $dropFunction)
              (func (export "kept") (result i32 i32)
                i32.const 0 i32.const 0 i32.const 1 memory.init $keepBytes
                i32.const 0 i32.const 0 i32.const 1 table.init $keepFunction
                i32.const 0 i32.load8_u
                i32.const 0 call_indirect (type $number))
              (func (export "bytesDropped")
                i32.const 0 i32.const 0 i32.const 1 memory.init $dropBytes)
              (func (export "functionDropped")
                i32.const 0 i32.const 0 i32.const 1 table.init $dropFunction))
            """))
        #expect(throws: WasmKitError.self) { try module.validateIndexedForkProjection() }
        let digest = [UInt8](repeating: 0x52, count: 32)
        let parent = try module.instantiate(store: Store(engine: Engine()))
        try #require(parent.exports[function: "seed"]).invoke()
        let snapshot = try parent.captureIndexedForkStore(imageSHA256: digest)
        let restored = try ForkStoreSnapshot.decode(snapshot.encode(), imageSHA256: digest)
        let child = try module.restoreIndexedForkStore(restored, imageSHA256: digest, store: Store(engine: Engine()))
        #expect(try #require(child.exports[function: "kept"]).invoke() == [.i32(82), .i32(59)])
        for name in ["bytesDropped", "functionDropped"] {
            let useDropped = try #require(child.exports[function: name])
            #expect(throws: Trap.self) { _ = try useDropped.invoke() }
        }
    }

    @Test func rejectsAmbiguousAliasedFunctionReferences() throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module
              (import "host" "first" (func $first))
              (import "host" "alias" (func $alias))
              (memory (export "memory") (export "__ashell_fork_v1_memory") 1)
              (table 1 funcref)
              (elem (i32.const 0) $alias))
            """))
        let store = Store(engine: Engine())
        let function = Function(store: store, parameters: []) { _, _ in [] }
        let instance = try module.instantiate(store: store, imports: ["host": ["first": function, "alias": function]])
        #expect(throws: WasmKitError.self) {
            _ = try instance.captureIndexedForkStore(imageSHA256: Array(repeating: 0x52, count: 32))
        }
    }

    @Test func wireRejectsCorruptSnapshotBeforeRestore() throws {
        let image = try parseWasm(bytes: wat2wasm("""
            (module (memory (export "memory") (export "__ashell_fork_v1_memory") 1)
              (global (mut i32) (i32.const 0)) (table 1 funcref) (data "W"))
            """))
        let digest = [UInt8](repeating: 0x6f, count: 32)
        let parent = try image.instantiate(store: Store(engine: Engine()))
        let wire = try parent.captureIndexedForkStore(imageSHA256: digest).encode()
        #expect(wire.prefix(8) == [0x41, 0x53, 0x46, 0x4b, 1, 0, 0, 0])
        #expect(throws: WasmKitError.self) { _ = try ForkStoreSnapshot.decode(wire, imageSHA256: []) }
        #expect(throws: WasmKitError.self) {
            _ = try ForkStoreSnapshot.decode(wire, imageSHA256: [UInt8](repeating: 0, count: 32))
        }
        for prefix in [0, 7, 39, 40, 44, 60, wire.count - 1] {
            #expect(throws: WasmKitError.self) {
                _ = try ForkStoreSnapshot.decode(Array(wire.prefix(prefix)), imageSHA256: digest)
            }
        }
        #expect(throws: WasmKitError.self) { _ = try ForkStoreSnapshot.decode(wire + [0], imageSHA256: digest) }
        let malformedFields: [(Int, [UInt8])] = [
            (4, [2]), (40, [1, 0, 1, 0]), (40, [0, 0, 1, 2]), (44, [1, 0, 1, 0]),
            (60, [7]), (65, [1, 0, 1, 0]), (69, [0, 0, 1, 0]), (73, [2]),
        ]
        for (field, bytes) in malformedFields {
            var malformed = wire
            malformed.replaceSubrange(field..<field + bytes.count, with: bytes)
            #expect(throws: WasmKitError.self) {
                _ = try ForkStoreSnapshot.decode(malformed, imageSHA256: digest)
            }
        }
    }

    @Test func rewindMetadataMustMatchTheDecodedMemoryHeader() throws {
        let image = try parseWasm(bytes: wat2wasm("""
            (module
              (memory (export "memory") (export "__ashell_fork_v1_memory") 2)
              (func (export "save") (param $cursor i32)
                i32.const 64 local.get $cursor i32.store
                i32.const 68 i32.const 65608 i32.store))
            """))
        let digest = [UInt8](repeating: 0x72, count: 32)
        let parent = try image.instantiate(store: Store(engine: Engine()))
        let save = try #require(parent.exports[function: "save"])
        func decodedSnapshot(cursor: UInt32) throws -> ForkStoreSnapshot {
            try save.invoke([.i32(cursor)])
            let wire = try parent.captureIndexedForkStore(imageSHA256: digest).encode()
            return try ForkStoreSnapshot.decode(wire, imageSHA256: digest)
        }
        for cursor: UInt32 in [72, 80, 65608] {
            try decodedSnapshot(cursor: cursor).validateAsyncifyRewind(data: 64, length: 65544, stackPointer: 131072)
        }
        let snapshot = try decodedSnapshot(cursor: 80)
        let invalid: [(UInt32, UInt32, UInt32)] = [
            (0, 65544, 131072), (65, 65544, 131072), (64, 7, 131072), (64, 65545, 131072),
            (64, 65543, 131072), (64, 65544, 131073), (.max - 3, 64, 131072),
            (131068, 8, 131072),
        ]
        for (data, length, stack) in invalid {
            #expect(throws: WasmKitError.self) {
                try snapshot.validateAsyncifyRewind(data: data, length: length, stackPointer: stack)
            }
        }
        for cursor: UInt32 in [64, 65609] {
            let decoded = try decodedSnapshot(cursor: cursor)
            #expect(throws: WasmKitError.self) {
                try decoded.validateAsyncifyRewind(data: 64, length: 65544, stackPointer: 131072)
            }
        }
    }

    @Test func projectionRejectsImplicitStartAndImportedState() throws {
        let start = try parseWasm(bytes: wat2wasm("(module (func $f) (start $f))"))
        #expect(throws: WasmKitError.self) { try start.validateIndexedForkProjection() }
        let imported = try parseWasm(bytes: wat2wasm(#"(module (import "env" "memory" (memory 1)))"#))
        #expect(throws: WasmKitError.self) { try imported.validateIndexedForkProjection() }
    }

    @Test func rejectsImplicitStartBeforeEnteringGuest() throws {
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
        // Reuse the fixture identity deliberately to exercise the engine's
        // shape check independently of the caller's byte authentication.
        let suffix = "(func $entry call $startup)(start $entry)"
        let unsupported = try parseWasm(bytes: wat2wasm(prefix + memory + suffix + ")"))
        let childStore = Store(engine: Engine())
        #expect(throws: WasmKitError.self) {
            _ = try unsupported.restoreIndexedForkStore(snapshot, imageSHA256: digest,
                                                        store: childStore, imports: imports(childStore))
        }
        #expect(started == 0)
    }
}
