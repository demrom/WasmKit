import Testing
import WAT

@_spi(Fuzzing) @_spi(WASIPlatform) import WasmKit

@Suite struct DynamicLibraryTests {
    private func library(info: [UInt8] = [1, 4, 4, 2, 1, 0]) throws -> Module {
        var bytes = try wat2wasm("""
            (module
              (import "env" "memory" (memory 1))
              (import "env" "__indirect_function_table" (table 1 funcref))
              (import "env" "__memory_base" (global $base i32))
              (import "env" "__table_base" (global $slot i32))
              (import "GOT.mem" "offset" (global $offset (mut i32)))
              (import "env" "initialize" (func $initialize))
              (start $initialize)
              (global $counter (mut i32) (i32.const 0))
              (data (global.get $base) "\\07\\00\\00\\00")
              (elem (global.get $slot) $next)
              (func $next (export "next") (result i32)
                global.get $counter i32.const 1 i32.add global.set $counter
                global.get $offset i32.load global.get $counter i32.add))
            """)
        let section = [UInt8(8)] + Array("dylink.0".utf8) + info
        bytes += [0, UInt8(section.count)] + section
        return try parseWasm(bytes: bytes)
    }

    private func executable(offsetType: String = "i32", tableSize: Int = 1) throws -> Module {
        try parseWasm(bytes: wat2wasm("""
            (module
              (type $next (func (result i32)))
              (import "host" "initialize" (func $initialize))
              (export "initialize" (func $initialize))
              (memory (export "memory") (export "__ashell_fork_v1_memory") 1)
              (table (export "__indirect_function_table") \(tableSize) 4 funcref)
              (global (export "offset") \(offsetType) (i32.const 16))
              (func (export "update") i32.const 16 i32.const 40 i32.store)
              (func (export "invoke") (param i32) (result i32) local.get 0 call_indirect (type $next))
              (func (export "call") (result i32) i32.const 1 call_indirect (type $next)))
            """))
    }

    private func imports(_ store: Store, _ initialize: @escaping () -> Void) -> Imports {
        ["host": ["initialize": Function(store: store, parameters: []) { _, _ in
            initialize()
            return []
        }]]
    }

    @Test func forkRebindsLibraryFunctionsWithoutResettingDataOrCounters() throws {
        let image = try executable()
        let library = try DynamicLibrary(module: library())
        let store = Store(engine: Engine())
        var calls = 0
        let parent = try image.instantiate(store: store, imports: imports(store) { calls += 1 })
        let link = try library.link(to: parent, memoryBase: 16)
        #expect(calls == 1)
        #expect(link.tableBase == 1)
        let function = try link.bind("next")
        #expect(function == link.tableBase)
        #expect(try link.bind("next") == function)
        #expect(throws: (any Error).self) { try link.bind("missing") }
        #expect(try parent.exports[function: "call"]?.invoke() == [.i32(8)])
        try parent.exports[function: "update"]?.invoke()
        let digest = [UInt8](repeating: 19, count: 32)
        #expect(throws: (any Error).self) { try parent.captureIndexedForkStore(imageSHA256: digest) }
        #expect(throws: (any Error).self) { try parent.captureIndexedForkStore(imageSHA256: digest, libraries: [link, link]) }
        let snapshot = try parent.captureIndexedForkStore(imageSHA256: digest, libraries: [link])
        var snapshots = [try ForkStoreSnapshot.decode(snapshot.encode(), imageSHA256: digest)]
        #if (os(macOS) || os(iOS)) && !$Embedded
        snapshots.append(try frozenSnapshot(snapshot.encode(), digest: digest))
        #endif
        for decoded in snapshots {
            let childStore = Store(engine: Engine())
            let child = try image.restoreIndexedForkStore(decoded, imageSHA256: digest, store: childStore,
                imports: imports(childStore) { calls += 1 }
            ) {
                [try library.link(to: $0, memoryBase: 16, tableBase: link.tableBase)]
            }
            #expect(calls == 1)
            #expect(try child.exports[function: "call"]?.invoke() == [.i32(42)])
            #expect(try child.exports[function: "invoke"]?.invoke([.i32(function)]) == [.i32(43)])
        }
        #expect(try parent.exports[function: "call"]?.invoke() == [.i32(42)])
    }

    @Test func rejectsMutableDataAddresses() throws {
        let store = Store(engine: Engine())
        let image = try executable(offsetType: "(mut i32)").instantiate(store: store, imports: imports(store) {})
        try image.exports[global: "offset"]?.assign(.i32(32))
        let library = try DynamicLibrary(module: library())
        #expect(throws: (any Error).self) { try library.link(to: image, memoryBase: 16) }
    }

    private func functionLibrary() throws -> DynamicLibrary {
        var bytes = try wat2wasm("""
            (module
              (import "env" "memory" (memory 1))
              (import "env" "__indirect_function_table" (table 0 funcref))
              (func (export "value") (result i32) i32.const 77))
            """)
        bytes += [0, 15, 8] + Array("dylink.0".utf8) + [1, 4, 0, 0, 0, 0]
        return try DynamicLibrary(module: parseWasm(bytes: bytes))
    }

    @Test func allowsLinkingWithoutGrowthWhenTableIsFrozen() throws {
        final class FrozenTable: ResourceLimiter {
            func limitTableGrowth(to desired: Int) throws -> Bool { false }
        }
        let store = Store(engine: Engine())
        let image = try executable().instantiate(store: store, imports: imports(store) {})
        store.resourceLimiter = FrozenTable()
        let link = try functionLibrary().link(to: image, memoryBase: 16)
        #expect(throws: (any Error).self) { try link.bind("value") }
    }

    @Test func reservesNullPointerInAnEmptyTable() throws {
        let library = try functionLibrary()
        let image = try executable(tableSize: 0)
        let store = Store(engine: Engine())
        let parent = try image.instantiate(store: store, imports: imports(store) {})
        let link = try library.link(to: parent, memoryBase: 16)
        let function = try link.bind("value")
        #expect(function == 1)
        for _ in 0..<4 {
            #expect(try link.bind("value") == function)
        }
        let digest = [UInt8](repeating: 3, count: 32)
        let snapshot = try parent.captureIndexedForkStore(imageSHA256: digest, libraries: [link])
        let childStore = Store(engine: Engine())
        var restored: DynamicLibrary.Link?
        let child = try image.restoreIndexedForkStore(snapshot, imageSHA256: digest, store: childStore,
            imports: imports(childStore) {}
        ) {
            let childLink = try library.link(to: $0, memoryBase: 16, tableBase: link.tableBase)
            restored = childLink
            return [childLink]
        }
        #expect(try restored?.bind("value") == function)
        #expect(try child.exports[function: "invoke"]?.invoke([.i32(function)]) == [.i32(77)])
    }

    @Test func rejectsTruncatedMetadataAndUnalignedAllocation() throws {
        #expect(throws: (any Error).self) { try DynamicLibrary(module: library(info: [1, 4, 4])) }
        let store = Store(engine: Engine())
        let image = try executable().instantiate(store: store, imports: imports(store) {})
        let library = try DynamicLibrary(module: library())
        #expect(throws: (any Error).self) { try library.link(to: image, memoryBase: 17) }
    }
}
