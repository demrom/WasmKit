import Testing
import WAT
@_spi(WASIPlatform) import WasmKit

@Suite
struct ProcessImagePreparationTests {
    @Test
    func stagedCommandRunsOnlyWhenEntered() throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module (import "observer" "entered" (func $entered))
                (memory (export "memory") 1)
                (func (export "_start") call $entered))
            """))
        let store = Store(engine: Engine())
        var calls = 0
        var imports = Imports()
        imports.define(module: "observer", name: "entered", Function(store: store, parameters: [], results: []) { _, _ in
            calls += 1
            return []
        })
        let instance = try module.prepareWASICommand(store: store, imports: imports)
        #expect(calls == 0)
        let entry = try #require(instance.exports[function: "_start"])
        _ = try entry()
        #expect(calls == 1)
    }

    @Test
    func rejectsCoreStartBeforeCallingImports() throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module (import "observer" "entered" (func $entered))
                (memory (export "memory") 1)
                (func (export "_start"))
                (start $entered))
            """))
        let store = Store(engine: Engine())
        var calls = 0
        var imports = Imports()
        imports.define(module: "observer", name: "entered", Function(store: store, parameters: [], results: []) { _, _ in
            calls += 1
            return []
        })
        #expect(throws: WasmKitError.self) { try module.prepareWASICommand(store: store, imports: imports) }
        #expect(calls == 0)
        _ = try module.instantiate(store: store, imports: imports)
        #expect(calls == 1) // The ordinary launch path still runs the core start once.
    }

    @Test(arguments: [
        "(module (memory (export \"memory\") 1))",
        "(module (memory (export \"memory\") 1) (func (export \"_start\") (param i32)))",
        "(module (func (export \"_start\")))",
        "(module (memory (export \"memory\") 1) (func (export \"_start\")) (func (export \"__ashell_fork_v1_start\")))",
        "(module (import \"unbound\" \"function\" (func)) (memory (export \"memory\") 1) (func (export \"_start\")))",
        "(module (memory (export \"memory\") 1) (func $invalid i32.add drop) (func (export \"_start\")))",
    ])
    func rejectsUnusableCommandShape(_ wat: String) throws {
        let module = try parseWasm(bytes: wat2wasm(wat))
        #expect(throws: (any Error).self) { try module.prepareWASICommand(store: Store(engine: Engine())) }
    }

    @Test
    func rejectsImportedStateWithoutWritingIt() throws {
        let module = try parseWasm(bytes: wat2wasm("""
            (module (import "observer" "memory" (memory 1))
                (export "memory" (memory 0))
                (data (i32.const 0) "X")
                (func (export "_start")))
            """))
        let owner = try parseWasm(bytes: wat2wasm("(module (memory (export \"memory\") 1))"))
        let store = Store(engine: Engine())
        let instance = try owner.instantiate(store: store)
        let memory = try #require(instance.exports[memory: "memory"])
        var imports = Imports()
        imports.define(module: "observer", name: "memory", memory)
        #expect(throws: WasmKitError.self) { try module.prepareWASICommand(store: store, imports: imports) }
        try memory.withUnsafeMutableBufferPointer(offset: 0, count: 1) { bytes in
            #expect(bytes[0] == 0)
        }
    }
}
