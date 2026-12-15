import WasmParser

/// A trusted wasm32 side module using LLVM's dylink.0 memory-info record.
/// The host allocates static data in the executable's heap. A library shares
/// that executable's memory, table and privileges, including its imports.
@_spi(WASIPlatform)
public struct DynamicLibrary {
    let module: Module
    public let memorySize: UInt32
    public let memoryAlignment: UInt32
    let tableSize: UInt32
    let tableAlignment: UInt32

    public init(module: Module) throws {
        let sections = module.customSections.filter { $0.name == "dylink.0" }
        guard sections.count == 1, var bytes = sections.first?.bytes,
            bytes.popFirst() == 1,
            module.memoryTypes.count == 1, module.tableTypes.count == 1,
            module.imports.contains(where: {
                if case .memory = $0.descriptor { return $0.module == "env" && $0.name == "memory" }
                return false
            }),
            module.imports.contains(where: {
                if case .table = $0.descriptor { return $0.module == "env" && $0.name == "__indirect_function_table" }
                return false
            }),
            module.data.allSatisfy({ if case .passive = $0 { return false }; return true }),
            module.elements.allSatisfy({ if case .passive = $0.mode { return false }; return true })
        else { throw WasmKitError("Unsupported dynamic library shape") }

        func read() throws -> UInt32 {
            var value: UInt32 = 0
            for shift in stride(from: 0, through: 28, by: 7) {
                guard let byte = bytes.popFirst(), shift != 28 || byte < 16 else {
                    throw WasmKitError("Invalid dylink.0 integer")
                }
                value |= UInt32(byte & 0x7f) << shift
                if byte < 128 { return value }
            }
            throw WasmKitError("Invalid dylink.0 integer")
        }
        let length = try read()
        guard length == bytes.count else { throw WasmKitError("Expected only dylink.0 memory info") }
        memorySize = try read()
        let memoryShift = try read()
        tableSize = try read()
        let tableShift = try read()
        guard bytes.isEmpty, memoryShift < 32, tableShift < 32 else {
            throw WasmKitError("Invalid dylink.0 memory info")
        }
        memoryAlignment = 1 << memoryShift
        tableAlignment = 1 << tableShift
        self.module = module
    }

    /// A fresh load runs the module start function. Invoke exported relocations
    /// and constructors before using it. Supply the original table base only
    /// during fork restoration, when start must not run a second time.
    /// Discard the store if linking fails.
    public func link(to main: Instance, memoryBase: UInt32, tableBase: UInt32? = nil) throws -> Link {
        guard let memory = main.exports[memory: "memory"], !memory.type.isMemory64, !memory.type.shared,
            let table = main.exports[table: "__indirect_function_table"], table.type.elementType == .funcRef,
            !table.type.limits.isMemory64, memoryBase % memoryAlignment == 0,
            UInt64(memoryBase) + UInt64(memorySize) <= memory.byteCount
        else { throw WasmKitError("Invalid dynamic library allocation") }
        let store = main.store
        let current = table.handle.withValue { UInt64($0.elements.count) }
        let alignment = UInt64(tableAlignment)
        let minimum = (max(1, current) + alignment - 1) & ~(alignment - 1)
        let base = tableBase.map { UInt64($0) } ?? minimum
        guard base >= minimum, base % alignment == 0 else { throw WasmKitError("Invalid dynamic library table base") }
        let end = base + UInt64(tableSize)
        guard end <= 65536 else { throw WasmKitError("Dynamic library table overflow") }
        var imports = Imports()
        imports.define(module: "env", main.exports)
        let constant = GlobalType(mutability: .constant, valueType: .i32)
        imports.define(module: "env", name: "__memory_base", try Global(store: store, type: constant, value: .i32(memoryBase)))
        imports.define(module: "env", name: "__table_base", try Global(store: store, type: constant, value: .i32(UInt32(base))))
        for item in module.imports where item.module == "GOT.mem" {
            guard case .global(let type) = item.descriptor, type.valueType == .i32,
                let symbol = main.exports[global: item.name], symbol.handle.globalType.mutability == .constant,
                case .i32 = symbol.value
            else { throw WasmKitError("Unresolved dynamic library data symbol") }
            imports.define(module: item.module, name: item.name, try Global(store: store, type: type, value: symbol.value))
        }
        guard try end == current || (table.handle.withValue({ try $0.grow(by: end - current, value: .function(nil), resourceLimiter: store.resourceLimiter) }))
        else { throw WasmKitError("Dynamic library table growth refused") }
        var image = module
        if tableBase != nil { image.dropStartFunction() }
        let instance = try image.instantiate(store: store, imports: imports)
        return Link(instance: instance, tableBase: UInt32(base), main: main, importedFunctions: module.importedFunctionTypes.count)
    }

    public struct Link {
        public let instance: Instance
        public let tableBase: UInt32
        let main: Instance
        let importedFunctions: Int

        /// Return a guest function pointer for dlsym.
        public func bind(_ name: String) throws -> UInt32 {
            guard let function = instance.exports[function: name],
                let table = main.exports[table: "__indirect_function_table"]
            else { throw WasmKitError("Unknown dynamic library function") }
            return try table.handle.withValue { target in
                // The live table also contains addresses restored from a fork snapshot.
                let reference = Reference.function(from: function.handle)
                let address = TableEntity.rawValue(reference)
                let index = target.elements.count
                for slot in 1..<max(1, min(index, 65536)) where target.elements[slot] == address {
                    return UInt32(slot)
                }
                guard index > 0, index < 65536,
                    try target.grow(by: 1, value: reference, resourceLimiter: main.store.resourceLimiter)
                else { throw WasmKitError("Dynamic library function table growth refused") }
                return UInt32(index)
            }
        }
    }
}
