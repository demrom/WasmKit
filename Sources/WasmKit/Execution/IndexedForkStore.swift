import WasmParser

private let indexedForkMemory = "__ashell_fork_v1_memory"
private let forkMemoryBudget = 32 * 1024 * 1024
private let forkIndexBudget = 64 * 1024

/// Bounded, store-independent state for the indexed fork profile. The embedding
/// runner supplies the SHA-256 of the exact validated module bytes. This is
/// not an Asyncify continuation, and does not contain any host references.
@_spi(WASIPlatform)
public struct ForkStoreSnapshot: Sendable {
    fileprivate enum Scalar: Sendable {
        case i32(UInt32)
        case i64(UInt64)

        var value: Value {
            switch self {
            case .i32(let bits): .i32(bits)
            case .i64(let bits): .i64(bits)
            }
        }
    }

    fileprivate let imageSHA256: [UInt8]
    fileprivate let memory: [UInt8]
    fileprivate let globals: [Scalar]
    fileprivate let tables: [[Int?]]
    fileprivate let emptyData: [Bool]
    fileprivate let emptyElements: [Bool]
}

extension Instance {
    /// Capture after the guest has unwound. There must be no concurrent use of
    /// the parent store. The caller has verified the indexed module profile.
    @_spi(WASIPlatform)
    public func captureIndexedForkStore(imageSHA256: [UInt8]) throws -> ForkStoreSnapshot {
        guard imageSHA256.count == 32 else { throw WasmKitError("Invalid indexed fork image identity") }
        let (memory, globals) = try indexedForkResources()
        guard memory.byteCount <= forkMemoryBudget else { throw WasmKitError("Indexed fork memory exceeds 32 MiB") }
        var functionIndex: [Int: Int] = [:]
        for (index, function) in handle.functions.enumerated() {
            // Rebinding an ambiguous aliased import to the wrong child index
            // is worse than refusing that reference. Never send bitPattern.
            let key = function.bitPattern
            functionIndex[key] = functionIndex[key] == nil ? index : -1
        }
        var totalEntries = 0
        let tables = try handle.tables.map { handle in
            try handle.withValue { table in
                guard table.elements.count <= forkIndexBudget - totalEntries else {
                    throw WasmKitError("Indexed fork table entries exceed the snapshot budget")
                }
                totalEntries += table.elements.count
                return try (0..<table.elements.count).map { index -> Int? in
                    guard case .function(let address) = table.reference(at: index) else {
                        throw WasmKitError("Indexed fork requires funcref tables")
                    }
                    guard let address else { return nil }
                    guard let target = functionIndex[address], target >= 0 else {
                        throw WasmKitError("Indexed fork cannot rebind this table reference")
                    }
                    return target
                }
            }
        }
        let scalars = try globals.map { global -> ForkStoreSnapshot.Scalar in
            switch global.value {
            case .i32(let bits): return .i32(bits)
            case .i64(let bits): return .i64(bits)
            default: throw WasmKitError("Indexed fork requires integer mutable globals")
            }
        }
        let bytes = memory.byteCount == 0 ? [] : memory.withUnsafeBufferPointer(offset: 0, count: memory.byteCount) { Array($0) }
        // A segment's only mutable state is whether it has been dropped.
        // An originally empty segment is observationally identical to a
        // dropped segment. The child already has its own payload and refs.
        return ForkStoreSnapshot(
            imageSHA256: imageSHA256, memory: bytes, globals: scalars, tables: tables,
            emptyData: handle.dataSegments.map { $0.withValue { $0.data.isEmpty } },
            emptyElements: handle.elementSegments.map { $0.withValue { $0.references.isEmpty } }
        )
    }

    fileprivate func indexedForkResources() throws -> (Memory, [Global]) {
        guard let memory = exports[memory: indexedForkMemory], memory == exports[memory: "memory"],
            handle.memories.count == 1, !memory.type.shared, !memory.type.isMemory64,
            handle.functions.count <= forkIndexBudget, handle.tables.count <= forkIndexBudget,
            handle.globals.count <= forkIndexBudget,
            handle.dataSegments.count <= forkIndexBudget, handle.elementSegments.count <= forkIndexBudget,
            handle.tables.allSatisfy({ $0.withValue { $0.tableType.elementType == .funcRef && !$0.tableType.limits.isMemory64 } })
        else { throw WasmKitError("Unsupported indexed fork store shape") }
        let globals = handle.globals.enumerated().compactMap { index, global in
            handle.globalTypes[index].mutability == .variable ? Global(handle: global, allocator: store.allocator) : nil
        }
        return (memory, globals)
    }
}

extension Module {
    /// Restore into a fresh store of the same verified image, leaving the new
    /// instance parked before either its normal entry or deferred core start.
    @_spi(WASIPlatform)
    public func restoreIndexedForkStore(_ snapshot: ForkStoreSnapshot, imageSHA256: [UInt8],
        store: Store, imports: Imports = [:]
    ) throws -> Instance {
        guard imageSHA256 == snapshot.imageSHA256 else { throw WasmKitError("Indexed fork image identity mismatch") }
        guard start == nil, importsAreFunctionsOnly,
            data.count == snapshot.emptyData.count, elements.count == snapshot.emptyElements.count,
            memoryTypes.count == 1, !memoryTypes[0].shared, !memoryTypes[0].isMemory64,
            memoryTypes[0].min <= UInt64(snapshot.memory.count / MemoryEntity.pageSize),
            tableTypes.count == snapshot.tables.count,
            zip(tableTypes, snapshot.tables).allSatisfy({ type, entries in
                type.elementType == .funcRef && !type.limits.isMemory64 && type.limits.min <= UInt64(entries.count)
            })
        else { throw WasmKitError("Unsupported indexed fork image: imported state, implicit start or incompatible resources") }
        let child = try instantiate(store: store, imports: imports)
        try child.handle.withValue { try $0.compileAllFunctions(store: store) }
        let (memory, globals) = try child.indexedForkResources()
        guard memory.byteCount <= snapshot.memory.count, globals.count == snapshot.globals.count,
            child.handle.tables.count == snapshot.tables.count
        else { throw WasmKitError("Indexed fork store shape differs from snapshot") }
        try memory.handle.withValue { target in
            let growth = (snapshot.memory.count - target.byteCount) / MemoryEntity.pageSize
            if growth > 0 {
                _ = try target.grow(by: growth, resourceLimiter: store.resourceLimiter)
                guard target.byteCount == snapshot.memory.count else { throw WasmKitError("Indexed fork memory growth refused") }
            }
            if !snapshot.memory.isEmpty { try target.write(offset: 0, bytes: snapshot.memory[...]) }
        }
        for (global, value) in zip(globals, snapshot.globals) { try global.assign(value.value) }
        for (handle, entries) in zip(child.handle.tables, snapshot.tables) {
            try handle.withValue { table in
                let size = table.elements.count
                guard size <= entries.count else { throw WasmKitError("Indexed fork table shape differs from snapshot") }
                if size < entries.count {
                    guard try table.grow(by: UInt64(entries.count - size), value: .function(nil), resourceLimiter: store.resourceLimiter)
                    else { throw WasmKitError("Indexed fork table growth refused") }
                }
                let refs = try entries.map { index -> Reference in
                    guard let index else { return .function(nil) }
                    return .function(try child.handle.functions[validating: index].bitPattern)
                }
                try table.initialize(refs, from: 0, to: 0, count: refs.count)
            }
        }
        for (segment, empty) in zip(child.handle.dataSegments, snapshot.emptyData) {
            try segment.withValue {
                if empty { $0.drop() }
                else if $0.data.isEmpty { throw WasmKitError("Indexed fork data segment is missing") }
            }
        }
        for (segment, empty) in zip(child.handle.elementSegments, snapshot.emptyElements) {
            try segment.withValue {
                if empty { $0.drop() }
                else if $0.references.isEmpty { throw WasmKitError("Indexed fork element segment is missing") }
            }
        }
        return child
    }

    private var importsAreFunctionsOnly: Bool {
        imports.allSatisfy { if case .function = $0.descriptor { return true }; return false }
    }
}
