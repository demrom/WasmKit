import WasmParser
#if canImport(Darwin) && !$Embedded
import Darwin
#endif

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
    fileprivate let privateFile: PrivateFile?
    fileprivate var memoryCount: Int { privateFile?.count ?? memory.count }

    fileprivate final class PrivateFile: Sendable {
        let descriptor: Int32
        let offset: Int
        let count: Int

        init(descriptor: Int32, offset: Int, count: Int) {
            self.descriptor = descriptor
            self.offset = offset
            self.count = count
        }

        deinit {
            #if canImport(Darwin) && !$Embedded
            _ = close(descriptor)
            #endif
        }
    }
    fileprivate let globals: [Scalar]
    fileprivate let tables: [[Int?]]
    fileprivate let emptyData: [Bool]
    fileprivate let emptyElements: [Bool]

    // ASFK v1: magic, u32 version, SHA-256, five u32 sizes (memory bytes,
    // globals, tables, data and element segments), then globals, tables,
    // segment flags, and uncompressed memory. All integers are little-endian.
    // This is the store payload only; the worker envelope authenticates the
    // image, continuation and job generation separately.
    private static let wirePrefix: [UInt8] = [0x41, 0x53, 0x46, 0x4b, 1, 0, 0, 0]

    /// Bound the size of an opened payload before reading it in the receiver.
    @_spi(WASIPlatform)
    public static var maximumWireSize: Int { 60 + forkMemoryBudget + 19 * forkIndexBudget }

    @_spi(WASIPlatform)
    public func encode() -> [UInt8] {
        precondition(privateFile == nil)
        var metadata = encodeMetadata(memoryCount: memory.count)
        metadata.append(contentsOf: memory)
        return metadata
    }

    fileprivate func encodeMetadata(memoryCount: Int) -> [UInt8] {
        var bytes = Self.wirePrefix
        bytes.reserveCapacity(60 + globals.count * 9 + tables.count * 4 + tables.reduce(0) { $0 + 4 * $1.count }
            + emptyData.count + emptyElements.count + (privateFile == nil ? memory.count : 0))
        func put<T: FixedWidthInteger>(_ value: T) {
            var little = value.littleEndian
            withUnsafeBytes(of: &little) { bytes.append(contentsOf: $0) }
        }
        bytes.append(contentsOf: imageSHA256)
        for size in [memoryCount, globals.count, tables.count, emptyData.count, emptyElements.count] {
            put(UInt32(size))
        }
        for scalar in globals {
            switch scalar {
            case .i32(let value): bytes.append(1); put(value)
            case .i64(let value): bytes.append(2); put(value)
            }
        }
        for table in tables {
            put(UInt32(table.count))
            for entry in table { put(entry.map(UInt32.init) ?? UInt32.max) }
        }
        for flag in emptyData { bytes.append(flag ? 1 : 0) }
        for flag in emptyElements { bytes.append(flag ? 1 : 0) }
        return bytes
    }

    /// Reject invalid metadata before allocating the destination Store or
    /// copying the large memory field. The digest must come from the exact
    /// already-validated executable, not from the snapshot itself.
    @_spi(WASIPlatform)
    public static func decode(_ bytes: [UInt8], imageSHA256: [UInt8]) throws -> ForkStoreSnapshot {
        try decode(bytes, imageSHA256: imageSHA256, privateFile: nil)
    }

    #if canImport(Darwin) && !$Embedded
    /// The producer must close all writable mappings and handles before transfer.
    @_spi(WASIPlatform)
    public static func decodePrivateFile(_ metadata: [UInt8], imageSHA256: [UInt8], descriptor: Int32,
        offset: Int, count: Int) throws -> ForkStoreSnapshot {
        let malformed = WasmKitError("Invalid indexed fork private file")
        let flags = fcntl(descriptor, F_GETFL)
        var status = stat()
        let (end, overflow) = offset.addingReportingOverflow(count)
        guard flags >= 0, flags & O_ACCMODE == O_RDONLY, fstat(descriptor, &status) == 0,
            status.st_mode & S_IFMT == S_IFREG, status.st_nlink == 0, !overflow,
            status.st_size == end, offset > 0, offset % Int(getpagesize()) == 0,
            count >= 0, count <= forkMemoryBudget, count % MemoryEntity.pageSize == 0
        else { throw malformed }
        let owned = fcntl(descriptor, F_DUPFD_CLOEXEC, 0)
        guard owned >= 0 else { throw malformed }
        return try decode(metadata, imageSHA256: imageSHA256, privateFile: PrivateFile(descriptor: owned, offset: offset, count: count))
    }
    #endif

    private static func decode(_ bytes: [UInt8], imageSHA256: [UInt8], privateFile: PrivateFile?) throws -> ForkStoreSnapshot {
        let malformed = WasmKitError("Malformed indexed fork snapshot")
        guard bytes.count <= maximumWireSize, imageSHA256.count == 32 else { throw malformed }
        var input = WireInput(bytes: bytes)
        guard try input.take(wirePrefix.count).elementsEqual(wirePrefix) else { throw malformed }
        guard try input.take(32).elementsEqual(imageSHA256) else { throw WasmKitError("Indexed fork image identity mismatch") }
        let memoryCount = try input.count(limit: forkMemoryBudget)
        guard memoryCount % MemoryEntity.pageSize == 0, privateFile.map({ $0.count == memoryCount }) ?? true
        else { throw malformed }
        let inlineCount = privateFile == nil ? memoryCount : 0
        let globalCount = try input.count(limit: forkIndexBudget)
        let tableCount = try input.count(limit: forkIndexBudget)
        let dataCount = try input.count(limit: forkIndexBudget)
        let elementCount = try input.count(limit: forkIndexBudget)
        guard input.remaining >= inlineCount + globalCount * 5 + tableCount * 4 + dataCount + elementCount else {
            throw malformed
        }
        let globals = try (0..<globalCount).map { _ -> Scalar in
            switch try input.read(UInt8.self) {
            case 1: return .i32(try input.read(UInt32.self))
            case 2: return .i64(try input.read(UInt64.self))
            default: throw malformed
            }
        }
        var tableSpace = forkIndexBudget
        let tables = try (0..<tableCount).map { _ -> [Int?] in
            let entries = try input.count(limit: tableSpace)
            tableSpace -= entries
            guard input.remaining >= entries * 4 + inlineCount else { throw malformed }
            return try (0..<entries).map { _ -> Int? in
                let index = try input.read(UInt32.self)
                if index == UInt32.max { return nil }
                guard index < forkIndexBudget else { throw malformed }
                return Int(index)
            }
        }
        let availability = try input.take(dataCount + elementCount)
        guard availability.allSatisfy({ $0 <= 1 }), input.remaining == inlineCount else { throw malformed }
        return ForkStoreSnapshot(imageSHA256: imageSHA256, memory: Array(try input.take(inlineCount)),
            privateFile: privateFile, globals: globals,
            tables: tables, emptyData: availability.prefix(dataCount).map { $0 == 1 },
            emptyElements: availability.suffix(elementCount).map { $0 == 1 })
    }

    /// Borrow decoded state for a second engine. The module must separately
    /// pass `validateIndexedForkProjection()` before restoring the state.
    @_spi(WASIPlatform)
    public func withProjection<Result>(_ body: (UnsafeRawBufferPointer, [Value], [[Int?]]) throws -> Result) rethrows -> Result {
        precondition(privateFile == nil, "Only inline snapshots support projection into another engine")
        return try memory.withUnsafeBytes { try body($0, globals.map(\.value), tables) }
    }

    /// Check the Binaryen wasm32 rewind header without executing guest code.
    /// The framed stack is bounded to the packaging profile's 64 KiB buffer.
    @_spi(WASIPlatform)
    public func validateAsyncifyRewind(data: UInt32, length: UInt32, stackPointer: UInt32) throws {
        let invalid = WasmKitError("Invalid indexed fork rewind metadata")
        guard data > 0, data % 4 == 0, (8...(64 * 1024 + 8)).contains(length),
              length <= memoryCount, data <= memoryCount - Int(length), stackPointer <= memoryCount else { throw invalid }
        let start = Int(data)
        let size = Int(length)
        let cursor: UInt32, limit: UInt32
        #if canImport(Darwin) && !$Embedded
        if let privateFile {
            var words: (UInt32, UInt32) = (0, 0)
            let read = withUnsafeMutableBytes(of: &words) { buffer in
                pread(privateFile.descriptor, buffer.baseAddress, buffer.count, off_t(privateFile.offset + start))
            }
            guard read == 8 else { throw invalid }
            (cursor, limit) = (UInt32(littleEndian: words.0), UInt32(littleEndian: words.1))
        } else {
            (cursor, limit) = readInlineRewind(at: start)
        }
        #else
        (cursor, limit) = readInlineRewind(at: start)
        #endif
        guard cursor >= start + 8, cursor <= limit, limit == start + size else { throw invalid }
    }

    private func readInlineRewind(at offset: Int) -> (UInt32, UInt32) {
        memory.withUnsafeBytes { bytes in
            (UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self)),
             UInt32(littleEndian: bytes.loadUnaligned(fromByteOffset: offset + 4, as: UInt32.self)))
        }
    }

    private struct WireInput {
        let bytes: [UInt8]
        private(set) var offset = 0
        var remaining: Int { bytes.count - offset }

        mutating func take(_ length: Int) throws -> ArraySlice<UInt8> {
            guard length <= remaining else { throw WasmKitError("Truncated indexed fork snapshot") }
            let start = offset
            offset += length
            return bytes[start..<offset]
        }

        mutating func read<T: FixedWidthInteger>(_ type: T.Type) throws -> T {
            try take(MemoryLayout<T>.size).withUnsafeBytes { T(littleEndian: $0.loadUnaligned(as: type)) }
        }

        mutating func count(limit: Int) throws -> Int {
            let value = try read(UInt32.self)
            guard value <= limit else { throw WasmKitError("Indexed fork snapshot exceeds its limit") }
            return Int(value)
        }
    }
}

extension Instance {
    /// Capture after the guest has unwound. There must be no concurrent use of
    /// the parent store. The caller has verified the indexed module profile.
    @_spi(WASIPlatform)
    public func captureIndexedForkStore(imageSHA256: [UInt8]) throws -> ForkStoreSnapshot {
        try captureIndexedForkStore(imageSHA256: imageSHA256, copyMemory: true).0
    }

    /// Borrow the unwound parent memory only while the caller writes its snapshot.
    @_spi(WASIPlatform)
    public func withIndexedForkStoreMemory<Result>(imageSHA256: [UInt8],
        _ body: ([UInt8], UnsafeRawBufferPointer) throws -> Result) throws -> Result {
        let (metadata, memory) = try captureIndexedForkStore(imageSHA256: imageSHA256, copyMemory: false)
        return try memory.withUnsafeBufferPointer(offset: 0, count: memory.byteCount) { bytes in
            try body(metadata.encodeMetadata(memoryCount: bytes.count), bytes)
        }
    }

    private func captureIndexedForkStore(imageSHA256: [UInt8], copyMemory: Bool) throws -> (ForkStoreSnapshot, Memory) {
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
        let bytes = copyMemory ? try memory.withUnsafeBufferPointer(offset: 0, count: memory.byteCount) { Array($0) } : []
        // A segment's only mutable state is whether it has been dropped.
        // An originally empty segment is observationally identical to a
        // dropped segment. The child already has its own payload and refs.
        return (ForkStoreSnapshot(
            imageSHA256: imageSHA256, memory: bytes, privateFile: nil, globals: scalars, tables: tables,
            emptyData: handle.dataSegments.map { $0.withValue { $0.data.isEmpty } },
            emptyElements: handle.elementSegments.map { $0.withValue { $0.references.isEmpty } }
        ), memory)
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
            memoryTypes[0].min <= UInt64(snapshot.memoryCount / MemoryEntity.pageSize),
            tableTypes.count == snapshot.tables.count,
            zip(tableTypes, snapshot.tables).allSatisfy({ type, entries in
                type.elementType == .funcRef && !type.limits.isMemory64 && type.limits.min <= UInt64(entries.count)
            })
        else { throw WasmKitError("Unsupported indexed fork image: imported state, implicit start or incompatible resources") }
        let child = try instantiate(store: store, imports: imports)
        let (memory, globals) = try child.indexedForkResources()
        guard memory.byteCount <= snapshot.memoryCount, globals.count == snapshot.globals.count,
            child.handle.tables.count == snapshot.tables.count
        else { throw WasmKitError("Indexed fork store shape differs from snapshot") }
        try memory.handle.withValue { target in
            #if canImport(Darwin) && !$Embedded
            if let file = snapshot.privateFile {
                try target.restorePrivateFile(file.descriptor, offset: file.offset, byteCount: file.count,
                    engineConfiguration: store.engine.configuration, resourceLimiter: store.resourceLimiter)
                return
            }
            #endif
            let growth = (snapshot.memory.count - target.byteCount) / MemoryEntity.pageSize
            if growth > 0 {
                _ = try target.grow(by: growth, resourceLimiter: store.resourceLimiter)
                guard target.byteCount == snapshot.memory.count else { throw WasmKitError("Indexed fork memory growth refused") }
            }
            if !snapshot.memory.isEmpty { try target.write(offset: 0, bytes: snapshot.memory[...]) }
        }
        try child.handle.withValue { try $0.compileAllFunctions(store: store) }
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

    /// The initial packaging profile has no passive segments. Reject them
    /// in engines that cannot restore segment availability without guest code.
    @_spi(WASIPlatform)
    public func validateIndexedForkProjection() throws {
        guard start == nil, importsAreFunctionsOnly,
              data.allSatisfy({ if case .passive = $0 { return false }; return true }),
              elements.allSatisfy({ if case .passive = $0.mode { return false }; return true }) else {
            throw WasmKitError("Indexed projection cannot restore implicit start, imported state or passive segments")
        }
    }

    private var importsAreFunctionsOnly: Bool {
        imports.allSatisfy { if case .function = $0.descriptor { return true }; return false }
    }
}
