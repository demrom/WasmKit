import Darwin
import Foundation
import WasmKit
import WasmKitWASI

#if BASELINE
    import WASI
#else
    @_spi(WASIPlatform) import WASI
#endif

func check(_ condition: Bool) throws {
    if !condition { throw POSIXError(.EIO) }
}

func run(_ bridge: WASIBridgeToHost, module: WasmKit.Module) throws -> UInt32 {
    try bridge.runAndClose { wasi in
        let store = Store(engine: Engine())
        var imports = Imports()
        wasi.link(to: &imports, store: store)
        return try wasi.start(module.instantiate(store: store, imports: imports))
    }
}

#if !BASELINE
    func expectUnsupported(_ body: () throws -> Void) throws {
        do {
            try body()
            throw POSIXError(.EIO)
        } catch let error as WASIAbi.Errno {
            guard error == .ENOTSUP else { throw error }
        }
    }
#endif

#if os(iOS) && !BASELINE
    func probeLegacyTTY(module: WasmKit.Module, root: String) throws {
        let sentinel = open("/dev/null", O_RDONLY | O_CLOEXEC)
        guard sentinel >= 0 else { throw POSIXError(.EIO) }
        if sentinel != 4 {
            defer { _ = close(sentinel) }
            try check(fcntl(4, F_GETFD) == -1 && errno == EBADF)
            try check(dup2(sentinel, 4) == 4)
        }
        defer { _ = close(4) }
        let held = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard held >= 0 else { throw POSIXError(.EIO) }
        defer { _ = close(held) }
        let ambient = try WASIBridgeToHost(fileSystem: .host().withStdio())
        try ambient.runAndClose { wasi in
            try expectUnsupported { try wasi.withExactProcessSnapshot { _, _ in } }
            try wasi.withExtraProcessDescriptors { entries in try check(entries.isEmpty) }
        }
        for label in ["/", "/dev"] {
            let legacy = try WASIBridgeToHost(
                fileSystem: .host().withStdio().withPreopens([.init(guestPath: label, hostPath: root)])
            )
            try legacy.runAndClose { wasi in
                try expectUnsupported { try wasi.withExactProcessSnapshot { _, _ in } }
                try expectUnsupported { try wasi.withExtraProcessDescriptors { _ in } }
            }
        }
        let bridge = try WASIBridgeToHost(
            fileSystem: .host().withStdio().withPreopens([.init(guestPath: "/", hostPath: root)])
        )
        try bridge.runAndClose { wasi in
            let store = Store(engine: Engine())
            var imports = Imports()
            wasi.link(to: &imports, store: store)
            let instance = try module.instantiate(store: store, imports: imports)
            try check(try wasi.start(instance) == 0)
            try expectUnsupported { try wasi.withExactProcessSnapshot { _, _ in } }
            try wasi.installInheritedProcessDescriptors([
                .init(descriptor: held, slot: 10, closeOnExec: false, kind: .directory(preopen: "."))
            ])
            try expectUnsupported { try wasi.withExtraProcessDescriptors { _ in } }
            try expectUnsupported { try wasi.withExactProcessSnapshot { _, _ in } }
            guard let closeTTY = instance.exports[function: "close_tty"] else { throw POSIXError(.EIO) }
            try check(try closeTTY.invoke([]) == [.i32(0)])
            try check(fcntl(4, F_GETFD) >= 0)
        }
        try check(fcntl(4, F_GETFD) >= 0)
    }
#endif

#if os(macOS) && !BASELINE
    func probeWritableStdio(wasm: String, output: String) throws -> UInt32 {
        let writer = open(output, O_WRONLY | O_CLOEXEC)
        let reader = open(output, O_RDONLY | O_CLOEXEC)
        defer {
            if writer >= 0 { _ = close(writer) }
            if reader >= 0 { _ = close(reader) }
        }
        try check(writer >= 0 && reader >= 0)
        func expectDenied(_ descriptor: CInt, slot: UInt32) throws {
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                do {
                    try bridge.installExactProcessDescriptors([.init(descriptor: descriptor, slot: slot, closeOnExec: false)])
                    throw POSIXError(.EIO)
                } catch WASIAbi.Errno.EPERM {}
            }
        }
        try expectDenied(reader, slot: 1)
        try expectDenied(writer, slot: 8)

        let sender = try WASIBridgeToHost(fileSystem: .host())
        let receiver = try WASIBridgeToHost(fileSystem: .host())
        defer {
            try? sender.close()
            try? receiver.close()
        }
        do {
            try sender.installExactProcessDescriptors(
                [UInt32(1), 2].map {
                    .init(descriptor: writer, slot: $0, closeOnExec: false)
                })
        } catch WASIAbi.Errno.EPERM {
            return 79
        }
        try sender.withExactProcessDescriptors { entries in
            try check(entries.allSatisfy { $0.guestAccess == .write })
            try receiver.installExactProcessDescriptors(entries)
        }
        try sender.close()
        let status = try run(receiver, module: parseWasm(filePath: wasm))
        if status != 0 { return status }

        var sockets: [CInt] = [-1, -1]
        try check(socketpair(AF_UNIX, SOCK_DGRAM, 0, &sockets) == 0)
        defer { for socket in sockets { _ = close(socket) } }
        try check(setenv("PROBE_DENY_SOCKET_FD", String(sockets[0]), 1) == 0)
        defer { unsetenv("PROBE_DENY_SOCKET_FD") }
        var attributes = stat()
        try check(fstat(sockets[0], &attributes) == -1 && errno == EPERM)
        let socketTarget = try WASIBridgeToHost(fileSystem: .host())
        return try socketTarget.runAndClose { bridge in
            do {
                try bridge.installExactProcessDescriptors([.init(descriptor: sockets[0], slot: 1, closeOnExec: false)])
                return 78
            } catch WASIAbi.Errno.ENOTSUP {
                return 0
            }
        }
    }
#endif

func probe() throws -> UInt32 {
    let args = CommandLine.arguments
    #if os(macOS) && !BASELINE
        if args.count == 4 && args[1] == "--writable-stdio" {
            return try probeWritableStdio(wasm: args[2], output: args[3])
        }
    #endif
    #if os(iOS) && !BASELINE
        guard args.count == 3 || args.count == 4 else { throw POSIXError(.EINVAL) }
    #else
        guard args.count == 3 else { throw POSIXError(.EINVAL) }
    #endif
    let module = try parseWasm(filePath: args[1])
    let fs = FileManager.default
    let root = URL(fileURLWithPath: args[2], isDirectory: true)
    let original = root.appendingPathComponent("cwd", isDirectory: true)
    try fs.createDirectory(at: original, withIntermediateDirectories: false)
    try Data("C".utf8).write(to: original.appendingPathComponent("marker"))
    let input = root.appendingPathComponent("input")
    try Data("AB".utf8).write(to: input)
    let file = open(input.path, O_RDONLY | O_CLOEXEC)
    guard file >= 0 else { throw POSIXError(.EIO) }
    defer { _ = close(file) }
    var cwd = open(original.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    guard cwd >= 0 else { throw POSIXError(.EIO) }
    defer { if cwd >= 0 { _ = close(cwd) } }

    try fs.moveItem(at: original, to: root.appendingPathComponent("moved"))
    try fs.createDirectory(at: original, withIntermediateDirectories: false)
    try Data("X".utf8).write(to: original.appendingPathComponent("marker"))
    #if BASELINE
        return try run(
            WASIBridgeToHost(
                fileSystem: .host().withStdio().withPreopens([
                    .init(guestPath: ".", hostPath: original.path)
                ])), module: module)
    #else
        let memory = try WASIBridgeToHost(fileSystem: .memory(MemoryFileSystem()))
        try memory.runAndClose { bridge in
            try expectUnsupported {
                try bridge.installInheritedProcessDescriptors([
                    .init(descriptor: file, slot: 8, closeOnExec: false)
                ])
            }
        }
        let restricted = try WASIBridgeToHost(fileSystem: .host().withStdio())
        try restricted.runAndClose { bridge in
            try bridge.installInheritedProcessDescriptors([], confinePaths: true)
            try expectUnsupported { try bridge.withExtraProcessDescriptors { _ in } }
        }
        let sender = try WASIBridgeToHost(fileSystem: .host())
        let receiver = try WASIBridgeToHost(fileSystem: .host())
        defer {
            try? receiver.close()
            try? sender.close()
        }
        try sender.installExactProcessDescriptors(
            [
                .init(descriptor: file, slot: 8, closeOnExec: true),
                .init(descriptor: file, slot: 9, closeOnExec: false),
                .init(descriptor: cwd, slot: 10, closeOnExec: false, kind: .directory(preopen: ".")),
            ], workingDirectory: cwd)
        try sender.withExactProcessSnapshot { entries, held in
            try check(entries.map(\.slot) == [8, 9, 10])
            try check(entries.map(\.closeOnExec) == [true, false, false])
            for entry in entries {
                try check(fcntl(entry.descriptor, F_GETFD) == FD_CLOEXEC)
            }
            guard let held else { throw POSIXError(.EBADF) }
            try receiver.installExactProcessDescriptors(entries, workingDirectory: held)
        }
        try sender.close()
        try receiver.withExactProcessSnapshot { entries, held in
            try check(entries.map(\.slot) == [8, 9, 10])
            try check(entries.map(\.closeOnExec) == [true, false, false])
            guard let held else { throw POSIXError(.EBADF) }
            let marker = openat(held, "marker", O_RDONLY | O_CLOEXEC)
            guard marker >= 0 else { throw POSIXError(.EBADF) }
            defer { _ = close(marker) }
            var byte: UInt8 = 0
            try check(read(marker, &byte, 1) == 1 && byte == 67)
        }
        // Make the original cwd descriptor number available for the guest's
        // path_open. The retained cwd and preopen still refer to the old inode.
        let released = cwd
        try check(close(cwd) == 0)
        cwd = -1
        let status = try run(receiver, module: module)
        if status == 0 {
            try check(lseek(file, 0, SEEK_CUR) == 2)
            try check(fcntl(file, F_GETFD) == FD_CLOEXEC)
            try check(fcntl(released, F_GETFD) == -1 && errno == EBADF)
            print("guest descriptors closed; reused native slot \(released) is free")
            #if os(iOS)
                if args.count == 4 {
                    try probeLegacyTTY(module: parseWasm(filePath: args[3]), root: root.path)
                    print("synthetic tty remains borrowed after close and refused snapshot")
                }
            #endif
        }
        return status
    #endif
}

exit(Int32(bitPattern: try probe()))
