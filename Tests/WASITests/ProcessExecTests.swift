#if (os(macOS) || os(iOS)) && FileSystem
    import Darwin
    import Foundation
    import Testing
    import WAT
    import WasmKitWASI

    @_spi(WASIPlatform) import WASI
    @_spi(WASIPlatform) import WasmKit

    @Suite struct ProcessExecTests {
        @Test func commitsInputsAndClosesOnlyMarkedDescriptors() throws {
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            defer { try? FileManager.default.removeItem(at: directory) }
            let file = directory.appendingPathComponent("witness")
            try Data([42]).write(to: file)
            let cwd = open(directory.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(cwd >= 0)
            defer { _ = Darwin.close(cwd) }
            let fd = open(file.path, O_RDONLY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = Darwin.close(fd) }

            let module = try parseWasm(bytes: wat2wasm("""
                (module
                  (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
                  (import "wasi_snapshot_preview1" "environ_get" (func $env (param i32 i32) (result i32)))
                  (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $stat (param i32 i32) (result i32)))
                  (import "wasi_snapshot_preview1" "path_filestat_get" (func $path (param i32 i32 i32 i32 i32) (result i32)))
                  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
                  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
                  (memory (export "memory") 1)
                  (data (i32.const 16) "witness")
                  (func (export "_start")
                    (if (call $args (i32.const 32) (i32.const 64)) (then unreachable))
                    (if (call $env (i32.const 96) (i32.const 128)) (then unreachable))
                    (i32.store8 (i32.const 0) (call $stat (i32.const 50) (i32.const 160)))
                    (i32.store8 (i32.const 1) (call $stat (i32.const 51) (i32.const 160)))
                    (i32.store8 (i32.const 2) (call $stat (i32.const 2147483647) (i32.const 160)))
                    (i32.store8 (i32.const 3) (call $path (i32.const 2147483647) (i32.const 0)
                      (i32.const 16) (i32.const 7) (i32.const 192)))
                    (if (call $open (i32.const 2147483647) (i32.const 0) (i32.const 16) (i32.const 7)
                          (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 280))
                      (then unreachable))
                    (i32.store (i32.const 288) (i32.const 304))
                    (i32.store (i32.const 292) (i32.const 1))
                    (if (call $read (i32.load (i32.const 280)) (i32.const 288) (i32.const 1) (i32.const 296))
                      (then unreachable))))
                """))
            let bridge = try WASIBridgeToHost(args: ["old"], environment: ["OLD": "1"], fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 50, closeOnExec: false, kind: .file),
                    .init(descriptor: fd, slot: 51, closeOnExec: true, kind: .file),
                ], workingDirectory: cwd)
                let store = Store(engine: Engine())
                var imports = Imports()
                bridge.link(to: &imports, store: store)
                #expect(throws: (any Error).self) {
                    _ = try module.prepareWASICommand(store: store, imports: Imports())
                }
                #expect(try bridge.processDescriptorFlags(51, value: -1) == 1)
                let instance = try module.prepareWASICommand(store: store, imports: imports)
                let memory = try #require(instance.exports[memory: "memory"])
                #expect(memory.data[64] == 0)
                #expect(try bridge.processDescriptorFlags(51, value: -1) == 1)
                let inputs = try WASIBridgeToHost.ProcessImageInputs(arguments: ["new", "", "two words"], environment: ["K=1", "K=2"])
                bridge.commitProcessExec(inputs)
                #expect(try bridge.start(instance) == 0)
                let bytes = memory.data
                #expect(Array(bytes[0..<4]) == [0, UInt8(WASIAbi.Errno.EBADF.rawValue), 0, 0])
                #expect(bytes[296] == 1)
                #expect(bytes[304] == 42)
                #expect(Array(bytes[64..<79]) == Array("new\0\0two words\0".utf8))
                #expect(Array(bytes[128..<136]) == Array("K=1\0K=2\0".utf8))
            }
            #expect(fcntl(fd, F_GETFD) >= 0)
        }

        @Test func rejectsUnrepresentableImageInputsBeforeClosingDescriptors() throws {
            let item = "K=" + String(repeating: "a", count: 65533)
            let oversized = Array(repeating: item, count: 65536)
            let fd = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = Darwin.close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 51, closeOnExec: true)
                ])
                for (args, env) in [(oversized, [String]()), (["new"], oversized)] {
                    #expect(throws: WASIAbi.Errno.E2BIG) {
                        _ = try WASIBridgeToHost.ProcessImageInputs(arguments: args, environment: env)
                    }
                }
                #expect(try bridge.processDescriptorFlags(51, value: -1) == 1)
            }
        }

        @Test func rejectsFileInWorkingDirectorySlot() throws {
            let fd = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = Darwin.close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                #expect(throws: WASIAbi.Errno.EINVAL) {
                    try bridge.installExactProcessDescriptors([
                        .init(descriptor: fd, slot: UInt32(Int32.max), closeOnExec: false)
                    ])
                }
                try bridge.installExactProcessDescriptors([])
            }
        }

        @Test(arguments: [
            "(func $init) (start $init) (func (export \"_start\"))",
            "(func (export \"_start\") (param i32))",
            "(func (export \"__ashell_fork_v1_start\")) (func (export \"_start\"))",
        ])
        func rejectsInvalidImageBeforeGuestEntry(body: String) throws {
            let module = try parseWasm(bytes: wat2wasm("(module (memory (export \"memory\") 1) \(body))"))
            #expect(throws: (any Error).self) {
                _ = try module.prepareWASICommand(store: Store(engine: Engine()), imports: Imports())
            }
        }
    }
#endif
