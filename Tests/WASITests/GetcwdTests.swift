import Foundation
import Testing
@_spi(WASIPlatform) import WASI
import WasmTypes

@Suite struct GetcwdTests {
    @Test func reportsShortBufferAndWritesOnlyThePath() throws {
        let cwd = FileManager.default.currentDirectoryPath
        let expected = Array(cwd.utf8) + [0]
        let bridge = try WASIBridgeToHost(fileSystem: .host())
        try bridge.runAndClose { bridge in
            let functions: [String: WASIHostFunction<TestSupport.TestGuestMemory>] = bridge.hostFunctions(capabilities: WASICapability<TestSupport.TestGuestMemory>.all)
            let getcwd = try #require(functions["ashell_getcwd"])
            let memory = TestSupport.TestGuestMemory()
            let result: UInt32 = 8192
            memory.write([0xAB], at: 0)
            let short = try getcwd.implementation(memory, [.i32(0), .i32(1), .i32(result)])
            #expect(short == [.i32(UInt32(WASIAbi.Errno.ERANGE.rawValue))])
            #expect(memory.read(count: 1, at: 0) == [0xAB])
            memory.write([0xCD], at: UInt(expected.count))
            let status = try getcwd.implementation(memory, [.i32(0), .i32(4096), .i32(result)])
            #expect(status == [.i32(0)])
            #expect(memory.read(count: expected.count + 1) == expected + [0xCD])
            let used = try UnsafeGuestPointer<WASIAbi.Size>(offset: result).read(from: memory)
            #expect(used == UInt32(expected.count))
        }
    }
}
