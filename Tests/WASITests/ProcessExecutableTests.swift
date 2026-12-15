#if (os(macOS) || os(iOS)) && FileSystem
    import Darwin
    import Foundation
    import Testing

    @_spi(WASIPlatform) import WASI

    @Suite struct ProcessExecutableTests {
        @Test func changesDirectoryThroughSearchOnlyAncestor() throws {
            guard #available(macOS 26, iOS 26, *) else { return }
            let fm = FileManager.default
            let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            let ancestor = root.appendingPathComponent("search-only", isDirectory: true)
            let child = ancestor.appendingPathComponent("child", isDirectory: true)
            try fm.createDirectory(at: child, withIntermediateDirectories: true)
            defer {
                _ = chmod(ancestor.path, 0o700)
                _ = chmod(child.path, 0o700)
                try? fm.removeItem(at: root)
            }
            let image = child.appendingPathComponent("image")
            try Data([42]).write(to: image)
            try #require(chmod(image.path, 0o700) == 0)
            try #require(chmod(child.path, 0o100) == 0)
            try #require(chmod(ancestor.path, 0o100) == 0)
            let fd = Darwin.open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(fd >= 0)
            defer { _ = Darwin.close(fd) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: fd, slot: 50, closeOnExec: false, kind: .directory(preopen: "."))
                ])
                let cwd = UInt32(Int32.max)
                #expect(!bridge.hasProcessWorkingDirectory)
                try bridge.changeProcessDirectory(directory: 50, path: "search-only/child")
                #expect(bridge.hasProcessWorkingDirectory)
                #expect(throws: WASIAbi.Errno.EPERM) {
                    try bridge.changeProcessDirectory(directory: cwd, path: "..")
                }
                try bridge.withProcessExecutable(directory: cwd, path: "image") { descriptor in
                    var byte: UInt8 = 0
                    #expect(Darwin.read(descriptor, &byte, 1) == 1)
                    #expect(byte == 42)
                }
            }
        }

        @Test func imageIsOpenedRelativeToTheLiveGuestDirectory() throws {
            guard #available(macOS 26, iOS 26, *) else {
                let bridge = try WASIBridgeToHost(fileSystem: .host())
                try bridge.runAndClose { bridge in
                    #expect(throws: WASIAbi.Errno.ENOTSUP) {
                        try bridge.withProcessExecutable(directory: 50, path: "image") { _ in }
                    }
                }
                return
            }
            let fm = FileManager.default
            let base = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
            let advertised = base.appendingPathComponent("cwd", isDirectory: true)
            let moved = base.appendingPathComponent("renamed", isDirectory: true)
            try fm.createDirectory(at: advertised, withIntermediateDirectories: true)
            defer { try? fm.removeItem(at: base) }

            func writeImage(_ path: URL, _ payload: UInt8, mode: mode_t = 0o700) throws {
                try Data([payload]).write(to: path)
                try #require(chmod(path.path, mode) == 0)
            }
            try writeImage(advertised.appendingPathComponent("image"), 82)
            try writeImage(advertised.appendingPathComponent("no-execute"), 69, mode: 0o600)
            let searchOnly = advertised.appendingPathComponent("search-only", isDirectory: true)
            try fm.createDirectory(at: searchOnly, withIntermediateDirectories: false)
            try writeImage(searchOnly.appendingPathComponent("image"), 83)
            let movedSearchOnly = moved.appendingPathComponent("search-only", isDirectory: true)
            defer {
                _ = chmod(searchOnly.path, 0o700)
                _ = chmod(movedSearchOnly.path, 0o700)
            }
            try #require(chmod(searchOnly.path, 0o100) == 0)
            try writeImage(base.appendingPathComponent("outside"), 88)
            try fm.createSymbolicLink(atPath: advertised.appendingPathComponent("inside-link").path, withDestinationPath: "image")
            try fm.createSymbolicLink(atPath: advertised.appendingPathComponent("outside-link").path, withDestinationPath: "../outside")
            let cwd = open(advertised.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            try #require(cwd >= 0)
            defer { _ = Darwin.close(cwd) }
            let file = open(advertised.appendingPathComponent("image").path, O_RDONLY | O_CLOEXEC)
            try #require(file >= 0)
            defer { _ = Darwin.close(file) }
            let bridge = try WASIBridgeToHost(fileSystem: .host())
            try bridge.runAndClose { bridge in
                try bridge.installExactProcessDescriptors([
                    .init(descriptor: cwd, slot: 50, closeOnExec: false, kind: .directory(preopen: nil)),
                    .init(descriptor: file, slot: 52, closeOnExec: false, kind: .file),
                ], workingDirectory: cwd)
                try fm.moveItem(at: advertised, to: moved)
                try fm.createDirectory(at: advertised, withIntermediateDirectories: false)
                try writeImage(advertised.appendingPathComponent("image"), 88)

                for (slot, path, error): (UInt32, String, WASIAbi.Errno) in [
                    (50, "absent", .ENOENT),
                    (50, "no-execute", .EACCES),
                    (50, ".", .EACCES),
                    (50, "image/", .ENOTDIR),
                    (50, "../outside", .EPERM),
                    (50, "outside-link", .EPERM),
                    (50, advertised.appendingPathComponent("image").path, .EPERM),
                    (50, "image\0suffix", .EINVAL),
                    (51, "image", .EBADF),
                    (52, "image", .ENOTDIR),
                ] {
                    #expect(throws: error) { try bridge.withProcessExecutable(directory: slot, path: path) { _ in } }
                }

                // Kernel traversal needs search permission, not read permission on the parent.
                try bridge.withProcessExecutable(directory: 50, path: "search-only/image") { executable in
                    var byte: UInt8 = 0
                    #expect(Darwin.read(executable, &byte, 1) == 1)
                    #expect(byte == 83)
                }
                try bridge.withProcessExecutable(directory: 50, path: "inside-link") { executable in
                    let original = moved.appendingPathComponent("image")
                    try fm.removeItem(at: original)
                    try writeImage(original, 89)
                    var byte: UInt8 = 0
                    #expect(Darwin.read(executable, &byte, 1) == 1)
                    #expect(byte == 82)
                }
                try bridge.withProcessExecutable(directory: UInt32(Int32.max), path: "image") { executable in
                    var byte: UInt8 = 0
                    #expect(Darwin.read(executable, &byte, 1) == 1)
                    #expect(byte == 89)
                    try bridge.withProcessExecutable(directory: 50, path: "image") { nested in
                        #expect(Darwin.read(nested, &byte, 1) == 1)
                        #expect(byte == 89)
                    }
                }
            }
            #expect(throws: WASIAbi.Errno.EBADF) {
                try bridge.withProcessExecutable(directory: UInt32(Int32.max), path: "image") { _ in }
            }
        }
    }
#endif
