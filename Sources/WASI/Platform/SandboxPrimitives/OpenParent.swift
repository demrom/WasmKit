extension SandboxPrimitives {
    /// Strip trailing slashes from a path, unless this reduces the path to "/" itself.
    /// This is used by rename operations to prevent paths like "foo/" from canonicalizing
    /// to "foo/." since these syscalls treat these differently.
    static func stripDirSuffix(_ path: String) -> String {
        guard pathHasTrailingSlash(path) else { return path }
        let bytes = path.utf8
        // A POSIX separator can share a Swift Character with a preceding scalar.
        guard let last = bytes.lastIndex(where: { $0 != UInt8(ascii: "/") }) else { return "/" }
        return String(decoding: bytes[...last], as: UTF8.self)
    }

    /// Check if a path ends with a POSIX separator byte.
    static func pathHasTrailingSlash(_ path: String) -> Bool {
        path.utf8.last == UInt8(ascii: "/")
    }

    #if (os(macOS) || os(iOS)) && FileSystem
        @available(macOS 26, iOS 26, *)
        static func openProcessParent(start: FileDescriptor, path: String, ignoreTrailingSlash: Bool = false) throws -> SplitPath {
            // Split on the kernel separator byte so a slash next to a combining scalar
            // can never reach a final-component syscall as part of the basename.
            let bytes = path.utf8
            let separator = UInt8(ascii: "/")
            guard bytes.first != separator else { throw WASIAbi.Errno.EPERM }
            guard !bytes.contains(0) else { throw WASIAbi.Errno.EINVAL }
            let components = bytes.split(separator: separator)
            guard let last = components.last else { throw WASIAbi.Errno.ENOENT }
            let name = String(decoding: last, as: UTF8.self)
            let namesExistingDirectory = name == "." || name == ".." || (!ignoreTrailingSlash && bytes.last == separator)
            let parent = components.dropLast(namesExistingDirectory ? 0 : 1)
                .map { String(decoding: $0, as: UTF8.self) }.joined(separator: "/")
            if parent.isEmpty {
                return SplitPath(parentFd: start, basename: name, isTemporary: false)
            }
            let fd = FileDescriptor(rawValue: try WASIBridgeToHost.openProcessDirectory(beneath: start.rawValue, path: parent))
            return SplitPath(parentFd: fd, basename: namesExistingDirectory ? "." : name, isTemporary: true)
        }
    #endif

    static func openParent(start: FileDescriptor, path: String) throws -> SplitPath {
        guard let (dirName, basename) = splitParent(path: path) else {
            throw WASIAbi.Errno.ENOENT
        }

        let splitPath: SplitPath
        if !dirName.isEmpty {
            splitPath = try .init(
                parentFd: openAt(
                    start: start, path: dirName,
                    mode: .readOnly, options: .directory,
                    permissions: []
                ),
                basename: basename.string,
                isTemporary: true
            )
        } else {
            splitPath = .init(
                parentFd: start,
                basename: basename.string,
                isTemporary: false
            )
        }
        return splitPath
    }
}

/// The return value of `SandboxPrimitives.openParent`.
///
/// If `isTemporary` is `true`, the file descriptor will be closed when the instance is destroyed.
struct SplitPath: ~Copyable {
    var parentFd: FileDescriptor
    var basename: String
    var isTemporary: Bool

    borrowing func withFields<R>(_ body: (FileDescriptor, String) throws -> R) rethrows -> R {
        try body(parentFd, basename)
    }

    deinit {
        if isTemporary {
            try? parentFd.close()
        }
    }
}
