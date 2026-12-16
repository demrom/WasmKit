extension SandboxPrimitives {
    static func readlink(_ directory: FileDescriptor, _ basename: String) throws -> [UInt8] {
        let initialBufferCapacity = 256
        let maxBufferCapacity = max(initialBufferCapacity, FileDescriptor.maximumPathLength)

        var capacity = min(initialBufferCapacity, maxBufferCapacity)
        while true {
            var buffer = [UInt8](repeating: 0, count: capacity)
            let count = try buffer.withUnsafeMutableBytes { rawBuffer in
                try directory.readSymlink(at: basename, into: rawBuffer)
            }

            if count < capacity || capacity == maxBufferCapacity {
                return Array(buffer.prefix(count))
            }
            capacity = min(capacity * 2, maxBufferCapacity)
        }
    }
}
