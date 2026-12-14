import WasmTypes
import Foundation

protocol FdWASIEntry: WASIEntry {
    var fd: FileDescriptor { get }
}

extension FdWASIEntry {
    var hostFileDescriptor: CInt? { fd.rawValue }
}

protocol FdWASIFile: WASIFile, FdWASIEntry {
    var accessMode: FileAccessMode { get }
}

extension FdWASIFile {
    func fdStat() throws -> WASIAbi.FdStat {
        var fsRightsBase: WASIAbi.Rights = []
        if accessMode.contains(.read) {
            fsRightsBase.insert(.FD_READ)
        }
        if accessMode.contains(.write) {
            fsRightsBase.insert(.FD_WRITE)
        }
        return try WASIAbi.FdStat(
            fsFileType: self.fileType(),
            fsFlags: self.status(),
            fsRightsBase: fsRightsBase, fsRightsInheriting: []
        )
    }

    func setFilestatSize(_ size: WASIAbi.FileSize) throws {
        guard accessMode.contains(.write) else { throw WASIAbi.Errno.EBADF }
        try fd.truncate(size: WASIAbi.hostOffset(size))
    }

    func sync() throws {
        try fd.sync()
    }

    func datasync() throws {
        try fd.datasync()
    }

    @inlinable
    func write(vectored buffers: GuestBuffers) throws -> WASIAbi.Size {
        guard accessMode.contains(.write) else {
            throw WASIAbi.Errno.EBADF
        }
        // TODO: Use `writev`
        var bytesWritten: UInt32 = 0
        for index in 0..<buffers.count {
            bytesWritten += UInt32(
                try buffers.withHostBuffer(at: index) {
                    try fd.write(UnsafeRawBufferPointer($0))
                })
        }
        // WASI iovecs are byte-counted and need not contain a NUL.
        return bytesWritten
    }

    @inlinable
    func pwrite(vectored buffers: GuestBuffers, offset: WASIAbi.FileSize) throws -> WASIAbi.Size {
        guard accessMode.contains(.write) else { throw WASIAbi.Errno.EBADF }
        // TODO: Use `pwritev`
        var currentOffset = try WASIAbi.hostOffset(offset)
        for index in 0..<buffers.count {
            currentOffset += Int64(
                try buffers.withHostBuffer(at: index) {
                    try fd.writeAll(toAbsoluteOffset: currentOffset, $0)
                })
        }
        let nwritten = WASIAbi.FileSize(currentOffset) - offset
        return WASIAbi.Size(nwritten)
    }

    @inlinable
    func read(into buffers: GuestBuffers) throws -> WASIAbi.Size {
        // `path_open` may omit FD_READ, but `openat` needs an access mode, so
        // the host descriptor underneath is readable even then.
        guard accessMode.contains(.read) else {
            throw WASIAbi.Errno.EBADF
        }
        var nread: UInt32 = 0
        for index in 0..<buffers.count {
            var ended = false
            let count = try buffers.withHostBuffer(at: index) { buffer in
                let result = try fd.read(into: buffer, allowCommandTerminal: true)
                // A second terminal read could consume the next EOF or block
                // after this call has already obtained bytes.
                ended = result.terminal
                return result.count
            }
            nread += UInt32(count)
            // A one-shot EOF or short terminal read ends the syscall, not just
            // this iovec. Do not consume input that belongs to the next read.
            if ended { break }
        }
        return nread
    }

    @inlinable
    func pread(into buffers: GuestBuffers, offset: WASIAbi.FileSize) throws -> WASIAbi.Size {
        // TODO: Use `preadv`
        guard accessMode.contains(.read) else {
            throw WASIAbi.Errno.EBADF
        }
        var currentOffset = try WASIAbi.hostOffset(offset)
        var nread: UInt32 = 0
        for index in 0..<buffers.count {
            let count = try buffers.withHostBuffer(at: index) {
                try fd.read(fromAbsoluteOffset: currentOffset, into: $0)
            }
            currentOffset += Int64(count)
            nread += UInt32(count)
        }
        return nread
    }
}

struct RegularFileEntry: FdWASIFile {
    let fd: FileDescriptor
    let accessMode: FileAccessMode
    var isEmulatedTerminal = false
    var allowsPermissionChanges = false

    func fileType() throws -> WASIAbi.FileType {
        if isEmulatedTerminal { return .CHARACTER_DEVICE }
        return try WASIAbi.FileType(platformFileType: fd.attributes().fileType)
    }
}

extension FdWASIFile {
    func setFdStatFlags(_ flags: WASIAbi.Fdflags) throws {
        try fd.setStatus(flags.platformOpenOptions)
    }
}

struct StdioFileEntry: FdWASIFile {
    let fd: FileDescriptor
    let accessMode: FileAccessMode

    let isBorrowed: Bool = true

    func attributes() throws -> WASIAbi.Filestat {
        return WASIAbi.Filestat(
            dev: 0, ino: 0, filetype: .CHARACTER_DEVICE,
            nlink: 0, size: 0, atim: 0, mtim: 0, ctim: 0
        )
    }
}
