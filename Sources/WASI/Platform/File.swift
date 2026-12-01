import WasmTypes
import Foundation
#if os(iOS)
    import Darwin
    import ios_system

    private typealias IsLogicalTerminal = @convention(c) (CInt) -> CInt
    private let isLogicalTerminal = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "herdr_worker_is_logical_terminal").map {
        unsafeBitCast($0, to: IsLogicalTerminal.self)
    }
#endif

protocol FdWASIEntry: WASIEntry {
    var fd: FileDescriptor { get }
}

extension FdWASIEntry {
    var hostFileDescriptor: CInt? { fd.rawValue }
}

protocol FdWASIFile: WASIFile, FdWASIEntry {
    var accessMode: FileAccessMode { get }
    var isEmulatedTerminal: Bool { get }
}

extension FdWASIFile {
    var presentsTerminal: Bool {
        #if os(iOS)
            return isEmulatedTerminal || isLogicalTerminal?(fd.rawValue) == 1
        #else
            return isEmulatedTerminal
        #endif
    }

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
        return bytesWritten
    }

    @inlinable
    func pwrite(vectored buffers: GuestBuffers, offset: WASIAbi.FileSize) throws -> WASIAbi.Size {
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
            nread += UInt32(
                try buffers.withHostBuffer(at: index) {
                    try fd.read(into: $0)
                })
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

    var isEmulatedTerminal: Bool {
        #if os(iOS)
            return ios_isatty(fd.rawValue) != 0
        #else
            return false
        #endif
    }

    func attributes() throws -> WASIAbi.Filestat {
        return WASIAbi.Filestat(
            dev: 0, ino: 0, filetype: .CHARACTER_DEVICE,
            nlink: 0, size: 0, atim: 0, mtim: 0, ctim: 0
        )
    }
}
