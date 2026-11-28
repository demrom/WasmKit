import WasmTypes
import Foundation

/// A file system implementation that directly accesses the host operating system's file system.
///
/// This implementation provides access to actual files and directories on the host system.
final class HostFileSystem: FileSystemImplementation, Sendable {

    let opensOnSingleCommandThread: Bool

    /// Creates a new host file system.
    init(opensOnSingleCommandThread: Bool = false) {
        self.opensOnSingleCommandThread = opensOnSingleCommandThread
    }

    // MARK: - FileSystemImplementation (WASI API)

    func preopenDirectory(guestPath: String, hostPath: String) throws -> any WASIDir {
        let fd: FileDescriptor
        do {
            fd = try FileDescriptor.openPreopenDirectory(hostPath)
        } catch {
            throw WASIError(description: "Failed to open preopen path '\(hostPath)': \(error)")
        }

        do {
            guard try fd.attributes().fileType.isDirectory else {
                throw WASIAbi.Errno.ENOTDIR
            }
        } catch {
            throw CleanupFailure.preserving(error, cleanup: fd.close)
        }

        return DirEntry(preopenPath: guestPath, fd: fd)
    }

    func openAt(
        dirFd: any WASIDir,
        path: String,
        oflags: WASIAbi.Oflags,
        fsRightsBase: WASIAbi.Rights,
        fsRightsInheriting: WASIAbi.Rights,
        fdflags: WASIAbi.Fdflags,
        symlinkFollow: Bool
    ) throws -> FdEntry {
        try openAt(
            dirFd: dirFd, path: path, oflags: oflags, fsRightsBase: fsRightsBase,
            fdflags: fdflags, symlinkFollow: symlinkFollow, install: { $0 }
        )
    }

    /// Open interruptibly, then transfer the new descriptor or close it before cancellation resumes.
    func openAt<Result>(
        dirFd: any WASIDir,
        path: String,
        oflags: WASIAbi.Oflags,
        fsRightsBase: WASIAbi.Rights,
        fdflags: WASIAbi.Fdflags,
        symlinkFollow: Bool,
        install: (FdEntry) throws -> Result
    ) throws -> Result {
        var accessMode: FileAccessMode = []
        if fsRightsBase.contains(.FD_READ) {
            NSLog("WK openAt, adding accesMode to .read")
            accessMode.insert(.read)
        }
        if fsRightsBase.contains(.FD_WRITE) {
            NSLog("WK openAt, adding .write to accesMode")
            accessMode.insert(.write)
        }

        guard let directory = dirFd as? DirEntry else {
            throw WASIAbi.Errno.EBADF
        }
        let hostFd = try directory.openFile(
            symlinkFollow: symlinkFollow,
            path: path,
            oflags: oflags,
            accessMode: accessMode,
            fdflags: fdflags
        )

        return try withDescriptorTransfer {
            do {
                let actualFileType = try hostFd.attributes().fileType
                if oflags.contains(.DIRECTORY), !actualFileType.isDirectory {
                    throw WASIAbi.Errno.ENOTDIR
                }
                if actualFileType.isDirectory {
                    return try install(.directory(DirEntry(preopenPath: nil, fd: hostFd, confinesPaths: directory.confinesPaths)))
                }
                return try install(.file(RegularFileEntry(fd: hostFd, accessMode: accessMode)))
            } catch {
                #if os(iOS)
                    if directory.usesLegacyTTY(path) { throw error } // Borrowed /dev/tty.
                #endif
                throw CleanupFailure.preserving(error, cleanup: hostFd.close)
            }
        }
    }

    func createStdioFile(fd: FileDescriptor, accessMode: FileAccessMode) -> any WASIFile {
        return StdioFileEntry(fd: fd, accessMode: accessMode)
    }
}
