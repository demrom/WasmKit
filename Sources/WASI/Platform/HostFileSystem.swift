import WasmTypes
import Foundation

/// A file system implementation that directly accesses the host operating system's file system.
///
/// This implementation provides access to actual files and directories on the host system.
final class HostFileSystem: FileSystemImplementation, Sendable {

    /// Creates a new host file system.
    init() {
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

        return DirEntry(preopenPath: guestPath, fd: fd, isHostRoot: guestPath == "/" && hostPath == "/")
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
        var accessMode: FileAccessMode = []
        if fsRightsBase.contains(.FD_READ) {
            NSLog("WK openAt, adding accesMode to .read")
            accessMode.insert(.read)
        }
        if fsRightsBase.contains(.FD_WRITE) {
            NSLog("WK openAt, adding .write to accesMode")
            accessMode.insert(.write)
        }

        guard let dirFd = dirFd as? DirEntry else {
            throw WASIAbi.Errno.EBADF
        }
        return try Self.openFile(
            in: dirFd, path: path, oflags: oflags, accessMode: accessMode,
            fdflags: fdflags, symlinkFollow: symlinkFollow)
    }

    static func openFile(
        in dirFd: DirEntry, path: String, oflags: WASIAbi.Oflags, accessMode: FileAccessMode,
        fdflags: WASIAbi.Fdflags, symlinkFollow: Bool, beneathPermissions: FileDescriptor.FilePermissions? = nil,
        forSpawn: Bool = false
    ) throws -> FdEntry {
        let hostFd = try dirFd.openFile(
            symlinkFollow: symlinkFollow,
            path: path,
            oflags: oflags,
            accessMode: accessMode,
            fdflags: fdflags,
            beneathPermissions: beneathPermissions, forSpawn: forSpawn
        )

        #if os(iOS)
            if dirFd.isSyntheticTTY(path: path) {
                return .file(RegularFileEntry(fd: hostFd, accessMode: accessMode, isEmulatedTerminal: true))
            }
        #endif
        do {
            let actualFileType = try hostFd.attributes().fileType
            if oflags.contains(.DIRECTORY), !actualFileType.isDirectory {
                throw WASIAbi.Errno.ENOTDIR
            }
            if actualFileType.isDirectory {
                return .directory(DirEntry(preopenPath: nil, fd: hostFd, confinesPaths: dirFd.confinesPaths))
            }
            return .file(
                RegularFileEntry(
                    fd: hostFd, accessMode: accessMode,
                    allowsPermissionChanges: dirFd.confinesPaths && accessMode.contains(.write)))
        } catch {
            throw CleanupFailure.preserving(error, cleanup: hostFd.close)
        }
    }

    func createStdioFile(fd: FileDescriptor, accessMode: FileAccessMode) -> any WASIFile {
        return StdioFileEntry(fd: fd, accessMode: accessMode)
    }
}
