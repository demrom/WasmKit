#if (os(macOS) || os(iOS) || os(Linux) || os(Android)) && !$Embedded

    #if os(macOS) || os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
        import Darwin
    #elseif canImport(Musl)
        import Musl
    #elseif canImport(Glibc)
        import Glibc
    #elseif canImport(Android)
        import Android
    #endif

    struct MprotectLinearMemory {
        static func wasm32ReservationSize(offsetGuardSize: Int) -> Int {
            let pageSize = Int(getpagesize())
            let guardSize = max(0, offsetGuardSize)
            let alignedGuardSize = (guardSize + pageSize - 1) / pageSize * pageSize
            return (1 << 32) + alignedGuardSize
        }

        private var vm: SystemVirtualMemory
        private(set) var committedSize: Int
        private let allowsRelocation: Bool

        var baseAddress: UnsafeMutableRawPointer { vm.base }
        var reservationSize: Int { vm.reservationBytes }

        init(committedSize: Int, reservationSize: Int) throws {
            precondition(committedSize >= 0)
            precondition(reservationSize > 0)

            #if arch(x86_64) || arch(arm64)
                guard let vm = SystemVirtualMemory(reservationBytes: reservationSize, commitBytes: committedSize) else {
                    throw Trap(.initialMemorySizeExceedsLimit(byteSize: committedSize))
                }
                self.vm = vm
                self.committedSize = committedSize
                self.allowsRelocation = false
            #else
                throw Trap(.initialMemorySizeExceedsLimit(byteSize: committedSize))
            #endif
        }

        #if os(macOS) || os(iOS)
            init(snapshotFD: Int32, snapshotOffset: Int, snapshotSize: Int, reservationSize: Int, allowsRelocation: Bool) throws {
                guard let vm = SystemVirtualMemory(reservationBytes: reservationSize, commitBytes: 0) else {
                    throw Trap(.initialMemorySizeExceedsLimit(byteSize: snapshotSize))
                }
                guard vm.mapPrivateFile(snapshotFD, offset: snapshotOffset, byteCount: snapshotSize) else {
                    vm.deallocate()
                    throw Trap(.initialMemorySizeExceedsLimit(byteSize: snapshotSize))
                }
                self.vm = vm
                self.committedSize = snapshotSize
                self.allowsRelocation = allowsRelocation
            }
            mutating func replaceWithSnapshot(_ descriptor: Int32, offset: Int, byteCount: Int) throws {
                guard vm.mapPrivateFile(descriptor, offset: offset, byteCount: byteCount) else {
                    throw Trap(.initialMemorySizeExceedsLimit(byteSize: byteCount))
                }
                committedSize = byteCount
            }
        #endif

        mutating func grow(to newCommittedSize: Int) throws {
            precondition(newCommittedSize >= committedSize)
            if newCommittedSize > reservationSize {
                guard allowsRelocation, let replacement = SystemVirtualMemory(
                    reservationBytes: newCommittedSize, commitBytes: newCommittedSize)
                else { throw Trap(.memoryOutOfBounds) }
                replacement.base.copyMemory(from: vm.base, byteCount: committedSize)
                vm.deallocate()
                vm = replacement
                committedSize = newCommittedSize
                return
            }
            let delta = newCommittedSize - committedSize
            guard delta > 0 else { return }

            guard vm.commit(offset: committedSize, byteCount: delta) else {
                throw Trap(.memoryOutOfBounds)
            }
            committedSize = newCommittedSize
        }

        func makeBufferPointer() -> UnsafeBufferPointer<UInt8> {
            UnsafeBufferPointer(start: vm.base.assumingMemoryBound(to: UInt8.self), count: committedSize)
        }

        func deallocate() {
            vm.deallocate()
        }
    }

#endif
