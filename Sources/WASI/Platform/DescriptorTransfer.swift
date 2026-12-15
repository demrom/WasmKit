#if canImport(Darwin)
    import Darwin
#endif

/// Protect a descriptor while it is between the guest table and the host close.
/// Keep blocking guest I/O outside this scope when the guest table owns the descriptor.
/// A confined creation owns a temporary directory through lookup and defers
/// cancellation until that descriptor and any uninstalled entry are closed.
func withDescriptorTransfer<Result>(_ body: () throws -> Result) rethrows -> Result {
    #if canImport(Darwin)
        var previous: CInt = PTHREAD_CANCEL_ENABLE
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous)
        defer { pthread_setcancelstate(previous, nil) }
    #endif
    return try body()
}
