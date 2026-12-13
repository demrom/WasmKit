#if canImport(Darwin)
    import Darwin
#endif

/// Protect a descriptor while it is between the guest table and the host close.
/// Blocking guest I/O must stay outside this scope.
func withDescriptorTransfer<Result>(_ body: () throws -> Result) rethrows -> Result {
    #if canImport(Darwin)
        var previous: CInt = PTHREAD_CANCEL_ENABLE
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous)
        defer { pthread_setcancelstate(previous, nil) }
    #endif
    return try body()
}
