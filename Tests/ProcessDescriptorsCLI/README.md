# WASI process descriptor probe

On macOS, build the fixture with the `ios_system` module map and stream shim used by the WasmKitCommand command-host tests. Set `SHIM` to the path of its `tests/command-host/Sources/ios_system` directory.

```sh
out=$(mktemp -d)
xcrun clang -mmacosx-version-min=15.0 -fobjc-arc -I "$SHIM/include" -c "$SHIM/streams.m" -o "$out/streams.o"
wasm-tools parse probe.wat -o "$out/probe.wasm"
swift build --build-system native --scratch-path "$out/build" -Xswiftc -I -Xswiftc "$SHIM/include" -Xlinker "$out/streams.o"
"$out/build/debug/ProcessDescriptorProbe" "$out/probe.wasm" "$out"
```

The guest reads successive bytes through two inherited slots, checks that stdin is absent, and opens a file from the original working directory after the directory's pathname has been replaced. The host checks the per-slot close-on-exec flags in the handoff and the shared native offset after execution.

To run the same guest against a pre-change checkout, set `WASMKIT_SOURCE` to that checkout and append `-Xswiftc -DBASELINE` when building. The baseline guest exits 81 because slot 8 is missing.

For an iOS Simulator build of the same probe, compile `legacy-tty.wat` and pass its WebAssembly binary as the optional third argument. It opens the legacy synthetic tty in two guest slots and verifies that a directory handoff does not turn the borrowed stream into an owned descriptor.
