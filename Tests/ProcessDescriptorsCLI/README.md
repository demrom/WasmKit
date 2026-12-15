# WASI process descriptor probe

On macOS, build the fixture with the `ios_system` module map and stream shim used by the WasmKitCommand command-host tests. Set `SHIM` to the path of its `tests/command-host/Sources/ios_system` directory.

```sh
out=$(mktemp -d)
xcrun clang -mmacosx-version-min=15.0 -fobjc-arc -I "$SHIM/include" -c "$SHIM/streams.m" -o "$out/streams.o"
wasm-tools parse probe.wat -o "$out/probe.wasm"
swift build --build-system native --scratch-path "$out/build" -Xswiftc -I -Xswiftc "$SHIM/include" -Xlinker "$out/streams.o"
"$out/build/debug/ProcessDescriptorProbe" "$out/probe.wasm" "$out"
```

Run `"$out/build/debug/ProcessDescriptorProbe" --single-descriptor "$out"` to verify that the single-slot API returns an owned close-on-exec duplicate for ordinary stdin and a confined descriptor. It also checks missing slots and verifies that the duplicate survives bridge teardown. Run the same binary with `--descriptor-operations` (no directory argument) to check pipe direction and EPIPE, atomic duplication, lowest-slot selection, and guest close-on-exec in an exact snapshot.

The guest reads successive bytes through two inherited slots, checks that stdin is absent, and opens a file from the original working directory after the directory's pathname has been replaced. The host checks the per-slot close-on-exec flags in the handoff and the shared native offset after execution.

To run the same guest against a pre-change checkout, set `WASMKIT_SOURCE` to that checkout and append `-Xswiftc -DBASELINE` when building. The baseline guest exits 81 because slot 8 is missing.

On macOS, run the writable-stdio regression with a metadata fault restricted to a single scratch file:

```sh
xcrun clang -dynamiclib -Wall -Wextra -Werror deny-output-metadata.c -o "$out/deny-output-metadata.dylib"
wasm-tools parse writable-stdio.wat -o "$out/writable-stdio.wasm"
: >"$out/stdio"
DYLD_INSERT_LIBRARIES="$out/deny-output-metadata.dylib" PROBE_DENY_METADATA="$out/stdio" \
  "$out/build/debug/ProcessDescriptorProbe" --writable-stdio "$out/writable-stdio.wasm" "$out/stdio"
test "$(cat "$out/stdio")" = AB
```

The guest writes through both inherited output slots after an exact handoff. The same metadata denial must still reject a read-only descriptor at slot 1 and a writable descriptor outside stdio. The same fault is injected on a datagram socket, which must still be rejected at slot 1. The probe exits 79 if installing writable output fails with EPERM, or 78 if installing the datagram socket wrongly succeeds.

For an iOS Simulator build of the same probe, compile `legacy-tty.wat` and pass its WebAssembly binary as the optional third argument. It opens the legacy synthetic tty in two guest slots and verifies that a directory handoff does not turn the borrowed stream into an owned descriptor.

On iOS, run `wasm-tools parse legacy-cwd.wat -o legacy-cwd.wasm` and pass `--legacy-cwd legacy-cwd.wasm` to the Simulator probe. It checks the real root, a temporary directory mapped to the guest root, and a confined guest with no preopens. Expect status 0. The guest checks that Darwin `AT_FDCWD` opens the current directory until the root is closed. It opens a marker through the directory and directly for reading, as nnn does with terminfo. It rejects write access, create or truncate flags, and an unrelated invalid descriptor.
