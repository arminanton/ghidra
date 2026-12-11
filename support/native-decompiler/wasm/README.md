# Cooperative decompiler worker continuation experiment

This experiment tests whether a replacement process can resume a cooperative
C++ work boundary. The test builds a standalone fixture from source. The fixture
uses the same runner and snapshot format proposed for a hosted Ghidra
decompiler worker. Running the experiment needs no Ghidra installation or
external binary input.

## Run the experiment

The tested tools are Emscripten 3.1.6, Binaryen 129, Node.js 24, and Python 3
on Linux. Set `GHIDRA_WASM_OPT` to the Binaryen 129 executable before running.

```sh
GHIDRA_WASM_OPT=/path/to/wasm-opt bash support/native-decompiler/wasm/test-runtime.sh
GHIDRA_WASM_OPT=/path/to/wasm-opt GHIDRA_WASM_SMOKE_DEFINES=-DHOSTED_DELTA_SMOKE \
  bash support/native-decompiler/wasm/test-runtime.sh
```

The first command compares complete output across fresh process restores,
including an exception raised and caught in C++ after restoration. It also
checks truncated images and duplicate publication paths.

The second command starts a 132-unit computation and suspends it at two
different acknowledgement boundaries. After the parent acknowledges unit 129,
the replacement worker starts the next native unit at 130. When the parent
instead terminates the worker before acknowledging unit 129, the replacement
worker starts at 129. The test compares the reassembled output byte for byte
with an uninterrupted control, and checks that a corrupted delta is rejected.

## Proposed boundary

A cooperative yield occurs inside an open request, after the current
synchronous host callback has completed. Binaryen Asyncify saves the
transformed control stack. The worker records that stack, the linear memory
and data stack pointer, and native progress counters. A delta records changed
4 KiB regions relative to its predecessor. The worker periodically writes a
full record. The parent acknowledges a unit only after its own commit
conditions have been met. An acknowledged unit should be restorable by
loading the image and applying patches without re-executing that native unit.

Each state image is tied to the worker module and compatible runtime.
Snapshots depend on a compatible host contract. A Ghidra integration would
bind the C++ state to an immutable Program and the exact ordered host callback
prefix. The synthetic parent in this experiment simply records the acknowledged
unit. Host callback replay, transaction recovery, Ghidra protocol integration,
and real decompiler parity require separate integration review and tests.

The unit is a cooperative boundary. Time spent inside a unit can be lost.
The experiment covers process termination on a local filesystem.
Portability across builds and recovery after power or storage failure remain
open verification questions. Keep state local and private because a real worker can contain input
program data.
