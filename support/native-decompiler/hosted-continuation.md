# Hosted decompiler continuation

The Java host uses an explicit cooperative worker for a single function. The regular decompiler continues to use the original executable and protocol. The worker must support the Ghidra command protocol and emit its checkpoint only after a complete host callback. It exits with status 75 when it publishes a suspended image. Resume starts in the response already opened by the saved command. Its first output is the next response frame.

`HostedDecompilerSession.Worker` identifies the runtime, runner, and native module. Start requires an independently opened `FrozenProgramView`, the canonical function entry, and ordinary decompiler options. A suspended outcome owns a complete checkpoint. `resume` finishes the same command. `advance` can suspend again after an additional rule budget and publish in a new directory. Every generation includes its entire host callback prefix, including calls made during registration, and can be reopened independently.

The host records the exact framed callback requests and hashes the actual framed responses. On reopen it serves those requests locally against the same frozen program and compares the response hashes before launching the worker. That reconstructs transient Java state such as the decompiler data type IDs. The historical requests are serviced again on the Java side. The native worker resumes its original command without repeating native registration or rule execution. New requests use the reopened frozen program.

`Worker` accepts `CutMode.NATIVE_WORK_UNITS` for cuts inside longer computational phases, including instruction translation and SSA heritage. Its positive budget counts native work units and can expire before the first rule attempt. The three-argument constructor uses settled rule boundaries. The boolean constructor still selects a cut inside early removal when given `true`.

Each outcome exposes `progress()`, with the native phase and unsigned counters for rule attempts, work units, and early removals. Each set includes preserved, newly executed, and total values. Ghidra checks the worker receipt against the actual outcome, selected budget, and saved predecessor. `resumeWithEvidence()` returns the terminal receipt. Every committed generation embeds its validated suspension receipt. An earlier generation without receipts requires its original matching worker and host.

The checkpoint records hashes of the worker files, packed program identity, registration XML, processor specification, Java-side configuration, native image, and both callback journals. Publication forces the members to storage and installs the commit marker last. An interrupted publication can leave an incomplete destination. Retain the prior committed generation until the successor is verified. Use a local filesystem that supports durable directory writes and exclusive hard links.

The committed directory and frozen packed program contain program information and executable state. Keep them in a private trusted location. Registration, function output, and the entire native worker state remain specific to the verified worker and compatible host resources. The format is scoped to cooperative cuts before result framing. Normal termination completes the response and deregisters the original native architecture.

The Java tests exercise ordered callback reconstruction, exact response checks, and EOF handling across several partial response markers. The separate hosted fixture exercises the real native engine and compares the result after fresh-process continuation with an uninterrupted control.

## Run one saved function

The opt-in worker runs the existing C++ decompiler compiled to a WebAssembly reactor on a 64-bit desktop. Its execution image covers the live linear memory and the stack needed to continue at an instrumented boundary. Use the [worker build instructions](wasm/README.md) to obtain the matching module and runner. Supply trusted files and an absolute path to a compatible Node executable.

The shipped Ghidra script can create a session for any defined function in a **saved program**. It opens the persisted project version for the initial freeze. Save any edits that should participate. Each session owns one function, its frozen database and its generations. Pick an absent private session directory on a local filesystem with space for the frozen program, worker images, the retained predecessor, temporary staging and journals.

```sh
support/analyzeHeadless /work/projects myproject -process program -noanalysis -readOnly \
  -postScript RecoverHostedFunction.java /work/function-session ram:100001218 10000 step \
  /path/to/node /path/to/runner.cjs /path/to/decompile.wasm work
```

Use the same directory and entry on a subsequent invocation. `step` advances through at most one publication; `run` advances successive generations through completion. The budget is relative to the restored point. `work` counts the supported computational units including instruction translation and SSA iterations, `rules` counts completed rule attempts, and `removal` selects the next qualifying early-removal mutation. The caller can change its next budget. Keep the same runtime, runner, module, frozen program and decompiler configuration.

The script takes an exclusive writer lock, verifies the latest committed generation, and skips incomplete staging. If a generation has a corrupt marker or member, it reports the problem and checks an older committed generation. A program or function mismatch is an error. After a successfully restored predecessor produces a successor, the script can trim that predecessor's verified ancestor; unrelated or unrecognized files are left for inspection. It publishes `result.c` and `completed.json` at completion. On a retry it checks the recorded result hash. For automation, require the expected committed generation or a validated completion receipt: headless Ghidra can exit successfully after reporting a post-script error.

The Java API returns a decoded `DecompileResults` (HighFunction and C markup), a typed native progress receipt, and counts of previous and new callback exchanges. The script persists rendered C for convenience. It does not replace ordinary CodeBrowser decompilation or change the default analysis mode. The progress budget does not bound wall-clock exposure: one instruction, rule, or other operation can take time between supported boundaries. The optional API response timeout covers the native function response; startup and host replay also take time.

## Durable work-unit mode

Run `RecoverHostedFunction.java SESSION ENTRY BUDGET step-durable NODE RUNNER MODULE work`
to create an initial compact image at the first supported work unit. Use the same command
with `run-durable` to continue with an independent commit at each supported work unit.
`BUDGET` sets the number of additional units between ordinary full checkpoint generations.
The worker blocks at each committed unit until the Java host durably publishes the marker and
sends its acknowledgment. Each marker binds the worker delta, the callback suffix prefix, and
the predecessor. This mode incurs more filesystem writes and synchronizations.

After interruption, repeat the command. The script selects the highest valid committed
incremental work unit rooted at the latest healthy compact checkpoint, reconstructs the
native image without executing the worker, and verifies it before resuming. The earliest
unfinished unit can still be repeated if interruption occurs before its host commit.
For example, a compact base at work unit 1 with a durable incremental commit at 129
restores through 129. If publication at 129 was interrupted, recovery uses the commit
at 128 and executes work unit 129. Successful advancement retires its owned delta files
after verifying the compact successor or publishing the final C and completion receipt.

The Java API exposes `advanceIncrementally`, `inspectIncremental`, and
`materializeIncremental` for callers managing generations directly. Its ordinary
`resumeWithEvidence` keeps terminal callback recording optional. Call
`resumeWithJournalEvidence` to compare the digest of the complete function callback
journal against an uninterrupted hosted control.

Run `support/hostedStatus SESSION_DIRECTORY` from a second shell to inspect a running or
interrupted session. The command reads checkpoint files directly and takes no project or
writer lock. Its JSON reports `lastObservedExecutedThrough`, `recoverableThrough`, and
`observedRedoUnits`. The recoverable count comes from the validated committed prefix.
An additional native delta can prove that the worker reached the next boundary before Java
committed the callback prefix. The last observed count is a lower bound while execution
can still be inside a work unit. A verified completion receipt reports exact final counts.
The decompiler monitor also shows the two counts immediately before and after a host commit.

## Reuse a saved program across function jobs

`DurableHostedFunction.openAnalysis` lets callers create one verified snapshot
per committed program revision and reuse it in multiple function jobs. The
caller owns the revision binding and serializes initial snapshot publication
for a shared root. Use separate job directories for separate functions or
worker configurations. Ghidra locks each job while advancing or inspecting its
verified completion. A completed job can decode its saved typed result against
the same Program revision.

## Build and verify the optional backend

Build the regular Ghidra distribution first. Build the hosted worker from this
same source tree with Emscripten 3.1.6 and Binaryen 129, then use a supported
Node.js 24 runtime.

```sh
GHIDRA_WASM_OPT=/path/to/wasm-opt bash support/native-decompiler/wasm/build.sh /path/to/new-worker
python3 support/native-decompiler/verify/verify-hosted.py \
  /path/to/ghidra /path/to/new-worker/decompile.wasm /path/to/new-test-output
```

The Linux verification builds its own ELF fixture, imports it through
`analyzeHeadless`, and compares stock native C and HighFunction output with the
Java hosted API before and after interruptions. It checks that the callback
journal agrees across runs and that a new JVM can reopen the completed result
without replacing the completion record.

For a downstream installation that already implements the compatible analysis
queue protocol, place the audited build's `decompile.wasm`, `checkpoint-abi.json`,
and this source tree's `wasm/runner.cjs` in the installation's
`support/hosted-worker` directory. That downstream distribution can advertise
`"durable_hosted_function_protocol": 1` in its existing
`support/checkpoint/capabilities.json`. The decompiler-only option uses the
explicit worker paths in the headless script and requires no queue protocol.
