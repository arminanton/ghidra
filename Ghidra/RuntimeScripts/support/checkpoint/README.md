# Checkpointed headless Ghidra analysis

Use one private workspace per standalone executable. The launcher stages the input as `target.bin` and checks its SHA-256. Keep sources that require neighboring libraries or debug files in their normal loader workflow until their loading profile is supported. Run from an assembled Ghidra distribution on Linux or macOS with Python 3.8+ and a JDK supported by Ghidra. The launcher discovers the surrounding installation. With a launcher outside the distribution, pass `--ghidra-install /path/to/ghidra` or set `GHIDRA_INSTALL_DIR`.

```sh
support/checkpoint/ghidra-checkpoint /path/to/executable ~/ghidra-jobs/example --on-error continue
support/checkpoint/ghidra-checkpoint --status ~/ghidra-jobs/example
```

The workspace contains an imported project, an analyzed project after successful analysis, one C output per enumerated function, per-attempt logs, analyzer input journals and recovery generations. The launcher takes an exclusive job lock. Use an ordinary local filesystem supporting atomic rename. Keep the job's project databases and function output directories under launcher ownership.

## Recovery commands

| Interruption or failure | Recovery |
|---|---|
| Import is interrupted | Repeat the original command. Import restarts from the staged executable. |
| Auto-analysis is interrupted and a queue checkpoint exists | Add `--resume-queue` to restore the newest verified packed database and its recorded queue into a separate recovery project. The log identifies the checkpoint used. |
| A continued analysis saves a project with analyzer exceptions | Add `--repair-analysis` after correcting the analyzer. This copies the most recent incomplete project, replays the recorded failed and deferred analyzer inputs in order and drains newly scheduled analysis. The command writes a separate range-repair candidate. |
| Analysis needs a fresh pass with corrected settings or code | Repeat the original command. The saved import is reused. A successful main analysis advances to decompilation. |
| Decompilation fails, is interrupted or times out | Repeat the original command on the same workspace. Previously published function outputs are skipped. Missing functions run against the saved analyzed project. |

When a queue recovery saves a project and reports errors, `--on-error continue` exports available functions under that candidate's `provisional-decompilation` directory. The recovery attempt reports failure and leaves the saved candidate available for inspection.

If a recovered or range-replayed project finished its analysis and its later function export was interrupted, use `--resume-export /absolute/path/to/candidate` with the same input and workspace.

Use `--on-error stop` to stop on a detected analyzer exception or failed decompilation. This is the default. With `--on-error continue`, the scheduler continues through caught analyzer exceptions. If Ghidra saves the resulting project, the launcher retains it under `incomplete-analysis-*` and exports available functions under `provisional-analysis-*`. The main job reports failure. Decompilation records each function error and continues through the inventory. A JVM exit with a recorded active function allows a new worker to skip the interrupted unit for that pass. A subsequent invocation retries it. Infrastructure failures without an identifiable active unit terminate the attempt.

`--function-timeout N` passes a caller-selected deadline in seconds to each native decompilation. The default of zero waits indefinitely. This deadline covers a decompiler request. It cannot terminate a deadlock elsewhere in the JVM. Terminate the affected worker before resuming the job.

## Checkpoint contents and limits

At an eligible outermost scheduler boundary, the headless worker closes its owned transaction, writes a packed database, and checks that a second serialization of the pending queue matches the first. The queue includes dispatch order, analyzer class/type/name, priority, added and removed address sets, protected addresses, and the previous returned-callback counts. The worker publishes the database, queue and SHA-256 digests together by directory rename. Recovery tries an older generation if the newest pair fails integrity verification. Each analysis attempt retains its two latest published generations. Abandoned staging directories after a process or host crash are excluded from recovery selection.

The default minimum interval is 300 seconds after a successful publication. Use `--checkpoint-seconds N` to change it. The first eligible boundary can publish immediately. A save requires an ordinary analyzer queue, an outer transaction and no outstanding registered analysis listener or suspended task. A long-running callback can extend the interval. Checkpoint packing and hashing use time and disk space proportional to the database size.

An analyzer can implement `ghidra.app.services.AnalyzerCheckpointState` to persist program-specific state used by later callbacks. Capture returns deterministic bytes, an empty array for an empty state, or null to defer publication. The payload limit is 1 MiB per analyzer. Restore requires the same analyzer class, type, display name and analyzer-owned schema version. State is captured for participating analyzers with no queued callback, since later work can enqueue them. The log reports participants and analyzers without a recovery contract. Queue version 3 can be restored when no installed analyzer requires private state. Participant `restoreCheckpointState` hooks run sequentially; if a later participant throws during restore, callers must discard the partially restored `Program` and `AutoAnalysisManager` and retry into a fresh destination program from the verified snapshot.

A restored queue resumes at a callback boundary. An in-flight callback starts again from its recorded input. Loader-internal cursors, native decompiler instruction pointers, arbitrary worker closures, undeclared analyzer-private fields and external plugin state do not have a general restoration contract. Use an isolated recovery result for these reasons. An analyzer that partially mutated the database before throwing may also require dependent work outside its failed input range. Range repair runs ordinary follow-up notifications and regenerates candidate pseudocode. The original incomplete project and primary results remain available for comparison. A successful replay establishes that the selected callbacks returned successfully on that candidate.

## Reading progress and failure evidence

The scheduler reports tasks that returned true, tasks that returned false, exceptions, active suspended tasks and the pending queue size. Its percentage uses the work currently known to the scheduler. Discovery can increase the denominator. Import and analyzer heartbeats show a phase ETA when their monitor supplies a meaningful count. Decompilation reports completed functions, failures, untouched units and a rate-based pass estimate. A large individual function can dominate the remaining time.

Each compressed JSON work record names the program, scheduler, operation and exact submitted address ranges. The filename records whether the callback is active, returned true, returned false, was cancelled, threw, or was deferred. The input set can contain many addresses even when only one operation caused the exception. A returned false is tracked distinctly; stock Function ID can return false when no applicable library exists. Internal errors that a plugin suppresses require plugin-specific instrumentation.

The decompiler retains historical failures in `failure-history` after repair. Its active-function record and current error files identify entry points and function body ranges. Attempt logs record the selected policies and hashes of core jars, native decompilers and the decompilation script. The final function-pass completion marker is published after the worker exits and its log and receipt are checked.

## Build and integration

Build the Ghidra distribution using the [Developer Guide](https://github.com/NationalSecurityAgency/ghidra/blob/master/DevGuide.md). The
checkpoint launcher, Java bridge scripts and capability marker are distributed in
`support/checkpoint`. The launcher uses Python's standard library, POSIX file locking, and
atomic renames within the job filesystem.

Integrations that invoke `analyzeHeadless` directly can check
`support/checkpoint/capabilities.json` for `queue_checkpoint_protocol` version 1. Invoke a
single saved project file with `-process`. Enable
`-Dghidra.analysis.checkpoint=true` and set `GHIDRA_CHECKPOINT_SNAPSHOTS` and
`GHIDRA_CHECKPOINT_JOURNAL` to private, per-attempt directories. To resume, verify the SHA-256
checksums in the selected generation, import the packed program without running analysis,
and set `GHIDRA_CHECKPOINT_RESTORE` to the paired `queue.gz` while processing the program in
the new project. Set `-Dghidra.analysis.trace=true` to receive progress in the Ghidra log.
The queue schema is an internal detail. Bind each recovery attempt to a compatible Ghidra
build and analyzer configuration.
The launcher stores `build` artifact SHA-256 digests and launcher `profile` settings
(`on_error`, caller `JAVA_TOOL_OPTIONS`) in `identity.json` and rejects workspace reuse
across mismatched installations or profiles before invoking `analyzeHeadless`. Any cancelled
or throwing analyzer callback marks that `AutoAnalysisManager` ineligible for subsequent
queue-checkpoint publication so prior verified generations are never superseded.

Run a complete analysis on a representative binary and capture the function inventory.
Interrupt the same input after an analysis generation is published, restore that generation,
and compare the recovered inventory with the uninterrupted result.
