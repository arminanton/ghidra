# Ghidra contributions

## Review in official Ghidra

Status checked December 7, 2026. These seven pull requests target `NationalSecurityAgency/ghidra:master`. Open **Files changed** on the upstream PR to review the proposed source. Its description gives the evidence and the outstanding decision. GitHub’s Draft flag describes the submission stage; the technical recommendation describes the reviewed diff.

| Upstream PR | Contribution | GitHub stage | Technical recommendation |
|---|---|---|---|
| [#10416](https://github.com/NationalSecurityAgency/ghidra/pull/10416) | Add committed database snapshots that preserve source undo and redo history | Open for review | Author reviewed; upstream review requested |
| [#10414](https://github.com/NationalSecurityAgency/ghidra/pull/10414) | Preserve end-of-stream when reading XML load-image bytes | Open for review | Author reviewed; upstream review requested |
| [#10415](https://github.com/NationalSecurityAgency/ghidra/pull/10415) | Avoid repeated operand walks in Objective-C message analysis | Open for review | Author reviewed; upstream review requested |
| [#10394](https://github.com/NationalSecurityAgency/ghidra/pull/10394) | Avoid merging the address set for flow repair when Call Fixup repairs no calls | Open for review | Ready for author review |
| [#10395](https://github.com/NationalSecurityAgency/ghidra/pull/10395) | Keep the first method argument for Objective-C selector stubs | Open for review | Ready for author review |
| [#10393](https://github.com/NationalSecurityAgency/ghidra/pull/10393) | Report headless import and analyzer progress | Open for review | Further evidence or a scope decision |
| [#10396](https://github.com/NationalSecurityAgency/ghidra/pull/10396) | Resolve native ARM64 Objective-C selector stubs from Mach-O bindings | Open for review | Further evidence or a scope decision |

## Optional follow-up work

Use these comparisons to inspect a single change without the prerequisite code obscuring its diff. Each link pins both commits, so it identifies the reviewed revision independently of later branch changes. The comparisons do not require approvals or merges in this fork. If a change is proposed upstream, its upstream PR is the place for the submission decision.

| Proposed change | Compare only this change | Prerequisite |
|---|---|---|
| Preserve headless analysis checkpoints and resume pending work | [Diff](https://github.com/arminanton/ghidra/compare/9daea5082cf168920678eea11c0b4da18c2254bc...c02790b57094249a23285fa6eefd11450fd0ad35) | [Report headless import and analyzer progress](https://github.com/NationalSecurityAgency/ghidra/pull/10393) |
| Restore private checkpoint state from participating analyzers | [Diff](https://github.com/arminanton/ghidra/compare/c02790b57094249a23285fa6eefd11450fd0ad35...c681a0353fd1787cfed8b8c1edf1eac5520fa387) | [Preserve headless analysis checkpoints and resume pending work](https://github.com/arminanton/ghidra/compare/9daea5082cf168920678eea11c0b4da18c2254bc...c02790b57094249a23285fa6eefd11450fd0ad35) |
| Restore Objective-C metadata analyzer checkpoint state | [Diff](https://github.com/arminanton/ghidra/compare/c681a0353fd1787cfed8b8c1edf1eac5520fa387...9325dd88bad2cd005543eb9f1d87ec801058c3ce) | [Restore private checkpoint state from participating analyzers](https://github.com/arminanton/ghidra/compare/c02790b57094249a23285fa6eefd11450fd0ad35...c681a0353fd1787cfed8b8c1edf1eac5520fa387) |
| Restore Swift metadata analyzer checkpoint state | [Diff](https://github.com/arminanton/ghidra/compare/9325dd88bad2cd005543eb9f1d87ec801058c3ce...8b0000e5d69fa0d18ba45548e901b841dd31b72f) | [Restore Objective-C metadata analyzer checkpoint state](https://github.com/arminanton/ghidra/compare/c681a0353fd1787cfed8b8c1edf1eac5520fa387...9325dd88bad2cd005543eb9f1d87ec801058c3ce) |
| Report progress from scheduled background analysis commands | [Diff](https://github.com/arminanton/ghidra/compare/8b0000e5d69fa0d18ba45548e901b841dd31b72f...8c44507f0f7e19215577fa05da041c7785ec6997) | [Restore Swift metadata analyzer checkpoint state](https://github.com/arminanton/ghidra/compare/9325dd88bad2cd005543eb9f1d87ec801058c3ce...8b0000e5d69fa0d18ba45548e901b841dd31b72f) |
| Estimate headless analysis time from observed progress | [Diff](https://github.com/arminanton/ghidra/compare/8c44507f0f7e19215577fa05da041c7785ec6997...0b1ce232afba08a0c1cbd1cf18a0868584298575) | [Report progress from scheduled background analysis commands](https://github.com/arminanton/ghidra/compare/8b0000e5d69fa0d18ba45548e901b841dd31b72f...8c44507f0f7e19215577fa05da041c7785ec6997) |
| Expose analysis workload and preserve yielded callbacks | [Diff](https://github.com/arminanton/ghidra/compare/0b1ce232afba08a0c1cbd1cf18a0868584298575...3b1fdd2e007857d15f1068d6380a72ee039a44c3) | [Estimate headless analysis time from observed progress](https://github.com/arminanton/ghidra/compare/8c44507f0f7e19215577fa05da041c7785ec6997...0b1ce232afba08a0c1cbd1cf18a0868584298575) |
| Expose live analysis status and verified queue recovery in analyzeHeadless | [Diff](https://github.com/arminanton/ghidra/compare/3b1fdd2e007857d15f1068d6380a72ee039a44c3...5f6c0cf520e4765dd7f6c727422745fc33807bea) | [Expose analysis workload and preserve yielded callbacks](https://github.com/arminanton/ghidra/compare/0b1ce232afba08a0c1cbd1cf18a0868584298575...3b1fdd2e007857d15f1068d6380a72ee039a44c3) |
| Show the active program’s analysis status in CodeBrowser | [Diff](https://github.com/arminanton/ghidra/compare/3b1fdd2e007857d15f1068d6380a72ee039a44c3...5f3523a60517fc502845ee786ba2f4dbcc205628) | [Expose analysis workload and preserve yielded callbacks](https://github.com/arminanton/ghidra/compare/0b1ce232afba08a0c1cbd1cf18a0868584298575...3b1fdd2e007857d15f1068d6380a72ee039a44c3) |
| Resume Objective-C message analysis at drained function batches | [Diff](https://github.com/arminanton/ghidra/compare/3b1fdd2e007857d15f1068d6380a72ee039a44c3...83044363d43277f60c4aa0d2229c7d3f8844e296) | [Expose analysis workload and preserve yielded callbacks](https://github.com/arminanton/ghidra/compare/0b1ce232afba08a0c1cbd1cf18a0868584298575...3b1fdd2e007857d15f1068d6380a72ee039a44c3) |
| Stabilize stack-symbol allocation during checkpointed analysis | [Diff](https://github.com/arminanton/ghidra/compare/3b1fdd2e007857d15f1068d6380a72ee039a44c3...f742356134f90c53408aec4b4cb58ad3584244dc) | [Expose analysis workload and preserve yielded callbacks](https://github.com/arminanton/ghidra/compare/0b1ce232afba08a0c1cbd1cf18a0868584298575...3b1fdd2e007857d15f1068d6380a72ee039a44c3) |
| Prototype recoverable work boundaries for a hosted decompiler worker | [Diff](https://github.com/arminanton/ghidra/compare/2cd632d165458b778557647ad81bd0b3ac93b68e...c50a5729bc413194fc18c2f7902e09d023a5b6e9) | Ghidra master |
| Connect durable hosted decompilation to the Ghidra Java API | [Diff](https://github.com/arminanton/ghidra/compare/c50a5729bc413194fc18c2f7902e09d023a5b6e9...e944ab8fd42269982bc54810e81bced8dab9d3a3) | [Prototype recoverable work boundaries for a hosted decompiler worker](https://github.com/arminanton/ghidra/compare/2cd632d165458b778557647ad81bd0b3ac93b68e...c50a5729bc413194fc18c2f7902e09d023a5b6e9) |

The four changes following the scheduler update (headless status, CodeBrowser, Objective-C message batches and Stack ordering) can be inspected independently of each other. The hosted worker has a separate experimental base. Its committed-database snapshot primitive is also available as a standalone [upstream proposal](https://github.com/NationalSecurityAgency/ghidra/pull/10416).

## Review notes

The evidence identifies three reproduced issues in the follow-up work: cancellation can admit an incomplete queue boundary, a completed job can return old C after an option change, and fresh-import status publication can replace a conflicting destination. A fourth concern follows from source inspection: sufficiently large Objective-C caches can repeatedly defer a checkpoint. These findings are reasons to repair the affected proposals before promoting them upstream.

When a prerequisite lands upstream, compare the follow-up with the new upstream base and rerun the relevant controls.
