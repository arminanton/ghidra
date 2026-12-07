#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -r "$out"' EXIT
em++ ${GHIDRA_WASM_SMOKE_DEFINES:-} -O1 -fwasm-exceptions --no-entry -sSTANDALONE_WASM=1 -sALLOW_MEMORY_GROWTH=1 \
  -sERROR_ON_UNDEFINED_SYMBOLS=0 \
  -sEXPORTED_FUNCTIONS='["_decompile_hosted","_decompiler_asyncify_area","_decompiler_asyncify_capacity","_decompiler_rule_attempts","_decompiler_removals","_decompiler_work_units","_decompiler_configure","_emscripten_stack_get_base","_emscripten_stack_get_end"]' \
  "$root/runtime-smoke.cc" -o "$out/uninstrumented.wasm"
"${GHIDRA_WASM_OPT:-wasm-opt}" --enable-exception-handling --asyncify \
  --pass-arg=asyncify-imports@env.decompiler_checkpoint \
  "$out/uninstrumented.wasm" -o "$out/smoke.wasm"
run=(node --no-warnings "$root/runner.cjs" --module "$out/smoke.wasm")
"${run[@]}" > "$out/control"
if [[ ${GHIDRA_WASM_SMOKE_DEFINES:-} == -DHOSTED_DELTA_SMOKE ]]; then
  python3 "$root/test-incremental.py" "$root/runner.cjs" "$out/smoke.wasm" "$out"
  exit
fi
cut() {
  local code=0
  "${run[@]}" "$@" || code=$?
  test "$code" = 75
}
cut --checkpoint "$out/first" --after-rules 2 > "$out/first-output"
cut --resume "$out/first" --checkpoint "$out/second" --after-rules 1 > "$out/second-output"
"${run[@]}" --resume "$out/second" > "$out/restored-output"
cat "$out"/{first-output,second-output,restored-output} > "$out/rejoined"
cmp "$out/control" "$out/rejoined"
test "$(wc -l < "$out/first-output")" = 2
test "$(wc -l < "$out/second-output")" = 1
test "$(wc -l < "$out/restored-output")" = 2
test "$(tail -1 "$out/restored-output")" = 'result 42'
cut --inside-early-removal true --checkpoint "$out/deep" --after-rules 2 > "$out/deep-output"
"${run[@]}" --resume "$out/deep" > "$out/deep-restored"
cat "$out/deep-output" "$out/deep-restored" | cmp "$out/control" -
test "$(wc -l < "$out/deep-output")" = 3
test "$(wc -l < "$out/deep-restored")" = 2
cut --after-work-units 1 --checkpoint "$out/pre-rule" --status-file "$out/pre-rule.json" > "$out/pre-rule-output"
"${run[@]}" --resume "$out/pre-rule" --status-file "$out/work-finished.json" > "$out/work-restored"
cat "$out/pre-rule-output" "$out/work-restored" | cmp "$out/control" -
node - "$out/pre-rule.json" "$out/work-finished.json" <<'JS'
const assert = require("node:assert/strict");
const [pause, done] = process.argv.slice(2).map(p => JSON.parse(require("node:fs").readFileSync(p)));
assert.equal(pause.state, "suspended");
assert.equal(pause.phase, "flow-instruction");
assert.equal(pause.ruleAttempts, 0);
assert.equal(pause.workUnits, 1);
assert.equal(done.state, "completed");
assert.equal(done.ruleAttempts, 4);
assert.equal(done.preservedWorkUnits, 1);
assert.equal(done.executedWorkUnits, 3);
JS
cp "$out/second" "$out/truncated"
truncate -s 104 "$out/truncated"
if "${run[@]}" --resume "$out/truncated"; then
  exit 1
fi
cut --checkpoint "$out/exists-test" --after-rules 2 > /dev/null
if "${run[@]}" --checkpoint "$out/exists-test" --after-rules 2; then
  exit 1
fi
cmp "$out/exists-test" "$out/first"
printf 'Fresh runtime checkpoint, repeat checkpoint, post-resume C++ EH, and negative cases passed\n'
