#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
  echo 'Usage: build.sh NEW_BUILD_DIRECTORY' >&2
  exit 2
fi
repo=$(cd "$(dirname "$0")/../../.." && pwd)
source="$repo/Ghidra/Features/Decompiler/src/decompile/cpp"
mkdir "$1"
build=$(cd "$1" && pwd)
cp "$source"/*.{cc,hh,h,y,l} "$source/Makefile" "$build/"
cd "$build"
# The source tree contains the checked-in parsers.
touch {grammar,xml,pcodeparse,ruleparse,slghparse}.cc
touch {ruleparse,slghparse}.hh
touch slghscan.cc
jobs=${GHIDRA_WASM_BUILD_JOBS:-4}
binaryen=${GHIDRA_WASM_OPT:-wasm-opt}
objects=$(make -s -f Makefile -f - print-objects <<'MAKE'
print-objects:
	@echo $(GHIDRA_OPT_OBJS)
MAKE
)
# Standalone WASI supplies stdio. Binaryen Asyncify records only the cooperative call chain.
make -j"$jobs" ARCH_TYPE= CXX='em++ -std=c++11' OPT_CXXFLAGS='-O1 -g1 -fwasm-exceptions' \
  ADDITIONAL_FLAGS='-DGHIDRA_HOSTED_WASM' $objects
em++ -O1 -g1 -fwasm-exceptions --no-entry -sSTANDALONE_WASM=1 -sALLOW_MEMORY_GROWTH=1 \
  -sMAXIMUM_MEMORY=536870912 -sERROR_ON_UNDEFINED_SYMBOLS=0 \
  -sEXPORTED_FUNCTIONS='["_decompile_hosted","_decompiler_asyncify_area","_decompiler_asyncify_capacity","_decompiler_rule_attempts","_decompiler_removals","_decompiler_work_units","_decompiler_configure","_emscripten_stack_get_base","_emscripten_stack_get_end"]' \
  -o "$build/decompile-uninstrumented.wasm" $objects
# Binaryen 108 cannot Asyncify a function with Wasm exception-handling instructions.
# Keep native C++ exceptions and perform this pass with Binaryen 129 or later.
"$binaryen" "$build/decompile-uninstrumented.wasm" -o "$build/decompile.wasm" \
  --enable-exception-handling --asyncify --pass-arg=asyncify-imports@env.decompiler_checkpoint
"$binaryen" "$build/decompile.wasm" --enable-exception-handling --print |
  python3 "$repo/support/native-decompiler/wasm/audit-linked.py" > "$build/checkpoint-abi.json"
