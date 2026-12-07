"""Fail closed when the linked reactor uses state the checkpoint does not preserve."""
from collections import defaultdict
import json
import re
import sys


def audit(lines):
    imports = set()
    segments = {"data":0, "elem":0}
    table = []
    memories = []
    tags = []
    globals_ = {}
    exports = {}
    reads = defaultdict(set)
    writers = defaultdict(set)
    function = None
    for line in lines:
        if line.startswith(" ("):
            kind = line.split(None, 2)[0].removeprefix("(")
            function = line.split()[1].rstrip(")") if kind == "func" else None
            if kind == "import":
                match = re.fullmatch(r' \(import "([^"]+)" "([^"]+)" \(func [^\n]+\)\)\s*', line)
                if not match:
                    raise ValueError("Only named host function imports are supported")
                imports.add(match.groups())
            elif kind == "global":
                match = re.fullmatch(r' \(global (\$[^ ]+) \(mut i32\) \(i32.const (\d+)\)\)\s*', line)
                if not match:
                    raise ValueError("Unexpected linked global definition")
                globals_[match[1]] = int(match[2])
            elif kind in segments:
                # Passive/declarative segment availability is mutable outside linear memory.
                if not re.match(r"^ \(\w+ \$\S+ \(i32\.const \d+\)", line):
                    raise ValueError("Only statically initialized active segments are supported")
                segments[kind] += 1
            elif kind == "memory":
                memories.append(line.strip())
            elif kind == "table":
                table.append(line.strip())
            elif kind == "tag":
                tags.append(line.strip())
            elif kind == "start":
                raise ValueError("Reactor must have explicit initialization")
            elif kind == "export":
                match = re.fullmatch(r' \(export "([^"]+)" \(func (\$[^)]+)\)\)\s*', line)
                if match:
                    exports[match[1]] = match[2]
        elif function is not None:
            instruction = line.lstrip()
            if instruction.startswith(("(data.drop ", "(elem.drop ", "(memory.init ", "(table.init ")):
                raise ValueError("Segment state can change at runtime")
            if instruction.startswith("(table.") and not instruction.startswith(("(table.get", "(table.size")):
                raise ValueError("Function table can change at runtime")
            match = re.match(r'\(global\.(get|set) (\$[^\s)]+)', instruction)
            if match and match[1] == "get":
                reads[function].add(match[2])
            elif match:
                writers[match[2]].add(function)

    wasi = "wasi_snapshot_preview1"
    allowed = {("env", "decompiler_checkpoint"), ("env", "emscripten_notify_memory_growth")}
    allowed.update((wasi, name) for name in (
        "proc_exit", "fd_seek", "fd_write", "fd_read", "fd_close",
        "environ_sizes_get", "environ_get"))
    if imports != allowed:
        raise ValueError(f"Unsupported host import set: {imports ^ allowed}")
    if len(table) != 1 or not re.fullmatch(r'\(table \$\S+ (\d+) \1 funcref\)', table[0]):
        raise ValueError("Expected one fixed-size function table")
    if len(memories) != 1 or not re.fullmatch(r'\(memory \$\S+ 256 8192\)', memories[0]):
        raise ValueError("Expected one isolated 16 MiB to 512 MiB linear memory")
    if len(tags) != 1:
        raise ValueError("Expected a single native C++ exception tag")

    def global_read(export):
        values = reads[exports[export]]
        if len(values) != 1:
            raise ValueError(f"Unexpected reads in {export}")
        return next(iter(values))

    stack = global_read("stackSave")
    base = global_read("emscripten_stack_get_base")
    end = global_read("emscripten_stack_get_end")
    phase = global_read("asyncify_get_state")
    data = set(globals_) - {stack, base, end, phase}
    if len(globals_) != 5 or len(data) != 1 or not globals_[stack] or any(globals_[g] for g in globals_ if g != stack):
        raise ValueError("Expected a stack pointer, two limits, and two Asyncify globals")
    data = next(iter(data))
    enter = {exports["asyncify_start_unwind"], exports["asyncify_start_rewind"]}
    leave = {exports["asyncify_stop_unwind"], exports["asyncify_stop_rewind"]}
    if writers[data] != enter or writers[phase] != enter | leave:
        raise ValueError("Unexpected mutation of Asyncify control state")
    if (writers[base] != writers[end] or len(writers[base]) != 1 or stack not in writers or
            exports["stackRestore"] not in writers[stack]):
        raise ValueError("Unexpected data stack lifecycle")

    return {
        "memory": memories[0],
        "activeSegments": segments,
        "immutableFunctionTable": table[0],
        "exceptionTag": tags[0],
        "imports": sorted(imports),
        "mutableGlobals": {
            "savedDataStackPointer": stack,
            "reinitializedStackLimits": [base, end],
            "reconstructedAsyncifyState": [phase, data],
        },
    }


if __name__ == "__main__":
    print(json.dumps(audit(sys.stdin), indent=2))
