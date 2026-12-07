"""Build an owned ELF fixture and verify hosted decompilation through fresh headless JVMs."""

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time


def read_json(path):
    return json.loads(path.read_bytes())


def expect_outputs(reference, actual):
    for name in ("output.c", "HighFunction.json"):
        if (reference / name).read_bytes() != (actual / name).read_bytes():
            raise AssertionError(f"Unexpected difference in {actual.name}/{name}")


def run(args):
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    project = output / "project"
    project.mkdir()
    source = output / "witness.c"
    source.write_text(
        "__attribute__((noinline)) int leaf(int x) { return x * 5 + 3; }\n"
        "__attribute__((noinline)) int witness(int x) { return leaf(x) ^ 7; }\n"
        "int main(int argc, char **argv) { return witness(argc); }\n"
    )
    executable = output / "witness"
    subprocess.run(
        ["cc", "-g", "-O0", "-fno-pie", "-no-pie", "-o", executable, source],
        check=True,
    )
    symbols = subprocess.check_output(["nm", executable], text=True).splitlines()
    entry, = (
        "ram:" + row.split()[0]
        for row in symbols
        if row.split() and row.split()[-1] == "witness"
    )
    support = args.ghidra.resolve() / "support"
    headless = support / "analyzeHeadless"
    launcher = [headless, project, "stock"]
    script_directory = Path(__file__).resolve().parent
    node = shutil.which("node")
    if node is None:
        raise RuntimeError("Node.js is required")
    worker_module = args.wasm.resolve()
    worker = script_directory.parent / "wasm" / "runner.cjs"

    def command(mode, label, analysis=None, runner=None):
        common = [
            "-scriptPath", script_directory, "-postScript", "VerifyHostedFunction.java",
            mode, entry, output / label,
        ]
        if analysis is not None:
            common.extend((analysis, node, runner, worker_module))
        return [*launcher, "-process", executable.name, "-noanalysis", "-readOnly", *common]

    def invoke(label, cmd):
        with (output / f"{label}.log").open("wb") as log:
            subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=360)

    invoke("analysis", [*launcher, "-import", executable])
    invoke("direct", command("direct", "direct"))
    control = output / "control-analysis"
    invoke("control", command("hosted", "control", control, worker))
    expect_outputs(output / "direct", output / "control")
    control_receipt = read_json(control / "job" / "completed.json")

    captures = {}
    for label, saved in (("before", 128), ("after", 129)):
        analysis = output / f"{label}-analysis"
        marker = output / f"{label}-kill-now"
        armed = output / f"{label}-arm"
        armed.touch(exist_ok=False)
        instrumented = output / f"{label}-runner.cjs"
        code = worker.read_text()
        injection = f"""
    if (work === 129 && fs.existsSync({json.dumps(str(armed))})) {{
      fs.writeFileSync({json.dumps(str(marker))}, String(process.pid));
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 120000);
    }}
"""
        instruction = (
            "    fs.writeFileSync(1, notice);"
            if label == "before"
            else "    this.previous = digest;"
        )
        if code.count(instruction) != 1:
            raise RuntimeError("Cannot locate the controlled interruption point")
        instrumented.write_text(code.replace(instruction, injection + instruction))

        shutil.copy2(project / "stock.gpr", project / f"{label}-run.gpr")
        shutil.copytree(project / "stock.rep", project / f"{label}-run.rep")
        interrupted = command("hosted", f"{label}-interrupted", analysis, instrumented)
        interrupted[2] = f"{label}-run"
        with (output / f"{label}-interrupt.log").open("wb") as log, subprocess.Popen(
            interrupted,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        ) as process:
            deadline = time.monotonic() + 120
            try:
                while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.04)
                if not marker.exists() or process.poll() is not None:
                    raise RuntimeError(f"Worker did not reach {label} acknowledgement")
                os.killpg(process.pid, signal.SIGKILL)
                assert process.wait(timeout=20) == -signal.SIGKILL
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)

        armed.unlink()
        job = analysis / "job"
        with (output / f"{label}-status.json").open("wb") as status_output:
            subprocess.run([support / "hostedStatus", job], stdout=status_output, check=True)
        receipt = read_json(output / f"{label}-status.json")
        assert receipt["lastObservedExecutedThrough"] == 129, receipt
        assert receipt["recoverableThrough"] == saved, receipt
        assert receipt["observedRedoUnits"] == 129 - saved, receipt
        # A killed JVM can leave its project lock behind. Reopen an identical project
        # tree under another name while retaining the original hosted job path.
        shutil.copy2(project / "stock.gpr", project / f"{label}-resume.gpr")
        shutil.copytree(project / "stock.rep", project / f"{label}-resume.rep")
        resumed = command("hosted", f"{label}-resumed", analysis, instrumented)
        resumed[2] = f"{label}-resume"
        invoke(f"{label}-resume", resumed)
        expect_outputs(output / "direct", output / f"{label}-resumed")
        completed = read_json(job / "completed.json")
        assert completed["progress"]["preservedWorkUnits"] == saved, completed
        assert completed["callbacksSha256"] == control_receipt["callbacksSha256"], completed
        before = (job / "completed.json").stat().st_mtime_ns
        resumed[resumed.index(output / f"{label}-resumed")] = output / f"{label}-reopened"
        invoke(f"{label}-reopen", resumed)
        expect_outputs(output / "direct", output / f"{label}-reopened")
        assert (job / "completed.json").stat().st_mtime_ns == before
        captures[label] = {
            "status": receipt,
            "preserved": completed["progress"]["preservedWorkUnits"],
            "executed": completed["progress"]["executedWorkUnits"],
            "outputsMatched": True,
            "callbackJournalMatched": True,
            "verifiedCompletionReused": True,
        }
    print(json.dumps(captures, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ghidra", "wasm", "output"):
        parser.add_argument(name, type=Path)
    run(parser.parse_args())
