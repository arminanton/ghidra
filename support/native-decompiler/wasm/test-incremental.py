"""Process-loss regression for the worker's incremental image and ACK protocol."""

import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys


def exact(stream, length):
    data = stream.read(length)
    if len(data) != length:
        raise EOFError("Unexpected end of incremental worker output")
    return data


def verify_first_attempt(native, live, scratch):
    case = scratch / "first-attempt"
    case.mkdir()
    deltas = case / "deltas"
    deltas.mkdir()
    checkpoint = case / "full"
    worker_out = case / "worker.log"
    with worker_out.open("wb") as log, subprocess.Popen(
            [*live, "--checkpoint", checkpoint, "--after-work-units", "3", "--delta-dir", deltas],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log) as worker:
        try:
            signal.alarm(30)
            for unit in range(1, 4):
                if unit > 1:
                    assert worker.stdout.readline().startswith(f"attempt {unit-1}:".encode())
                assert worker.stdout.readline().startswith(f"unit {unit}:".encode())
                marker = exact(worker.stdout, 20)
                assert marker[:4] == bytes((0, 0, 1, 20))
                assert struct.unpack(">4I", marker[4:])[:2] == (unit, unit - 1)
                assert not checkpoint.exists()
                worker.stdin.write(b"A")
                worker.stdin.flush()
            assert worker.wait(timeout=5) == 75
        finally:
            signal.alarm(0)
            if worker.poll() is None:
                worker.kill()
    reconstructed = case / "materialized"
    subprocess.run([*native, "--delta-dir", deltas, "--materialize-work", "3",
                    "--materialize-destination", reconstructed], capture_output=True, timeout=30,
                   check=True)
    assert reconstructed.read_bytes() == checkpoint.read_bytes()


def run(runner, module, scratch):
    native = ["node", "--no-warnings", runner]
    live = [*native, "--module", module]
    verify_first_attempt(native, live, scratch)
    control = subprocess.check_output(live, timeout=30)
    base = scratch / "base"
    first = subprocess.run([*live, "--checkpoint", base, "--after-work-units", "1"],
                           capture_output=True, timeout=30)
    assert first.returncode == 75, first.stderr
    timings = {}
    for cut in (129, 130):
        # The parent commits through the preceding work unit and then dies before acknowledging
        # the pending unit. The latter's native file alone is insufficient to resume a hosted job.
        committed = cut - 1
        case = scratch / f"cut-{cut}"
        case.mkdir()
        deltas = case / "deltas"
        deltas.mkdir()
        (deltas / "base.sha256").write_text("a" * 64)
        (deltas / "callback-suffix").touch()
        output = bytearray(first.stdout)
        worker_out = case / "worker.log"
        with worker_out.open("wb") as log, subprocess.Popen(
                [*live, "--resume", base, "--checkpoint", case / "never-full",
                 "--after-work-units", "130", "--delta-dir", deltas],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log) as worker:
            try:
                signal.alarm(90)
                for unit in range(2, cut + 1):
                    # The fixture emits the preceding rule suffix, then hits the next work gate.
                    line = worker.stdout.readline()
                    assert line.startswith(f"attempt {unit - 1}:".encode()), line
                    output.extend(line)
                    increment = worker.stdout.readline()
                    assert increment.startswith(f"unit {unit}:".encode()), increment
                    output.extend(increment)
                    marker = exact(worker.stdout, 20)
                    assert marker[:4] == bytes((0, 0, 1, 20)), marker
                    work, rules, _, phase = struct.unpack(">4I", marker[4:])
                    assert (work, rules, phase) == (unit, unit - 1, 1)
                    assert (deltas / f"delta-{unit}.bin").is_file()
                    if unit > committed:
                        break
                    receipt = case / "committed"
                    with receipt.open("w") as fp:
                        fp.write(str(unit))
                        fp.flush()
                        os.fsync(fp.fileno())
                    worker.stdin.write(b"A")
                    worker.stdin.flush()
                worker.kill()
                assert worker.wait(timeout=5) == -signal.SIGKILL
            finally:
                signal.alarm(0)
                if worker.poll() is None:
                    worker.kill()

        assert not (case / "never-full").exists()
        assert int((case / "committed").read_text()) == committed
        materialized = case / "resume"
        rebuilt = json.loads(subprocess.check_output(
            [*native, "--materialize-base", base, "--delta-dir", deltas,
             "--materialize-work", str(committed), "--materialize-destination", materialized],
            timeout=30))
        assert rebuilt["workUnits"] == committed and rebuilt["ruleAttempts"] == committed - 1
        status = case / "result.json"
        suffix = subprocess.check_output([*live, "--resume", materialized, "--status-file", status],
                                         timeout=30)
        suffix_lines = suffix.splitlines()
        assert suffix_lines[0].startswith(f"attempt {committed}:".encode())
        assert suffix_lines[1].startswith(f"unit {committed + 1}:".encode())
        # Unit output is written on execution, before the checkpoint.
        # The corresponding rule output happens after rewinding that checkpoint.
        prefix = b"".join(output.splitlines(keepends=True)[:2 * committed - 1])
        assert prefix + suffix == control
        progress = json.loads(status.read_text())
        assert progress["preservedWorkUnits"] == committed
        assert progress["executedWorkUnits"] == 132 - committed
        assert (deltas / "delta-64.bin").stat().st_size > (deltas / "delta-65.bin").stat().st_size
        if cut == 130:
            record = deltas / "delta-129.bin"
            with record.open("r+b") as f:
                f.seek(-1, os.SEEK_END)
                value = f.read(1)
                f.seek(-1, os.SEEK_END)
                f.write(bytes([value[0] ^ 1]))
            bad = subprocess.run([*native, "--materialize-base", base, "--delta-dir", deltas,
                                  "--materialize-work", "129", "--materialize-destination", case / "bad"],
                                 capture_output=True, timeout=30)
            assert bad.returncode == 1 and not (case / "bad").exists(), bad.stderr
        timings[str(cut)] = {
            "durableWork": committed, "preservedWorkOnRestore": progress["preservedWorkUnits"],
            "executedWorkOnRestore": progress["executedWorkUnits"],
            "deltaBytes": sum(p.stat().st_size for p in deltas.iterdir()),
            "nativeMemoryBytes": materialized.stat().st_size,
        }
    print(json.dumps(timings, indent=2))


def expired(_signum, _frame):
    raise TimeoutError("Incremental worker did not reach its next checkpoint")


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, expired)
    run(*map(Path, sys.argv[1:]))
