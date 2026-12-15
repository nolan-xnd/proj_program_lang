"""Run the real demo, validate its results and record an asciicast + text log."""
import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def check_campaign(folder, *, fixed):
    stats = json.loads((folder / "stats.json").read_text())
    cases = sorted((folder / "findings").glob("*/input.bin"))
    if (stats["interrupted"] or stats["runs"] != 200 or stats["seed"] != 42
            or stats["coverage_slots"] <= 0 or stats["suppressed"] != 0
            or stats["findings"] != len(cases) or bool(cases) == fixed):
        raise RuntimeError(f"unexpected campaign result in {folder}: {stats}")
    for case in cases:
        meta = json.loads((case.parent / "metadata.json").read_text())
        if meta["flags"] != 56 or meta["size"] != case.stat().st_size:
            raise RuntimeError(f"unexpected divergence in {case}")
    return cases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, default=ROOT / "demo-output")
    args = parser.parse_args()
    os.chdir(ROOT)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    if out.is_relative_to(ROOT):
        out = out.relative_to(ROOT)
    start = time.monotonic()
    with (out / "demo.cast").open("w") as cast, (out / "transcript.txt").open("w") as log:
        cast.write(json.dumps({"version": 2, "width": 120, "height": 32,
                               "timestamp": int(time.time()), "title": "dfuzz: real build, tests and differential findings"}) + "\n")

        def emit(text):
            print(text, end="", flush=True)
            log.write(text)
            log.flush()
            cast.write(json.dumps([round(time.monotonic() - start, 3), "o", text.replace("\n", "\r\n")]) + "\n")
            cast.flush()

        def run(argv, expected=0, title="", flags=None):
            emit("\n" + title + "\n$ " + shlex.join(map(str, argv)) + "\n")
            with subprocess.Popen(list(map(str, argv)), cwd=ROOT, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, bufsize=1) as proc:
                observed = None
                for line in proc.stdout:
                    emit(line)
                    if line.startswith("finding_flags="):
                        observed = int(line.split()[0].split("=")[1])
                code = proc.wait()
            emit(f"[exit {code}]\n")
            if code != expected:
                raise RuntimeError(f"expected exit {expected}, got {code}")
            if flags is not None and observed != flags:
                raise RuntimeError(f"expected flags {flags}, got {observed}")

        emit("DFUZZ - coverage-guided differential fuzzing\n")
        run(["make", "--no-print-directory", "all", "build/fixture"], title="1. Build the C11 engine and instrumented targets")
        run(["make", "--no-print-directory", "test"], title="2. Run mutation and integration tests")
        targets = ["--left", "./build/base64_ref", "--right", "./build/base64_buggy"]
        run(["./build/dfuzz", "fuzz", *targets, "--seeds", "corpus", "--out", out / "buggy",
             "--runs", "200", "--seed", "42", "--timeout", "500"],
            title="3. Mutate ordinary seeds and discover a semantic divergence")
        cases = check_campaign(out / "buggy", fixed=False)
        finding = cases[0]
        emit(f"First discovered input: {finding.read_bytes()!r}\n")
        emit((finding.parent / "metadata.json").read_text())
        run(["./build/dfuzz", "replay", *targets, "--input", finding], expected=1,
            flags=56, title="4. Reproduce the discovered mismatch (exit 1 means a finding)")
        expanded = out / "expanded.bin"
        expanded.write_bytes(b"AAAA" + finding.read_bytes())
        emit("Prepending one valid block to the found input demonstrates deletion minimization.\n")
        run(["./build/dfuzz", "minimize", *targets, "--input", expanded, "--out", out / "min.bin"],
            title="5. Remove irrelevant bytes while preserving the finding class")
        if (out / "min.bin").stat().st_size >= expanded.stat().st_size:
            raise RuntimeError("minimization did not shorten the input")
        run(["./build/dfuzz", "replay", *targets, "--input", out / "min.bin"], expected=1,
            flags=56, title="6. Verify that the minimized reproducer still fails")
        run(["./build/dfuzz", "fuzz", "--left", "./build/base64_ref", "--right", "./build/base64_fixed",
             "--seeds", "corpus", "--out", out / "fixed", "--runs", "200", "--seed", "42", "--timeout", "500"],
            title="7. Repeat against the fixed implementation")
        check_campaign(out / "fixed", fixed=True)
        run(["./build/dfuzz", "replay", "--left", "./build/base64_ref", "--right",
             "./build/base64_fixed", "--input", out / "min.bin"], flags=0,
            title="Check the same minimized input against the fixed implementation")
        fault = out / "fault.bin"
        fault.write_bytes(b"A")
        run(["./build/dfuzz", "replay", "--left", "./build/fixture", "--right", "/bin/true", "--input", fault],
            expected=1, flags=10, title="8. Detect an intentional abort in a separate test fixture")
        fault.write_bytes(b"T")
        run(["./build/dfuzz", "replay", "--left", "./build/fixture", "--right", "/bin/true", "--input", fault,
             "--timeout", "50"], expected=1, flags=9, title="9. Terminate a hanging target at its deadline")
        emit("\nDEMO PASS: findings reproduced, minimization verified, fixed campaign clean.\n")
    print(f"Recording: {out / 'demo.cast'}\nTranscript: {out / 'transcript.txt'}")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, AssertionError, FileExistsError) as error:
        sys.exit(str(error))
