"""Black-box tests of observable CLI and process behavior; standard library only."""
import base64
import json
import os
from pathlib import Path
import random
import signal
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
ENGINE = os.environ.get("DFUZZ", "./build/dfuzz")
REF = "./build/base64_ref"
FIXED = "./build/base64_fixed"
BUG = "./build/base64_buggy"
FIXTURE = "./build/fixture"


class Integration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="dfuzz-test-")
        self.dir = Path(self.tmp.name)
        self.input = self.dir / "input.bin"

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, *args, expected=0):
        p = subprocess.run([ENGINE, *map(str, args)], capture_output=True, timeout=30)
        self.assertEqual(p.returncode, expected, p.stdout.decode(errors="replace") + p.stderr.decode(errors="replace"))
        self.assertNotIn(b"ERROR: AddressSanitizer", p.stderr)
        self.assertNotIn(b"runtime error:", p.stderr)
        return p

    def replay(self, data, left=REF, right=FIXED, expected=0, extra=(), timeout=500):
        self.input.write_bytes(data)
        return self.call("replay", "--left", left, "--right", right,
                         "--input", self.input, "--timeout", timeout, *extra, expected=expected)

    def fuzz(self, output, right=BUG, runs=200):
        return self.call("fuzz", "--left", REF, "--right", right, "--seeds", "corpus",
                         "--out", output, "--runs", runs, "--seed", 42, "--timeout", 500)

    def test_help_and_validation(self):
        self.call("--help")
        self.call(expected=2)
        for value in ("0", "-1", "+1", "12x", "18446744073709551616"):
            self.call("fuzz", "--runs", value, expected=2)
        self.call("replay", "--left", "/missing", "--right", REF, "--input", "x", expected=2)
        self.call("replay", "--wat", expected=2)

    def test_cli_rejects_duplicate_and_inapplicable_options(self):
        for extra in (("--runs", "5"), ("--budget", "1"), ("--seed", "42"),
                      ("--out", "unused"), ("--timeout", "100"),
                      ("--ignore-stderr", "--ignore-stderr"), ("--left", BUG)):
            with self.subTest(extra=extra):
                self.replay(b"TQ==", expected=2, extra=extra)
        self.replay(b"TQ==", timeout=60001, expected=2)
        self.assertEqual(self.call("--version").stdout, b"dfuzz 1.0\n")

    def test_rfc_vectors_and_binary(self):
        rng = random.Random(42)
        values = [b"", b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", bytes(range(256))]
        values += [rng.randbytes(rng.randrange(0, 100)) for _ in range(50)]
        env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
        for raw in values:
            encoded = base64.b64encode(raw)
            for target in (REF, FIXED):
                p = subprocess.run([target], input=encoded, capture_output=True, env=env, timeout=5)
                self.assertEqual((p.returncode, p.stdout, p.stderr), (0, raw, b""))
        self.replay(base64.b64encode(bytes(range(256))))

    def test_strict_invalid_inputs(self):
        for data in (b"A", b"AAA", b"====", b"=AAA", b"AA=A", b"AA==AAAA", b"AB==", b"AAB=", b"AA\x00A", b"TQ==\n", b"A==="):
            p = self.replay(data)
            self.assertEqual(p.stdout.count(b"exit=1 "), 2)

    def test_padding_contract_and_boundary_bytes(self):
        # Matching rejections alone would miss the same defect in both decoders.
        cases = [(b"TR==", None), (b"TWF=", None), (b"AA=A", None),
                 (b"TQ==AAAA", None), (b"AA\xffA", None), (b"AAAA\n", None),
                 (b"AA==", b"\0"), (b"//8=", b"\xff\xff"),
                 (b"A" * 4096, bytes(3072)), (b"A" * 4100, None)]
        for target in (REF, FIXED):
            for data, decoded in cases:
                with self.subTest(target=target, prefix=data[:8], size=len(data)):
                    p = subprocess.run([target], input=data, capture_output=True, timeout=5)
                    expected = (1, b"", b"invalid\n") if decoded is None else (0, decoded, b"")
                    self.assertEqual((p.returncode, p.stdout, p.stderr), expected)

    def test_decoder_io_errors(self):
        for target in (REF, BUG, FIXED):
            with open("/dev/full", "wb") as full:
                p = subprocess.run([target], input=b"TQ==", stdout=full, timeout=5)
                self.assertEqual(p.returncode, 2)
                p = subprocess.run([target], input=b"!", stderr=full, timeout=5)
                self.assertEqual(p.returncode, 2)

    def test_padding_divergence(self):
        p = self.replay(b"TR==", right=BUG, expected=1)
        self.assertIn(b"finding_flags=56", p.stdout)

    def test_seeded_fuzz_and_artifact_replay(self):
        out = self.dir / "campaign"
        self.fuzz(out)
        stats = json.loads((out / "stats.json").read_text())
        self.assertEqual(stats["runs"], 200)
        self.assertGreater(stats["coverage_slots"], 0)
        self.assertGreater(stats["corpus"], 5)
        self.assertGreater(stats["findings"], 0)
        cases = sorted((out / "findings").iterdir())
        self.assertEqual(len(cases), stats["findings"])
        for case in cases:
            meta = json.loads((case / "metadata.json").read_text())
            self.assertEqual(meta["flags"], 56)
            data = (case / "input.bin").read_bytes()
            self.assertEqual(len(data), meta["size"])
            decoded = base64.b64decode(data, validate=True)
            self.assertNotEqual(base64.b64encode(decoded), data)
            self.assertEqual((case / "left.stdout").read_bytes(), b"")
            self.assertEqual((case / "left.stderr").read_bytes(), b"invalid\n")
            self.assertEqual((case / "right.stdout").read_bytes(), decoded)
            self.assertEqual((case / "right.stderr").read_bytes(), b"")
            self.replay(data)
            self.replay(data, right=BUG, expected=1)
        other = self.dir / "again"
        self.fuzz(other)
        again = json.loads((other / "stats.json").read_text())
        for key in ("runs", "seed", "corpus", "coverage_slots", "findings"):
            self.assertEqual(stats[key], again[key])
        self.assertEqual([p.read_bytes() for p in sorted((out / "queue").iterdir())],
                         [p.read_bytes() for p in sorted((other / "queue").iterdir())])

    def test_fixed_campaign(self):
        out = self.dir / "fixed"
        self.fuzz(out, right=FIXED, runs=300)
        self.assertEqual(json.loads((out / "stats.json").read_text())["findings"], 0)

    def test_minimize_and_replay(self):
        self.input.write_bytes(b"AAAAAB==")
        out = self.dir / "min.bin"
        self.call("minimize", "--left", REF, "--right", BUG, "--input", self.input,
                  "--out", out, "--timeout", 500, "--budget", 100)
        self.assertEqual(len(out.read_bytes()), 4)
        self.replay(out.read_bytes(), right=BUG, expected=1)
        self.call("minimize", "--left", REF, "--right", BUG, "--input", self.input,
                  "--out", out, expected=2)

    def test_minimize_nonfinding(self):
        self.input.write_bytes(b"TQ==")
        self.call("minimize", "--left", REF, "--right", FIXED, "--input", self.input,
                  "--out", self.dir / "min.bin", expected=2)

    def test_crashes_and_sanitizers(self):
        for data in (b"C", b"A", b"U", b"M"):
            p = self.replay(data, left=FIXTURE, right="/bin/true", expected=1)
            self.assertIn(b"finding_flags=", p.stdout)
            flags = int(p.stdout.split(b"finding_flags=")[1].split()[0])
            self.assertTrue(flags & 2)
        self.replay(b"A", left=FIXTURE, right=FIXTURE, expected=1)

    def test_status_and_stderr(self):
        self.replay(b"R", left=FIXTURE, right="/bin/true", expected=1)
        self.replay(b"E", left=FIXTURE, right="/bin/true", expected=1)
        self.replay(b"E", left=FIXTURE, right="/bin/true", extra=("--ignore-stderr",))

    def test_deadlines_descendants_and_flood(self):
        for data in (b"T", b"F", b"W"):
            before = time.monotonic()
            p = self.replay(data, left=FIXTURE, right="/bin/true", expected=1, timeout=50)
            self.assertLess(time.monotonic() - before, 2)
            # The first line always contains the legend "timeout=1".
            flags = int(p.stdout.split(b"finding_flags=")[1].split()[0])
            self.assertTrue(flags & 1)
            self.assertFalse(flags & 2)
            self.assertIn(b"timeout=1", p.stdout.splitlines()[1])

    def test_both_hanging_children_are_reaped(self):
        for _ in range(5):
            result = self.replay(b"T", FIXTURE, FIXTURE, expected=1, timeout=30)
            self.assertIn(b"finding_flags=1 ", result.stdout)
            self.assertEqual(result.stdout.count(b"signal=9 timeout=1"), 2)

    def test_output_limits(self):
        p = self.replay(b"O", left=FIXTURE, right="/bin/true", expected=1)
        self.assertIn(b"limited=1 stdout=65536", p.stdout)
        p = self.replay(b"O", left=FIXTURE, right=FIXTURE, expected=1)
        self.assertIn(b"finding_flags=4 ", p.stdout)

    def test_input_limits(self):
        self.replay(b"A" * 4096)
        self.replay(b"A" * 4097, expected=2)

    def test_empty_seed_directory_and_existing_output(self):
        seeds = self.dir / "seeds"
        seeds.mkdir()
        self.call("fuzz", "--left", REF, "--right", BUG, "--seeds", seeds,
                  "--out", self.dir / "out", expected=2)
        self.call("fuzz", "--left", REF, "--right", BUG, "--seeds", "corpus",
                  "--out", self.dir, expected=2)

    def test_reject_fifo_without_waiting_for_a_writer(self):
        os.mkfifo(self.input)
        result = self.call("replay", "--left", REF, "--right", FIXED,
                           "--input", self.input, expected=2)
        self.assertIn(b"regular input file", result.stderr)

    def test_minimize_preserves_symlink_destination(self):
        self.input.write_bytes(b"AAAAAB==")
        out = self.dir / "link"
        out.symlink_to(self.input)
        self.call("minimize", "--left", REF, "--right", BUG, "--input", self.input,
                  "--out", out, expected=2)
        self.assertTrue(out.is_symlink())
        self.assertEqual(self.input.read_bytes(), b"AAAAAB==")

    def test_exec_failure(self):
        bad = self.dir / "bad"
        bad.write_text("#!/nonexistent/interpreter\n")
        bad.chmod(0o700)
        self.replay(b"", left=str(bad), expected=2)

    def test_sigint_cleanup(self):
        seeds = self.dir / "seeds"
        seeds.mkdir()
        (seeds / "hang").write_bytes(b"T")
        out = self.dir / "interrupt"
        p = subprocess.Popen([ENGINE, "fuzz", "--left", FIXTURE, "--right", FIXTURE,
                              "--seeds", str(seeds), "--out", str(out), "--timeout", "60000"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.assertIn(b"dfuzz: seed=", p.stdout.readline())
            time.sleep(0.1)
            p.send_signal(signal.SIGINT)
            stdout, stderr = p.communicate(timeout=3)
            self.assertEqual(p.returncode, 130, (stdout, stderr))
            self.assertTrue(json.loads((out / "stats.json").read_text())["interrupted"])
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()


if __name__ == "__main__":
    unittest.main(verbosity=2)
