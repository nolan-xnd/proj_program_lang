"""Offline checks for recorded evidence and the live demo validator."""
import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from demo import check_campaign

EVIDENCE = ROOT / "docs" / "evidence"


def read(name):
    return (EVIDENCE / name).read_text(encoding="utf-8")


class Evidence(unittest.TestCase):
    def test_recording_matches_transcript(self):
        header, *events = map(json.loads, read("demo.cast").splitlines())
        self.assertEqual(header["version"], 2)
        previous = 0
        chunks = []
        for timestamp, channel, data in events:
            self.assertGreaterEqual(timestamp, previous)
            self.assertEqual(channel, "o")
            chunks.append(data.replace("\r\n", "\n"))
            previous = timestamp
        self.assertEqual("".join(chunks), read("transcript.txt"))

    def test_recorded_summaries(self):
        transcript = read("transcript.txt")
        for mode, findings in (("buggy", 2), ("fixed", 0)):
            stats = json.loads(read(mode + "-stats.json"))
            self.assertEqual((stats["runs"], stats["seed"], stats["findings"]), (200, 42, findings))
            self.assertFalse(stats["interrupted"])
            fields = ("runs", "corpus", "coverage_slots", "findings", "elapsed_ms")
            self.assertIn("done: " + " ".join(f"{k}={stats[k]}" for k in fields), transcript)

    def test_recorded_padding(self):
        found = (EVIDENCE / "found.bin").read_bytes()
        reduced = (EVIDENCE / "min.bin").read_bytes()
        self.assertIn(f"First discovered input: {found!r}", read("transcript.txt"))
        self.assertEqual(found, reduced)
        self.assertEqual(len(reduced), 4)
        decoded = base64.b64decode(reduced, validate=True)
        self.assertNotEqual(base64.b64encode(decoded), reduced)

    def test_validator_rejects_incomplete_or_inconsistent_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "findings").mkdir()
            stats = json.loads(read("fixed-stats.json"))
            path = folder / "stats.json"
            path.write_text(json.dumps(stats))
            self.assertEqual(check_campaign(folder, fixed=True), [])
            for key, value in (("runs", 199), ("seed", 7), ("interrupted", True),
                               ("findings", 1), ("suppressed", 1), ("coverage_slots", 0)):
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    path.write_text(json.dumps({**stats, key: value}))
                    check_campaign(folder, fixed=True)

    def test_validator_requires_semantic_difference(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            case = folder / "findings" / "case-000000"
            case.mkdir(parents=True)
            data = case / "input.bin"
            data.write_bytes(b"TB==")
            stats = json.loads(read("buggy-stats.json"))
            (folder / "stats.json").write_text(json.dumps({**stats, "findings": 1}))
            for flags in (1, 2, 4, 56):
                (case / "metadata.json").write_text(json.dumps({"size": 4, "flags": flags}))
                if flags == 56:
                    self.assertEqual(check_campaign(folder, fixed=False), [data])
                else:
                    with self.assertRaises(RuntimeError):
                        check_campaign(folder, fixed=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
