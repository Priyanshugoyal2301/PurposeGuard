"""Static H1 preregistration checks only: do not run the held-out workflows or predictors."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import unittest

from purposeguard.fixture_io import read_regular
from purposeguard.split_guard import check_split

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "benchmark" / "holdout-v1"
FILES = {"PROTOCOL.md", "split.json", "pcm/PROTOCOL.md", "pcm/left.wav", "pcm/right.wav",
         "pcm/oracle.json", "xml/PROTOCOL.md", "xml/SHA256SUMS", "xml/catalog.xml",
         "xml/route-missing.xml", "xml/route-valid.xml", "xml/worker.py", "xml/oracle.json"}


def read(name):
    return read_regular(DATA / name, 32 * 1024)


class HoldoutPreregistrationTests(unittest.TestCase):
    def test_exact_bounded_assets_match_freeze(self):
        rows = [line.split("  ", 1) for line in read("SHA256SUMS").decode("ascii").splitlines()]
        self.assertEqual(sorted(name for _, name in rows), sorted(FILES))
        self.assertEqual({p.relative_to(DATA).as_posix() for p in DATA.rglob("*") if p.is_file()},
                         FILES | {"SHA256SUMS"})
        for digest, name in rows:
            self.assertEqual(sha256(read(name)).hexdigest(), digest, name)

    def test_declared_implementation_split(self):
        rows = json.loads(read("split.json"))
        self.assertEqual(check_split(rows)["families"], {"development": 12, "holdout": 2})
        self.assertEqual({row["family"] for row in rows if row["split"] == "holdout"},
                         {"xml-linkcheck", "pcm-stereo"})

    def test_coarse_shapes_deliberately_do_not_pass_the_same_split(self):
        # Earlier document preview and export yield exactly RR and RRW for one actor.
        # Unlike the source-lineage check this negative control must *fail*.
        rows = {row["case_id"]: row for row in json.loads(read("split.json"))}
        for target, shape in (("h1-xml", "RR.same"), ("h1-pcm", "RRW.same")):
            with self.subTest(target=target):
                study = [dict(rows["document-pilot"], trace_template=shape),
                         dict(rows[target], trace_template=shape)]
                other = "h1-xml" if target == "h1-pcm" else "h1-pcm"
                study.append(dict(rows[other], trace_template="different-control"))
                with self.assertRaisesRegex(ValueError, "trace_template appears in both splits"):
                    check_split(study)

    def test_predeclared_cells_have_coherent_support(self):
        xml = json.loads(read("xml/oracle.json"))
        pcm = json.loads(read("pcm/oracle.json"))
        for name, keys, views, expected_counts in (
            ("xml", xml["endpoint_ids"], {v["id"]: v["expected"] for v in xml["views"]}, (2, 3, 5)),
            ("pcm", pcm["endpoints"], pcm["views"], (4, 6, 6)),
        ):
            with self.subTest(family=name):
                counts = Counter()
                for view, cells in views.items():
                    self.assertEqual(set(cells), set(keys))
                    for triple in cells.values():
                        verdict, kind, ids = (triple[k] for k in ("verdict", "evidence_kind", "event_ids"))
                        counts[verdict] += 1
                        self.assertEqual(kind == "insufficient", verdict == "inconclusive")
                        self.assertEqual(len(ids), {"insufficient": 0, "observed": 1, "possible_dependency": 2}[kind])
                        self.assertEqual(ids, sorted(set(ids)))
                self.assertEqual(counts, dict(zip(("conforms_on_observed_trace", "violation", "inconclusive"),
                                                  expected_counts)))
