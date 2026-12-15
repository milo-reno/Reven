"""known 指纹库单元测试（python -m unittest tests.test_known -v）。"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reven.known import KnownDB, match_sig, page_sig


class TestSig(unittest.TestCase):
    def test_page_sig_extracts_tokens(self):
        html = "<html><head><title>Baby Upload</title></head><body><h1>File Manager Pro</h1><p>welcome to uploader</p></body></html>"
        sig = page_sig("Baby Upload", "nginx", html)
        self.assertEqual(sig["title"], "baby upload")
        self.assertEqual(sig["server"], "nginx")
        self.assertIn("uploader", sig["tokens"])

    def test_match_same_title(self):
        sig = page_sig("Baby Upload", "nginx", "<h1>uploader</h1>")
        db = [{"name": "old-upload", "sig": page_sig("Baby Upload", "nginx", "<h1>uploader</h1>"),
               "note": "弱口令 admin/admin 后传 webshell"}]
        hit = match_sig(sig, db)
        self.assertIsNotNone(hit)
        _, score, why = hit
        self.assertGreaterEqual(score, 4)
        self.assertIn("标题一致", why)

    def test_generic_title_not_enough(self):
        sig = page_sig("Login", "nginx", "<h1>login</h1>")
        db = [{"name": "x", "sig": page_sig("Login", "nginx", "<h1>login</h1>"), "note": ""}]
        self.assertIsNone(match_sig(sig, db))

    def test_whole_site_token_overlap(self):
        toks = {f"word{i}": 1 for i in range(10)}
        html = "<h1>" + " ".join(toks) + "</h1>"
        sig = page_sig("App", "", html)
        db = [{"name": "y", "sig": page_sig("App2", "", html), "note": "n"}]
        hit = match_sig(sig, db)
        self.assertIsNotNone(hit)


class TestKnownDB(unittest.TestCase):
    def test_add_check_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            db = KnownDB(Path(d) / "_known_db.json")
            sig = page_sig("Unique Title 2026", "apache", "<h1>uniqueapp</h1>")
            db.add("q1", sig, note="源码泄露 .git", url="http://t")
            # 新实例读盘
            db2 = KnownDB(Path(d) / "_known_db.json")
            hint = db2.check(sig)
            self.assertIsNotNone(hint)
            self.assertIn("q1", hint)
            self.assertIn("源码泄露", hint)

    def test_miss_returns_none(self):
        with tempfile.TemporaryDirectory() as d:
            db = KnownDB(Path(d) / "_known_db.json")
            db.add("q1", page_sig("Alpha", "", "<h1>aaa</h1>"), note="n")
            self.assertIsNone(db.check(page_sig("Zulu", "", "<h1>zzz</h1>")))


if __name__ == "__main__":
    unittest.main()
