"""flags 质量门单元测试（python -m unittest tests.test_flags -v）。"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reven.flags import (FlagPolicy, b64_decode_blobs, extract_all, extract_candidates,
                        find_fragments, frag_middles, join_fragments, join_three_part,
                        looks_like_flag)


class TestExtract(unittest.TestCase):
    def test_plain_flag(self):
        self.assertEqual(extract_candidates("the answer is flag{abc_123} ok"),
                         ["flag{abc_123}"])

    def test_platform_heads(self):
        text = "NSSCTF{nss_2026_ok} DASCTF{das_2026_x} HTB{htb_2026_y}"
        got = extract_candidates(text)
        self.assertIn("NSSCTF{nss_2026_ok}", got)
        self.assertIn("DASCTF{das_2026_x}", got)
        self.assertIn("HTB{htb_2026_y}", got)

    def test_deformed_heads(self):
        got = extract_candidates("fl4g{deform_123} f14g{deform_456}")
        self.assertEqual(len(got), 2)

    def test_placeholder_rejected(self):
        for text in ("flag{uuid}", "flag{xxx}", "flag{test}", "flag{placeholder}",
                     "用法：flag{your_flag}", "flag{用户名}"):
            self.assertEqual(extract_candidates(text), [], msg=text)

    def test_css_js_rejected(self):
        for text in ("div{color:red}", ".flag{font-size:12px}", "function(){}",
                     "try{Xt=i.href}", "@media{screen}"):
            self.assertEqual(extract_candidates(text), [], msg=text)

    def test_numeric_body_rejected(self):
        self.assertEqual(extract_candidates("word{123456}"), [])

    def test_unknown_head_needs_structure(self):
        # 无数字/分隔符的未知头 body 不收（token 形但无生成特征）
        self.assertEqual(extract_candidates("plain{abcdefgh}"), [])
        # 有下划线的未知头收
        self.assertEqual(extract_candidates("plain{abc_defg}"), ["plain{abc_defg}"])

    def test_strict_mode(self):
        pol = FlagPolicy("strict")
        self.assertEqual(pol.extract("weird{abc_defg}"), [])
        self.assertEqual(pol.extract("flag{abc_defg}"), ["flag{abc_defg}"])

    def test_looks_like_flag(self):
        self.assertTrue(looks_like_flag("flag{abc_123}"))
        self.assertFalse(looks_like_flag("not a flag"))
        self.assertFalse(looks_like_flag(None))


class TestDecodeBlobs(unittest.TestCase):
    def test_b64_php_source(self):
        import base64
        src = base64.b64encode(b"<?php $flag='flag{b64_test_2026}'; ?>").decode()
        blobs = b64_decode_blobs(f"PD9w... keep {src} end")
        self.assertTrue(any("flag{b64_test_2026}" in b for b in blobs))

    def test_b64_flag_after_decode(self):
        import base64
        enc = base64.b64encode(b"flag{from_b64_blob}").decode()
        got = extract_all(f"prefix {enc} suffix")
        self.assertIn("flag{from_b64_blob}", got)


class TestFragments(unittest.TestCase):
    def test_split_flag_join(self):
        text = "robots: DASCTF{part_one_\nsource: two_2026}"
        opens, closes = find_fragments(text)
        self.assertTrue(opens)
        self.assertTrue(closes)
        joined = join_fragments(opens, closes)
        self.assertTrue(any("DASCTF{" in j and "2026}" in j for j in joined))

    def test_three_part(self):
        text = ("part_one: 'abc_def1'\n"
                "DASCTF{start_")
        # 三段式需要恰好一组开/闭 + 中段
        opens = [("DASCTF", "begin_")]
        mids = ["abc_def1"]
        closes = ["end_2026"]
        got = join_three_part(opens, mids, closes)
        self.assertEqual(got, ["DASCTF{begin_abc_def1end_2026}"])

    def test_frag_middles(self):
        text = "part_two = 'mid_123x'"
        self.assertIn("mid_123x", frag_middles(text))


if __name__ == "__main__":
    unittest.main()
