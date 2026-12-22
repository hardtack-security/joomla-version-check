import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr

import joomla_version_check as jvc

MANIFEST = "<extension><name>files_joomla</name><version>5.4.12</version></extension>"


def site(files: dict):
    """A fake fetch: answers only for the paths given."""
    return lambda url: files.get(url)


def run(argv, get):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = jvc.main(argv, get)
    return code, out.getvalue(), err.getvalue()


class FindVersion(unittest.TestCase):
    def test_reads_the_manifest_first(self):
        get = site({"https://example.com/administrator/manifests/files/joomla.xml": MANIFEST})
        self.assertEqual(jvc.find_version("example.com", get)["version"], "5.4.12")

    def test_falls_back_to_the_language_pack(self):
        get = site({"https://example.com/language/en-GB/en-GB.xml": "<metafile><version>3.10.12</version></metafile>"})
        found = jvc.find_version("https://example.com", get)
        self.assertEqual(found["version"], "3.10.12")
        self.assertIn("Joomla 3", found["found_in"])

    def test_a_site_in_a_folder_keeps_its_folder(self):
        get = site({"https://example.com/shop/administrator/manifests/files/joomla.xml": MANIFEST})
        self.assertEqual(jvc.find_version("https://example.com/shop", get)["version"], "5.4.12")

    def test_hidden_version_on_a_joomla_site(self):
        get = site({"https://example.com/": '<meta name="generator" content="Joomla! - Open Source Content Management">'})
        found = jvc.find_version("https://example.com", get)
        self.assertIsNone(found["version"])
        self.assertTrue(found["is_joomla"])

    def test_only_web_addresses(self):
        with self.assertRaises(ValueError):
            jvc.normalise("file:///etc/passwd")


class Judge(unittest.TestCase):
    def test_latest_is_current(self):
        self.assertEqual(jvc.judge("6.2.2")["status"], "current")
        self.assertEqual(jvc.judge("5.4.12")["status"], "current")

    def test_older_release_in_a_supported_line_needs_an_update(self):
        verdict = jvc.judge("6.1.3")
        self.assertEqual(verdict["status"], "update")
        self.assertIn("6.2.2", verdict["message"])

    def test_joomla_5_before_5_4_must_move_to_5_4(self):
        verdict = jvc.judge("5.2.6")
        self.assertEqual(verdict["status"], "update")
        self.assertIn("only Joomla 5.4", verdict["message"])

    def test_joomla_4_and_3_get_no_fixes(self):
        self.assertEqual(jvc.judge("4.4.13")["status"], "unsupported")
        self.assertEqual(jvc.judge("3.10.12")["status"], "unsupported")
        self.assertEqual(jvc.judge("2.5.28")["status"], "unsupported")

    def test_newer_than_the_list(self):
        self.assertEqual(jvc.judge("6.3.0")["status"], "newer")
        self.assertEqual(jvc.judge("7.0.0")["status"], "newer")


class Main(unittest.TestCase):
    def test_exit_codes(self):
        base = "https://example.com/administrator/manifests/files/joomla.xml"
        for version, code in (("6.2.2", 0), ("6.2.1", 1), ("4.4.13", 2)):
            get = site({base: f"<version>{version}</version>"})
            self.assertEqual(run(["https://example.com"], get)[0], code, version)
        self.assertEqual(run(["https://example.com"], site({}))[0], 3)
        self.assertEqual(run(["ftp://example.com"], site({}))[0], 4)

    def test_json_output(self):
        get = site({"https://example.com/administrator/manifests/files/joomla.xml": "<version>4.4.13</version>"})
        code, out, _ = run(["https://example.com", "--json"], get)
        result = json.loads(out)
        self.assertEqual((code, result["version"], result["status"]), (2, "4.4.13", "unsupported"))
        self.assertTrue(result["page"].endswith("/joomla-4"))

    def test_refresh_uses_the_newest_list_or_falls_back(self):
        newer = {"lines": [{"major": 6, "fixes": True, "latest": "6.3.0", "page": "p"}]}
        files = {jvc.DATA_URL: json.dumps(newer), "https://example.com/administrator/manifests/files/joomla.xml": "<version>6.2.2</version>"}
        self.assertEqual(run(["https://example.com", "--refresh"], site(files))[0], 1)
        files[jvc.DATA_URL] = "not json"
        code, _, err = run(["https://example.com", "--refresh"], site(files))
        self.assertEqual(code, 0)
        self.assertIn("built-in", err)


if __name__ == "__main__":
    unittest.main()
