import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from datetime import date

import joomla_version_check as jvc

DAY = date(2026, 12, 22)
MANIFEST = "<extension><name>files_joomla</name><version>5.4.12</version></extension>"


def site(files: dict):
    """A fake fetch: answers only for the paths given."""
    return lambda url: files.get(url)


def run(argv, get, php_header=lambda url: ""):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = jvc.main(argv, get, php_header)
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
        self.assertEqual(jvc.judge("6.2.2", today=DAY)["status"], "current")
        self.assertEqual(jvc.judge("5.4.12", today=DAY)["status"], "current")

    def test_older_release_in_a_supported_line_needs_an_update(self):
        verdict = jvc.judge("6.1.3", today=DAY)
        self.assertEqual(verdict["status"], "update")
        self.assertIn("6.2.2", verdict["message"])

    def test_joomla_5_before_5_4_must_move_to_5_4(self):
        verdict = jvc.judge("5.2.6", today=DAY)
        self.assertEqual(verdict["status"], "update")
        self.assertIn("only Joomla 5.4", verdict["message"])

    def test_joomla_4_and_3_get_no_fixes(self):
        self.assertEqual(jvc.judge("4.4.13", today=DAY)["status"], "unsupported")
        self.assertEqual(jvc.judge("3.10.12", today=DAY)["status"], "unsupported")
        self.assertEqual(jvc.judge("2.5.28", today=DAY)["status"], "unsupported")

    def test_newer_than_the_list(self):
        self.assertEqual(jvc.judge("6.3.0", today=DAY)["status"], "newer")
        self.assertEqual(jvc.judge("7.0.0", today=DAY)["status"], "newer")


class TimeLeft(unittest.TestCase):
    def test_joomla_5_counts_down_warns_then_ends(self):
        early = jvc.judge("5.4.12", today=date(2026, 12, 22))
        self.assertEqual((early["status"], early["days_left"]), ("current", 294))
        self.assertIn("until 12 October 2027: about 10 months left", early["message"])
        self.assertEqual(jvc.judge("5.4.12", today=date(2027, 6, 1))["status"], "ending")
        self.assertEqual(jvc.judge("5.4.12", today=date(2027, 10, 12))["status"], "ending")
        self.assertEqual(jvc.judge("5.4.12", today=date(2027, 10, 13))["status"], "unsupported")

    def test_a_line_without_an_end_date_has_no_countdown(self):
        self.assertNotIn("days_left", jvc.judge("6.2.2"))


class Php(unittest.TestCase):
    def test_8_2_is_about_to_end(self):
        verdict = jvc.judge_php("8.2", today=DAY)
        self.assertEqual((verdict["status"], verdict["days_left"]), ("ending", 9))
        self.assertIn("31 December 2026: 9 days left", verdict["message"])
        self.assertIn("PHP 8.3 (fixes until 31 December 2027)", verdict["message"])
        self.assertIn("or PHP 8.6", verdict["message"])

    def test_the_last_day_is_supported_and_the_next_is_not(self):
        self.assertEqual(jvc.judge_php("8.2", today=date(2026, 12, 31))["status"], "ending")
        self.assertEqual(jvc.judge_php("8.2", today=date(2027, 1, 1))["status"], "unsupported")

    def test_supported_old_and_unknown(self):
        self.assertEqual(jvc.judge_php("8.4", today=DAY)["status"], "current")
        self.assertEqual(jvc.judge_php("8.4.29", today=DAY)["status"], "current")
        self.assertEqual(jvc.judge_php("8.4.3", today=DAY)["status"], "update")
        for old in ("8.1.34", "7.4", "5.6.40"):
            verdict = jvc.judge_php(old, today=DAY)
            self.assertEqual(verdict["status"], "unsupported", old)
            self.assertIn("Some Linux systems", verdict["message"])
        self.assertEqual(jvc.judge_php("9.0", today=DAY)["status"], "newer")

    def test_reads_the_header_and_php_option_wins(self):
        header = lambda url: "PHP/7.4.33 Apache"
        code, out, _ = run(["https://example.com", "--json"], site({}), header)
        self.assertEqual((code, json.loads(out)["php"]["version"]), (2, "7.4.33"))
        code, out, _ = run(["https://example.com", "--json", "--php", "8.6"], site({}), header)
        self.assertEqual((code, json.loads(out)["php"]["version"]), (0, "8.6"))

    def test_hidden_php_says_so(self):
        _, out, _ = run(["https://example.com"], site({}))
        self.assertIn("hidden by the server", out)

    def test_php_alone_and_the_worse_result_wins(self):
        self.assertEqual(run(["--php", "7.4"], site({}))[0], 2)
        get = site({"https://example.com/administrator/manifests/files/joomla.xml": "<version>6.2.2</version>"})
        self.assertEqual(run(["https://example.com", "--php", "7.4"], get)[0], 2)

    def test_wrong_usage(self):
        for argv in ([], ["--php", "eight"], ["--php", "8.2", "--warn-days", "-1"]):
            self.assertEqual(run(argv, site({}))[0], 4, argv)

    def test_refresh_reads_php_net_or_falls_back(self):
        odd = {"branch": "3.0", "latest": "3.0.x (latest)", "security_support_end": "2000-10-20T00:00:00+00:00"}
        row = {"branch": "9.0", "latest": "9.0.1", "security_support_end": "2099-12-31T00:00:00+00:00"}
        self.assertEqual(jvc.refreshed_php(site({jvc.PHP_DATA_URL: json.dumps([row, odd])})), {"9.0": {"latest": "9.0.1", "ends": "2099-12-31"}})
        with redirect_stderr(io.StringIO()):
            for bad in ("nope", "{}", "[1]", "[]"):
                self.assertIs(jvc.refreshed_php(site({jvc.PHP_DATA_URL: bad})), jvc.PHP_VERSIONS, bad)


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
