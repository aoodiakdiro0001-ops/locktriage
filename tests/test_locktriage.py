# -*- coding: utf-8 -*-
"""Tests for locktriage.py - standard library only, no network."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import locktriage  # noqa: E402


def write(tmp, name, text):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


class LockTriageTests(unittest.TestCase):
    def test_package_lock_v3_parent_chain(self):
        data = {"lockfileVersion": 3, "packages": {
            "": {"name": "app"},
            "node_modules/express": {"version": "4.18.2"},
            "node_modules/express/node_modules/lodash": {"version": "4.17.20"},
        }}
        with tempfile.TemporaryDirectory() as tmp:
            refs = locktriage.parse_package_lock(
                write(tmp, "package-lock.json", json.dumps(data)))
        by_name = {r["name"]: r for r in refs}
        self.assertEqual(by_name["lodash"]["parent"], "express")
        self.assertEqual(by_name["express"]["parent"], "(root)")

    def test_package_lock_v1_nested(self):
        data = {"lockfileVersion": 1, "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}
        with tempfile.TemporaryDirectory() as tmp:
            refs = locktriage.parse_package_lock(
                write(tmp, "package-lock.json", json.dumps(data)))
        by_name = {r["name"]: r for r in refs}
        self.assertEqual(by_name["b"]["parent"], "a")

    def test_requirements_pinned_and_unpinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            refs = locktriage.parse_requirements(
                write(tmp, "requirements.txt", "# c\nflask==2.0.0\nrequests>=2.0\n-r base.txt\n"))
        self.assertEqual(refs[0]["name"], "flask")
        self.assertTrue(refs[0]["checkable"])
        self.assertEqual(refs[1]["name"], "requests")
        self.assertFalse(refs[1]["checkable"])
        self.assertEqual(len(refs), 2)

    def test_go_sum_deduplicates(self):
        text = ("github.com/x/y v1.2.3 h1:aaa\n"
                "github.com/x/y v1.2.3/go.mod h1:bbb\n")
        with tempfile.TemporaryDirectory() as tmp:
            refs = locktriage.parse_go_sum(write(tmp, "go.sum", text))
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs[0]["ecosystem"], "Go")

    def test_classify_kev_wins(self):
        vuln = {"id": "GHSA-x", "aliases": ["CVE-2021-44228"]}
        category, in_kev, _score = locktriage.classify(
            vuln, {"CVE-2021-44228"}, {})
        self.assertEqual(category, "PATCH TONIGHT")
        self.assertTrue(in_kev)

    def test_classify_epss_bands(self):
        vuln = {"id": "GHSA-x", "aliases": ["CVE-1"]}
        self.assertEqual(locktriage.classify(vuln, set(), {"CVE-1": 0.6})[0],
                         "PATCH TONIGHT")
        self.assertEqual(locktriage.classify(vuln, set(), {"CVE-1": 0.2})[0],
                         "NEXT SPRINT")
        self.assertEqual(locktriage.classify(vuln, set(), {"CVE-1": 0.01})[0],
                         "LOW NOISE")

    def test_classify_severity(self):
        vuln = {"id": "GHSA-x", "database_specific": {"severity": "HIGH"}}
        self.assertEqual(locktriage.classify(vuln, set(), {})[0], "NEXT SPRINT")

    def test_export_csv(self):
        out = locktriage.export_csv(locktriage.demo_findings())
        self.assertIn("category,package,version", out)
        self.assertIn("PATCH TONIGHT", out)

    def test_demo_covers_all_categories(self):
        categories = {f["category"] for f in locktriage.demo_findings()}
        self.assertEqual(categories, {"PATCH TONIGHT", "NEXT SPRINT", "LOW NOISE"})

    def test_demo_exit_codes(self):
        with contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(locktriage.main(["--offline-demo"]), 1)
            self.assertEqual(locktriage.main(["--offline-demo", "--no-fail"]), 0)

    def test_missing_lockfile_returns_2(self):
        with tempfile.TemporaryDirectory() as tmp, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(locktriage.main([tmp]), 2)


if __name__ == "__main__":
    unittest.main()
