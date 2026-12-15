#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""locktriage.py - dependency vulnerability triage with KEV + EPSS.

Reads package-lock.json / requirements.txt / go.sum, asks OSV.dev which
packages are vulnerable, then ranks every vulnerability into:

    PATCH TONIGHT   in CISA KEV or EPSS >= 0.5
    NEXT SPRINT     EPSS >= 0.1 or a HIGH/CRITICAL advisory
    LOW NOISE       everything else

Python 3.8+ standard library only (urllib.request). `--offline-demo` needs no
network at all and is clearly labelled as demo data.

Usage:
    python3 locktriage.py .
    python3 locktriage.py package-lock.json --export csv
    python3 locktriage.py --offline-demo
"""
import argparse
import csv
import io
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.0.0"
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
TIMEOUT = 25
CA_BUNDLE = "/etc/ssl/cert.pem"
CATEGORIES = ("PATCH TONIGHT", "NEXT SPRINT", "LOW NOISE")
LOCKFILES = ("package-lock.json", "requirements.txt", "go.sum")


# ------------------------------------------------------------------ transport
def _opener():
    context = ssl.create_default_context()
    # Python.org builds on macOS ship without CA certs; the system bundle fixes it.
    if not os.environ.get("SSL_CERT_FILE") and os.path.exists(CA_BUNDLE):
        try:
            context.load_verify_locations(CA_BUNDLE)
        except (ssl.SSLError, OSError):
            pass
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context))


def http_json(url, payload=None, opener=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url, data=data,
        headers={"User-Agent": "LockTriage/" + VERSION,
                 "Content-Type": "application/json"})
    with (opener or _opener()).open(request, timeout=TIMEOUT) as response:
        return json.loads(response.read().decode("utf-8"))


# -------------------------------------------------------------------- parsers
def make_ref(name, version, ecosystem, parent, source, checkable=True):
    return {"name": name, "version": version, "ecosystem": ecosystem,
            "parent": parent, "source": source, "checkable": checkable}


def _parent_name(key):
    if "/node_modules/" not in key:
        return "(root)"
    prefix = key.rsplit("/node_modules/", 1)[0]
    parts = [p.replace("node_modules/", "", 1)
             for p in prefix.split("/node_modules/") if p]
    return " > ".join(parts) if parts else "(root)"


def parse_package_lock(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    source = os.path.basename(path)
    refs = []
    if isinstance(data.get("packages"), dict):
        for key, meta in data["packages"].items():
            if not key or not isinstance(meta, dict) or not meta.get("version"):
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            parent = _parent_name(key)
            refs.append(make_ref(name, meta["version"], "npm", parent, source,
                                 checkable=not meta.get("link")))
        return refs
    dependencies = data.get("dependencies")
    if isinstance(dependencies, dict):
        def walk(deps, chain):
            for name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                if meta.get("version"):
                    refs.append(make_ref(name, meta["version"], "npm",
                                         " > ".join(chain) or "(root)", source))
                walk(meta.get("dependencies") or {}, chain + [name])
        walk(dependencies, [])
    return refs


REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([^;#\s]*)?")


def parse_requirements(path):
    source = os.path.basename(path)
    refs = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            line = line.split(";", 1)[0].strip()
            match = REQ_RE.match(line)
            if not match:
                continue
            name, operator, version = match.groups()
            pinned = (operator == "==" and version and
                      re.fullmatch(r"[0-9][\w.\-+]*", version))
            if pinned:
                refs.append(make_ref(name, version, "PyPI",
                                     "direct requirement", source))
            else:
                refs.append(make_ref(
                    name, version or "*", "PyPI",
                    "direct requirement (not pinned - cannot be checked)",
                    source, checkable=False))
    return refs


def _go_direct_modules(go_mod):
    direct = set()
    if not os.path.isfile(go_mod):
        return direct
    in_block = False
    with open(go_mod, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped.startswith("require ("):
                in_block = True
                continue
            if in_block and stripped == ")":
                in_block = False
                continue
            match = re.match(r"(?:require\s+)?([\w.\-/]+)\s+v[\w.\-+]+", stripped)
            if match and (in_block or stripped.startswith("require ")):
                direct.add(match.group(1))
    return direct


def parse_go_sum(path):
    source = os.path.basename(path)
    direct = _go_direct_modules(os.path.join(os.path.dirname(path), "go.mod"))
    seen = set()
    refs = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 2 or parts[1].endswith("/go.mod"):
                continue
            module, version = parts[0], parts[1]
            if (module, version) in seen:
                continue
            seen.add((module, version))
            parent = "direct (go.mod)" if module in direct else "indirect (module graph)"
            refs.append(make_ref(module, version, "Go", parent, source))
    return refs


def collect_refs(path):
    path = os.path.abspath(path)
    files = []
    if os.path.isfile(path):
        candidates = [path]
    elif os.path.isdir(path):
        candidates = [os.path.join(path, name) for name in LOCKFILES
                      if os.path.isfile(os.path.join(path, name))]
    else:
        raise FileNotFoundError(path)

    refs = []
    for full in candidates:
        name = os.path.basename(full)
        if name == "package-lock.json":
            refs.extend(parse_package_lock(full))
            files.append(full)
        elif name == "requirements.txt":
            refs.extend(parse_requirements(full))
            files.append(full)
        elif name == "go.sum":
            refs.extend(parse_go_sum(full))
            files.append(full)
    return refs, files


# ------------------------------------------------------------------ enrichment
def cve_ids(vuln):
    ids = set()
    for alias in vuln.get("aliases") or []:
        if str(alias).startswith("CVE-"):
            ids.add(alias)
    if str(vuln.get("id", "")).startswith("CVE-"):
        ids.add(vuln["id"])
    return sorted(ids)


def severity_label(vuln):
    specific = vuln.get("database_specific") or {}
    severity = specific.get("severity")
    if isinstance(severity, str):
        return severity.upper()
    if vuln.get("severity"):
        return "CVSS"
    return "UNKNOWN"


def classify(vuln, kev, epss):
    """Return (category, in_kev, epss_score) from public metadata."""
    cves = cve_ids(vuln)
    in_kev = any(cve in kev for cve in cves)
    score = max([epss.get(cve, 0.0) for cve in cves] or [0.0])
    if in_kev or score >= 0.5:
        return CATEGORIES[0], in_kev, score
    severity = severity_label(vuln)
    if score >= 0.1 or severity in ("HIGH", "CRITICAL"):
        return CATEGORIES[1], in_kev, score
    return CATEGORIES[2], in_kev, score


def find_vulns(refs, opener=None):
    """Query OSV in batches and fetch each unique advisory once."""
    details = {}
    results = {}
    for start in range(0, len(refs), 50):
        chunk = refs[start:start + 50]
        queries = [{"package": {"name": r["name"], "ecosystem": r["ecosystem"]},
                    "version": r["version"]} for r in chunk]
        response = http_json(OSV_BATCH, {"queries": queries}, opener)
        for offset, result in enumerate(response.get("results") or []):
            vulns = []
            for item in result.get("vulns") or []:
                vuln_id = item.get("id")
                if not vuln_id:
                    continue
                if vuln_id not in details:
                    try:
                        details[vuln_id] = http_json(OSV_VULN + vuln_id, None, opener)
                    except (urllib.error.URLError, ValueError) as exc:
                        details[vuln_id] = {"id": vuln_id,
                                            "summary": "details unavailable: %s" % exc}
                vulns.append(details[vuln_id])
            results[start + offset] = vulns
    return results


def fetch_kev(opener=None):
    data = http_json(KEV_URL, None, opener)
    return {item.get("cveID") for item in data.get("vulnerabilities", [])
            if item.get("cveID")}


def fetch_epss(cves, opener=None):
    scores = {}
    cves = sorted(cves)
    for start in range(0, len(cves), 100):
        chunk = cves[start:start + 100]
        data = http_json(EPSS_URL + ",".join(chunk), None, opener)
        for row in data.get("data", []):
            try:
                scores[row["cve"]] = float(row.get("epss", 0))
            except (KeyError, TypeError, ValueError):
                continue
    return scores


def _finding(ref, vuln, category, in_kev, score):
    return {
        "category": category,
        "package": ref["name"],
        "version": ref["version"],
        "ecosystem": ref["ecosystem"],
        "parent": ref["parent"],
        "source": ref["source"],
        "vuln_id": vuln.get("id", "?"),
        "cves": cve_ids(vuln),
        "epss": round(score, 4),
        "kev": in_kev,
        "severity": severity_label(vuln),
        "summary": (vuln.get("summary") or "").strip(),
    }


def triage(refs, opener=None, with_kev=True, with_epss=True):
    checkable = [r for r in refs if r["checkable"]]
    warnings = []
    vuln_map = {}
    if checkable:
        try:
            vuln_map = find_vulns(checkable, opener)
        except (urllib.error.URLError, ValueError, OSError) as exc:
            warnings.append("OSV unavailable: %s" % exc)
            vuln_map = {}

    cves = set()
    for vulns in vuln_map.values():
        for vuln in vulns:
            cves.update(cve_ids(vuln))

    kev = set()
    if with_kev and cves:
        try:
            kev = fetch_kev(opener)
        except (urllib.error.URLError, ValueError, OSError) as exc:
            warnings.append("KEV unavailable: %s" % exc)

    epss = {}
    if with_epss and cves:
        try:
            epss = fetch_epss(cves, opener)
        except (urllib.error.URLError, ValueError, OSError) as exc:
            warnings.append("EPSS unavailable: %s" % exc)

    findings = []
    for index, ref in enumerate(checkable):
        for vuln in vuln_map.get(index, []):
            category, in_kev, score = classify(vuln, kev, epss)
            findings.append(_finding(ref, vuln, category, in_kev, score))
    order = {name: i for i, name in enumerate(CATEGORIES)}
    findings.sort(key=lambda f: (order.get(f["category"], 9), -f["epss"],
                                 f["package"], f["vuln_id"]))
    return findings, warnings


# --------------------------------------------------------------------- output
def render(findings, files, packages):
    lines = ["LockTriage %s - dependency triage (OSV + CISA KEV + FIRST EPSS)" % VERSION,
             "=" * 70,
             "Parsed %d package(s) from %s" % (
                 packages, ", ".join(os.path.basename(f) for f in files) or "-"),
             "Vulnerabilities: %d" % len(findings)]
    for category in CATEGORIES:
        group = [f for f in findings if f["category"] == category]
        lines.append("")
        lines.append("%s (%d)" % (category, len(group)))
        if not group:
            lines.append("  -")
            continue
        for item in group:
            cves = " (%s)" % ",".join(item["cves"]) if item["cves"] else ""
            lines.append("  %s@%s  %s" % (item["package"], item["version"],
                                          item["ecosystem"]))
            lines.append("    %s%s  EPSS %.3f  KEV %s  severity %s" % (
                item["vuln_id"], cves, item["epss"],
                "yes" if item["kev"] else "no", item["severity"]))
            lines.append("    pulled in by: %s  (%s)" % (item["parent"], item["source"]))
            if item["summary"]:
                lines.append("    " + item["summary"][:110])
    return "\n".join(lines)


def export_csv(findings):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["category", "package", "version", "ecosystem", "vuln_id",
                     "cves", "epss", "kev", "severity", "parent", "source", "summary"])
    for item in findings:
        writer.writerow([item["category"], item["package"], item["version"],
                         item["ecosystem"], item["vuln_id"],
                         " ".join(item["cves"]), item["epss"],
                         "yes" if item["kev"] else "no", item["severity"],
                         item["parent"], item["source"], item["summary"]])
    return buffer.getvalue()


# ----------------------------------------------------------------------- demo
DEMO_REFS = [
    make_ref("log4j-core", "2.14.1", "Maven", "spring-boot-starter-logging > log4j-core",
             "demo/package-lock.json"),
    make_ref("lodash", "4.17.20", "npm", "express > lodash", "demo/package-lock.json"),
    make_ref("minimist", "1.2.5", "npm", "some-cli > minimist", "demo/package-lock.json"),
    make_ref("golang.org/x/text", "v0.3.0", "Go", "indirect (module graph)", "demo/go.sum"),
]
DEMO_VULNS = {
    0: [{"id": "GHSA-jfh8-c2jp-5v3q", "aliases": ["CVE-2021-44228"],
         "summary": "Remote code execution in Log4j2 (Log4Shell)",
         "database_specific": {"severity": "CRITICAL"}}],
    1: [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"],
         "summary": "Command injection in lodash",
         "database_specific": {"severity": "HIGH"}}],
    2: [{"id": "GHSA-xvch-5gv4-984h", "aliases": ["CVE-2021-44906"],
         "summary": "Prototype pollution in minimist",
         "database_specific": {"severity": "CRITICAL"}}],
    3: [{"id": "GO-2021-0113", "aliases": ["CVE-2021-38561"],
         "summary": "Out-of-bounds read in golang.org/x/text",
         "database_specific": {}}],
}
DEMO_KEV = {"CVE-2021-44228"}
DEMO_EPSS = {"CVE-2021-44228": 0.97, "CVE-2021-23337": 0.136,
             "CVE-2021-44906": 0.008, "CVE-2021-38561": 0.002}


def demo_findings():
    findings = []
    for index, ref in enumerate(DEMO_REFS):
        for vuln in DEMO_VULNS.get(index, []):
            category, in_kev, score = classify(vuln, DEMO_KEV, DEMO_EPSS)
            findings.append(_finding(ref, vuln, category, in_kev, score))
    order = {name: i for i, name in enumerate(CATEGORIES)}
    findings.sort(key=lambda f: (order.get(f["category"], 9), -f["epss"],
                                 f["package"]))
    return findings


# ------------------------------------------------------------------------ CLI
def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="locktriage.py",
        description="Triage dependency vulnerabilities with CISA KEV and FIRST EPSS.")
    parser.add_argument("--version", action="version", version="LockTriage " + VERSION)
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--export", choices=["json", "csv"])
    parser.add_argument("--offline-demo", action="store_true")
    parser.add_argument("--no-fail", action="store_true")
    parser.add_argument("--max-packages", type=int, default=80)
    parser.add_argument("--no-kev", action="store_true")
    parser.add_argument("--no-epss", action="store_true")
    args = parser.parse_args(argv)

    warnings = []
    if args.offline_demo:
        findings = demo_findings()
        files = ["demo/package-lock.json", "demo/go.sum"]
        packages = len(DEMO_REFS)
        warnings.append("DEMO DATA - not a real assessment of your project.")
    else:
        try:
            refs, files = collect_refs(args.path)
        except FileNotFoundError:
            print("path not found: " + args.path, file=sys.stderr)
            return 2
        if not refs:
            print("no supported lockfile found (%s)" % ", ".join(LOCKFILES),
                  file=sys.stderr)
            return 2
        refs = refs[:args.max_packages]
        findings, warnings = triage(refs, with_kev=not args.no_kev,
                                    with_epss=not args.no_epss)
        packages = len(refs)

    for warning in warnings:
        print("warning: " + warning, file=sys.stderr)

    if args.export == "json":
        print(json.dumps({"tool": "locktriage", "version": VERSION,
                          "generated_at": int(time.time()),
                          "packages": packages,
                          "findings": findings}, ensure_ascii=False, indent=2))
    elif args.export == "csv":
        print(export_csv(findings), end="")
    else:
        print(render(findings, files, packages))

    urgent = any(f["category"] == CATEGORIES[0] for f in findings)
    return 0 if (args.no_fail or not urgent) else 1


if __name__ == "__main__":
    sys.exit(main())
