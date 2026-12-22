#!/usr/bin/env python3
"""Find which Joomla version a site runs, and say whether that version still gets security fixes.

Usage:
    python joomla_version_check.py https://example.com
    python joomla_version_check.py https://example.com --json
    python joomla_version_check.py https://example.com --refresh

It makes a few ordinary GET requests for files that Joomla serves to everyone, reads the version from
the first one that has it, and compares it with the list of Joomla versions below. With --refresh it
first downloads the newest list from Hardtack Security, so you get releases newer than this script.

Check only sites you own or have permission to check.

Exit codes: 0 up to date, 1 an update is waiting, 2 no security fixes for this version,
3 no version found or the site could not be read, 4 wrong usage.

No dependencies: Python 3.10 or newer, standard library only. MIT license.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

TOOL = "joomla-version-check/1.0 (+https://github.com/hardtack-security/joomla-version-check)"
DATA_URL = "https://hardtacksecurity.com/joomla-security/versions.json"
TIMEOUT_SECONDS = 15
MAX_BYTES = 512 * 1024

# Joomla lines and their security support. Sources: joomla.org release announcements. Run with
# --refresh to use the newest copy of this list instead.
VERSIONS = {
    "updated": "2026-12-22",
    "lines": [
        {"major": 6, "fixes": True, "latest": "6.2.2", "min_supported": "6.0.0",
         "page": "https://hardtacksecurity.com/joomla-security/versions/joomla-6"},
        {"major": 5, "fixes": True, "latest": "5.4.12", "min_supported": "5.4.0", "ends": "2027-10-12",
         "page": "https://hardtacksecurity.com/joomla-security/versions/joomla-5"},
        {"major": 4, "fixes": False, "ended": "October 2025",
         "page": "https://hardtacksecurity.com/joomla-security/versions/joomla-4"},
        {"major": 3, "fixes": False, "ended": "17 August 2023",
         "page": "https://hardtacksecurity.com/joomla-security/versions/joomla-3"},
    ],
}

# Files that carry the Joomla version, most reliable first. Joomla 4 and later ship
# langmetadata.xml for the language; Joomla 3 ships en-GB.xml. Their version follows Joomla's.
PROBES = [
    ("administrator/manifests/files/joomla.xml", "Joomla's own manifest"),
    ("language/en-GB/langmetadata.xml", "the English language pack (Joomla 4 and later)"),
    ("language/en-GB/en-GB.xml", "the English language pack (Joomla 3)"),
    ("administrator/language/en-GB/langmetadata.xml", "the administrator language pack"),
]
VERSION_TAG = re.compile(r"<version>\s*(\d+)\.(\d+)\.(\d+)[^<]*</version>", re.I)
GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Joomla', re.I)


def fetch(url: str) -> str | None:
    """The body of a 200 answer as text, or None for any other answer or a network error."""
    request = urllib.request.Request(url, headers={"User-Agent": TOOL, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            if response.status != 200:
                return None
            return response.read(MAX_BYTES).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None


def normalise(site: str) -> str:
    """https://host/path/ for a site address; raises ValueError for anything that is not http(s)."""
    if "://" not in site:
        site = "https://" + site
    parts = urllib.parse.urlsplit(site)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"not a web address: {site}")
    path = parts.path if parts.path.endswith("/") else parts.path + "/"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def find_version(site: str, get=fetch) -> dict:
    """{"version": "x.y.z" or None, "found_in": description, "is_joomla": bool}."""
    base = normalise(site)
    for path, label in PROBES:
        body = get(base + path)
        if body:
            match = VERSION_TAG.search(body)
            if match:
                return {"version": ".".join(match.groups()), "found_in": label, "is_joomla": True}
    home = get(base) or ""
    return {"version": None, "found_in": None, "is_joomla": bool(GENERATOR.search(home))}


def as_tuple(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def judge(version: str, data: dict = VERSIONS) -> dict:
    """The verdict for one version: status (current, update, unsupported, newer), a sentence, a link."""
    major = as_tuple(version)[0]
    line = next((l for l in data["lines"] if l["major"] == major), None)
    oldest = min(l["major"] for l in data["lines"])
    if line is None and major < oldest:
        return {"status": "unsupported", "message": f"Joomla {version} is far past its end of support and gets no security fixes. Move to a Joomla version that does.", "page": None}
    if line is None:
        return {"status": "newer", "message": f"Joomla {version} is newer than this list knows. Run with --refresh, or check joomla.org.", "page": None}
    if not line["fixes"]:
        return {"status": "unsupported", "message": f"Joomla {version}: Joomla {major} has had no security fixes since {line['ended']}. Flaws found since then stay open on this site.", "page": line["page"]}
    latest = line["latest"]
    if as_tuple(version) < as_tuple(line.get("min_supported", f"{major}.0.0")):
        return {"status": "update", "message": f"Joomla {version}: only Joomla {line['min_supported'].rsplit('.', 1)[0]} gets fixes in this line. Update to {latest}.", "page": line["page"]}
    if as_tuple(version) < as_tuple(latest):
        return {"status": "update", "message": f"Joomla {version}: security updates are waiting. Update to {latest}.", "page": line["page"]}
    if as_tuple(version) > as_tuple(latest):
        return {"status": "newer", "message": f"Joomla {version} is newer than the latest release this list knows ({latest}). Run with --refresh.", "page": line["page"]}
    ends = f" Joomla {major} gets fixes until {line['ends']}." if line.get("ends") else ""
    return {"status": "current", "message": f"Joomla {version} is the latest release and gets security fixes.{ends} Keep your extensions updated too.", "page": line["page"]}


EXIT = {"current": 0, "newer": 0, "update": 1, "unsupported": 2}


def refreshed(get=fetch) -> dict:
    """The newest version list, or the built-in one if it cannot be read or does not look right."""
    body = get(DATA_URL)
    try:
        data = json.loads(body or "")
        if isinstance(data.get("lines"), list) and all("major" in l and "fixes" in l for l in data["lines"]):
            return data
    except (ValueError, AttributeError):
        pass
    print("warning: could not read the newest version list, using the built-in one", file=sys.stderr)
    return VERSIONS


def main(argv=None, get=fetch) -> int:
    parser = argparse.ArgumentParser(description="Find a site's Joomla version and whether it still gets security fixes.")
    parser.add_argument("site", help="the site's address, such as https://example.com")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--refresh", action="store_true", help="download the newest version list first")
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return 4 if error.code else 0
    data = refreshed(get) if args.refresh else VERSIONS
    try:
        found = find_version(args.site, get)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 4
    if not found["version"]:
        result = {"site": args.site, "version": None, "status": "not_found",
                  "message": "This looks like a Joomla site, but its version is hidden. That is good practice; check the version in the administrator area under System, System Information." if found["is_joomla"]
                  else "No Joomla version found. The site may not run Joomla, or it hides the files that show the version."}
        code = 3
    else:
        verdict = judge(found["version"], data)
        result = {"site": args.site, "version": found["version"], "found_in": found["found_in"], **verdict}
        code = EXIT[verdict["status"]]
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(result["message"])
        if result.get("found_in"):
            print(f"Version read from {result['found_in']}.")
        if result.get("page"):
            print(f"More: {result['page']}")
    return code


if __name__ == "__main__":
    sys.exit(main())
