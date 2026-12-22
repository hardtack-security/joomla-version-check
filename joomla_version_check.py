#!/usr/bin/env python3
"""Find which Joomla and PHP versions a site runs, and how long each still gets security fixes.

Usage:
    python joomla_version_check.py https://example.com
    python joomla_version_check.py https://example.com --php 8.2
    python joomla_version_check.py --php 8.2.37
    python joomla_version_check.py https://example.com --json --refresh

It makes a few ordinary GET requests for files that Joomla serves to everyone, reads the Joomla version
from the first one that has it, and reads the PHP version from the site's response headers when the
server shows it. Most servers hide PHP, which is good practice: then give it yourself with --php. With
--refresh it first downloads the newest support dates from Hardtack Security (Joomla) and php.net (PHP).

Check only sites you own or have permission to check.

Exit codes, the worse of Joomla and PHP: 0 nothing to do, 1 an update is waiting or support ends soon
(within --warn-days, 180 by default), 2 no more security fixes, 3 no version found, 4 wrong usage.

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
from datetime import date

TOOL = "joomla-version-check/1.1 (+https://github.com/hardtack-security/joomla-version-check)"
DATA_URL = "https://hardtacksecurity.com/joomla-security/versions.json"
PHP_DATA_URL = "https://www.php.net/releases/branches.php"
TIMEOUT_SECONDS = 15
MAX_BYTES = 512 * 1024
WARN_DAYS = 180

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

# PHP branches and the day their security fixes stop. Source: php.net/supported-versions.php, read
# 2026-12-22. Any branch older than the oldest one here has ended too.
PHP_VERSIONS = {
    "8.6": {"latest": "8.6.1", "ends": "2030-12-31"},
    "8.5": {"latest": "8.5.14", "ends": "2029-12-31"},
    "8.4": {"latest": "8.4.29", "ends": "2028-12-31"},
    "8.3": {"latest": "8.3.38", "ends": "2027-12-31"},
    "8.2": {"latest": "8.2.37", "ends": "2026-12-31"},
    "8.1": {"latest": "8.1.34", "ends": "2025-12-31"},
    "8.0": {"latest": "8.0.30", "ends": "2023-11-26"},
    "7.4": {"latest": "7.4.33", "ends": "2022-11-28"},
}
PHP_HEADER = re.compile(r"\bPHP/(\d+\.\d+(?:\.\d+)?)", re.I)
PHP_ARGUMENT = re.compile(r"\d+\.\d+(\.\d+)?")
BACKPORTS = "Some Linux systems and hosts add security fixes to an older PHP themselves. If yours does, ask until when."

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


def fetch_php_header(url: str) -> str:
    """The response headers that can name PHP (X-Powered-By and Server), or "" if there are none."""
    request = urllib.request.Request(url, headers={"User-Agent": TOOL, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            headers = response.headers
    except urllib.error.HTTPError as error:
        headers = error.headers
    except (urllib.error.URLError, OSError, ValueError):
        return ""
    return " ".join((headers.get_all("X-Powered-By") or []) + (headers.get_all("Server") or []))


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


def long_date(day: date) -> str:
    return f"{day.day} {day:%B %Y}"


def time_left(ends: str, today: date) -> tuple:
    """(days left, the same in words). The last day still counts as supported, so it has 0 days left."""
    days = (date.fromisoformat(ends) - today).days
    if days < 0:
        return days, "ended"
    if days == 0:
        return days, "today is the last day"
    if days < 60:
        return days, f"{days} day{'s' if days != 1 else ''} left"
    return days, f"about {round(days / 30.44)} months left"


def judge(version: str, data: dict = VERSIONS, today: date | None = None, warn_days: int = WARN_DAYS) -> dict:
    """The Joomla verdict: status (current, ending, update, unsupported, newer), a sentence, a link, and
    days_left when the line has an end date."""
    today = today or date.today()
    verdict = judge_release(version, data)
    line = next((l for l in data["lines"] if l["major"] == as_tuple(version)[0]), None)
    if not line or not line["fixes"] or not line.get("ends"):
        return verdict
    days, words = time_left(line["ends"], today)
    ends = long_date(date.fromisoformat(line["ends"]))
    verdict["days_left"] = max(days, 0)
    if days < 0:
        verdict.update(status="unsupported", message=f"Joomla {version}: security fixes for Joomla {line['major']} ended on {ends}. Move to a newer Joomla.")
        return verdict
    verdict["message"] += f" Joomla {line['major']} gets security fixes until {ends}: {words}."
    if days <= warn_days and verdict["status"] == "current":
        verdict["status"] = "ending"
        verdict["message"] += " Plan the move now."
    return verdict


def judge_php(version: str, branches: dict = PHP_VERSIONS, today: date | None = None, warn_days: int = WARN_DAYS) -> dict:
    """The PHP verdict, in the same shape as judge()."""
    today = today or date.today()
    parts = as_tuple(version)
    name = f"{parts[0]}.{parts[1]}"
    order = sorted(branches, key=as_tuple)
    longer = [b for b in order if time_left(branches[b]["ends"], today)[0] > warn_days and as_tuple(b) > parts[:2]]
    move = "Move to " + ", ".join(f"PHP {b} (fixes until {long_date(date.fromisoformat(branches[b]['ends']))})" for b in longer) + ". Pick one that your Joomla version and extensions support." if longer else ""
    if len(longer) > 1:
        head, _, tail = move.rpartition(", PHP ")
        move = f"{head} or PHP {tail}"
    if name not in branches:
        if parts[:2] < as_tuple(order[0]):
            return {"status": "unsupported", "message": f"PHP {version} is far past its end of support and gets no security fixes from PHP. {move} {BACKPORTS}".replace("  ", " ")}
        return {"status": "newer", "message": f"PHP {version} is not in this list. Run with --refresh, or check php.net/supported-versions.php."}
    branch = branches[name]
    ends = long_date(date.fromisoformat(branch["ends"]))
    days, words = time_left(branch["ends"], today)
    if days < 0:
        return {"status": "unsupported", "days_left": 0, "message": f"PHP {version}: security fixes for PHP {name} ended on {ends}. {move} {BACKPORTS}".replace("  ", " ")}
    message = f"PHP {version}: PHP {name} gets security fixes until {ends}: {words}."
    status = "current"
    if days <= warn_days:
        status = "ending"
        message += f" {move}" if move else ""
    if len(parts) == 3 and parts < as_tuple(branch["latest"]):
        status = "update"
        message += f" An update is waiting: {branch['latest']}. {BACKPORTS}"
    return {"status": status, "days_left": days, "message": message}


def judge_release(version: str, data: dict) -> dict:
    """Whether a Joomla release is the newest in its line, without looking at dates."""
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
    return {"status": "current", "message": f"Joomla {version} is the latest release and gets security fixes. Keep your extensions updated too.", "page": line["page"]}


EXIT = {"current": 0, "newer": 0, "ending": 1, "update": 1, "unsupported": 2}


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


def refreshed_php(get=fetch) -> dict:
    """PHP's own list of branches from php.net, or the built-in one if it cannot be read. A row that does
    not read as a version and a date is skipped (php.net gives PHP 3.0's latest as "3.0.x (latest)")."""
    try:
        rows = json.loads(get(PHP_DATA_URL) or "")
    except ValueError:
        rows = []
    found = {}
    for row in rows if isinstance(rows, list) else []:
        try:
            major, minor = as_tuple(row["branch"])
            ends = date.fromisoformat(row["security_support_end"][:10]).isoformat()
            as_tuple(row["latest"])
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
        found[f"{major}.{minor}"] = {"latest": row["latest"], "ends": ends}
    if found:
        return found
    print("warning: could not read php.net's list, using the built-in one", file=sys.stderr)
    return PHP_VERSIONS


def php_result(args, branches: dict, php_header) -> dict:
    version, found_in = args.php, "the --php option"
    if not version:
        match = PHP_HEADER.search(php_header(normalise(args.site)))
        if not match:
            return {"version": None, "status": "not_found", "message": "PHP version: hidden by the server, which is good practice. Find it in Joomla's administrator area under System, System Information, then run this again with --php."}
        version, found_in = match.group(1), "the site's response headers"
    return {"version": version, "found_in": found_in, **judge_php(version, branches, warn_days=args.warn_days)}


def joomla_result(args, data: dict, get) -> dict:
    found = find_version(args.site, get)
    if found["version"]:
        return {"version": found["version"], "found_in": found["found_in"], **judge(found["version"], data, warn_days=args.warn_days)}
    message = ("This looks like a Joomla site, but its version is hidden. That is good practice; check the version in the administrator area under System, System Information."
               if found["is_joomla"] else "No Joomla version found. The site may not run Joomla, or it hides the files that show the version.")
    return {"version": None, "status": "not_found", "message": message}


def main(argv=None, get=fetch, php_header=fetch_php_header) -> int:
    parser = argparse.ArgumentParser(description="Find a site's Joomla and PHP versions and how long each still gets security fixes.")
    parser.add_argument("site", nargs="?", help="the site's address, such as https://example.com")
    parser.add_argument("--php", metavar="VERSION", help="the PHP version, such as 8.2 or 8.2.37, when the server hides it")
    parser.add_argument("--warn-days", type=int, default=WARN_DAYS, metavar="N", help=f"warn when support ends within N days (default {WARN_DAYS})")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--refresh", action="store_true", help="download the newest support dates first")
    try:
        args = parser.parse_args(argv)
        if not args.site and not args.php:
            parser.error("give a site, --php, or both")
        if args.php and not PHP_ARGUMENT.fullmatch(args.php):
            parser.error("--php needs a version such as 8.2 or 8.2.37")
        if args.warn_days < 0:
            parser.error("--warn-days cannot be negative")
    except SystemExit as error:
        return 4 if error.code else 0
    try:
        if args.site:
            normalise(args.site)
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 4
    joomla = joomla_result(args, refreshed(get) if args.refresh else VERSIONS, get) if args.site else None
    php = php_result(args, refreshed_php(get) if args.refresh else PHP_VERSIONS, php_header)
    codes = [EXIT[r["status"]] for r in (joomla, php) if r and r["status"] in EXIT]
    if args.json:
        print(json.dumps({"site": args.site, **(joomla or {}), "php": php}, indent=2))
    else:
        for result in filter(None, (joomla, php)):
            print(result["message"])
            if result.get("found_in") and result["found_in"] != "the --php option":
                print(f"  Read from {result['found_in']}.")
            if result.get("page"):
                print(f"  More: {result['page']}")
    return max(codes) if codes else 3


if __name__ == "__main__":
    sys.exit(main())
