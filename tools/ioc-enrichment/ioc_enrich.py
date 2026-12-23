#!/usr/bin/env python3
"""
ioc_enrich.py - Enrich indicators of compromise (IOCs) against reputation sources.

Takes IPs, domains, URLs, and file hashes; queries AbuseIPDB and VirusTotal;
prints a defanged summary and (optionally) writes a Markdown report.

Built to automate the manual triage from the "Account-Blocked Credential Harvest"
phishing writeup: given the sending IP, sender domain, and payload URL, it returns
reputation in one command instead of three browser tabs.

API keys are read from environment variables, never hardcoded:
    export VT_API_KEY="your_virustotal_key"
    export ABUSEIPDB_API_KEY="your_abuseipdb_key"

Usage:
    python3 ioc_enrich.py 46.20.156.204 scopemedia.my.id
    python3 ioc_enrich.py -f iocs.txt -o report.md
    python3 ioc_enrich.py --self-test        # offline: checks parsing/defang logic
    echo "46.20.156[.]204" | python3 ioc_enrich.py -      # reads defanged IOCs from stdin

Free-tier friendly: VirusTotal public API allows ~4 requests/min, so the script
sleeps between VT calls (tune with --vt-delay). AbuseIPDB covers IPs only.
"""
import argparse
import ipaddress
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VT_BASE = "https://www.virustotal.com/api/v3"

HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")


# ---------- defang / refang ----------
def refang(ioc: str) -> str:
    """Turn a defanged IOC back into a real one so it can be queried."""
    s = ioc.strip().strip("<>").strip()
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    s = s.replace("[:]", ":").replace("[://]", "://")
    s = s.replace("hxxps", "https").replace("hxxp", "http")
    s = s.replace("[at]", "@").replace("[@]", "@")
    return s


def defang(ioc: str) -> str:
    """Make an IOC safe to print/share (non-clickable)."""
    s = ioc.replace("http", "hxxp")
    s = s.replace("://", "[://]")
    # defang the last dot of a bare domain/IP and dots in hostnames
    s = s.replace(".", "[.]")
    return s


# ---------- type detection ----------
def ioc_type(ioc: str) -> str:
    s = refang(ioc)
    if HASH_RE.match(s):
        return "hash"
    if "/" in s or s.lower().startswith(("http://", "https://")):
        return "url"
    try:
        ipaddress.ip_address(s)
        return "ip"
    except ValueError:
        pass
    if "." in s and " " not in s:
        return "domain"
    return "unknown"


# ---------- HTTP ----------
def _get(url: str, headers: dict, params: dict = None):
    if params:
        url = url + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode()), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}"
    except Exception as e:  # noqa: BLE001
        return None, str(e)


# ---------- AbuseIPDB ----------
def enrich_abuseipdb(ip: str, key: str) -> dict:
    data, err = _get(
        ABUSEIPDB_URL,
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
    )
    if err:
        return {"source": "AbuseIPDB", "error": err}
    d = data.get("data", {})
    return {
        "source": "AbuseIPDB",
        "abuse_score": d.get("abuseConfidenceScore"),
        "total_reports": d.get("totalReports"),
        "country": d.get("countryCode"),
        "isp": d.get("isp"),
        "usage": d.get("usageType"),
    }


# ---------- VirusTotal ----------
def _vt_url_id(url: str) -> str:
    # VT v3 uses url-safe base64 of the URL, no padding
    import base64
    return base64.urlsafe_b64encode(url.encode()).decode().strip("=")


def enrich_virustotal(ioc: str, itype: str, key: str) -> dict:
    headers = {"x-apikey": key}
    if itype == "ip":
        endpoint = f"{VT_BASE}/ip_addresses/{ioc}"
    elif itype == "domain":
        endpoint = f"{VT_BASE}/domains/{ioc}"
    elif itype == "url":
        endpoint = f"{VT_BASE}/urls/{_vt_url_id(ioc)}"
    elif itype == "hash":
        endpoint = f"{VT_BASE}/files/{ioc}"
    else:
        return {"source": "VirusTotal", "error": "unsupported type"}
    data, err = _get(endpoint, headers=headers)
    if err:
        return {"source": "VirusTotal", "error": err}
    attr = data.get("data", {}).get("attributes", {})
    stats = attr.get("last_analysis_stats", {})
    total = sum(v for v in stats.values() if isinstance(v, int))
    return {
        "source": "VirusTotal",
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "total_engines": total,
        "reputation": attr.get("reputation"),
    }


# ---------- orchestration ----------
def enrich_one(ioc_raw: str, vt_key, abuse_key, vt_delay) -> dict:
    ioc = refang(ioc_raw)
    itype = ioc_type(ioc)
    result = {"ioc": ioc, "defanged": defang(ioc), "type": itype, "findings": []}
    if itype == "unknown":
        result["findings"].append({"source": "-", "error": "could not classify"})
        return result
    if itype == "ip" and abuse_key:
        result["findings"].append(enrich_abuseipdb(ioc, abuse_key))
    if vt_key:
        if vt_delay:
            time.sleep(vt_delay)
        result["findings"].append(enrich_virustotal(ioc, itype, vt_key))
    if not vt_key and not (itype == "ip" and abuse_key):
        result["findings"].append({"source": "-", "error": "no API key available for this type"})
    return result


def verdict(result: dict) -> str:
    """One-word triage hint. Clean reputation is NOT a clearance - see note in README."""
    mal = sus = 0
    score = None
    if all("error" in f for f in result["findings"]):
        return "not checked (no data)"
    for f in result["findings"]:
        if f.get("malicious"):
            mal += f["malicious"]
        if f.get("suspicious"):
            sus += f["suspicious"]
        if f.get("abuse_score") is not None:
            score = f["abuse_score"]
    if mal > 0:
        return "MALICIOUS"
    if sus > 0 or (score is not None and score >= 25):
        return "SUSPICIOUS"
    return "no reputation hits (verify behaviorally)"


# ---------- rendering ----------
def render_console(results):
    for r in results:
        print(f"\n[{r['type'].upper()}] {r['defanged']}")
        for f in r["findings"]:
            if "error" in f:
                print(f"    {f['source']:<12} error: {f['error']}")
            elif f["source"] == "AbuseIPDB":
                print(f"    AbuseIPDB    score={f['abuse_score']}%  reports={f['total_reports']}  "
                      f"{f.get('country')}  {f.get('isp')}  ({f.get('usage')})")
            elif f["source"] == "VirusTotal":
                print(f"    VirusTotal   malicious={f['malicious']}  suspicious={f['suspicious']}  "
                      f"of {f['total_engines']} engines  reputation={f.get('reputation')}")
        print(f"    => {verdict(r)}")


def render_markdown(results) -> str:
    lines = ["# IOC enrichment report", "",
             "| IOC (defanged) | Type | AbuseIPDB | VirusTotal | Triage hint |",
             "|---|---|---|---|---|"]
    for r in results:
        abuse = vt = "-"
        for f in r["findings"]:
            if f.get("source") == "AbuseIPDB" and "error" not in f:
                abuse = f"{f['abuse_score']}% ({f['total_reports']} reports, {f.get('country')})"
            if f.get("source") == "VirusTotal" and "error" not in f:
                vt = f"{f['malicious']}/{f['total_engines']} malicious"
        lines.append(f"| `{r['defanged']}` | {r['type']} | {abuse} | {vt} | {verdict(r)} |")
    lines += ["", "_Reputation-clean is not a clearance: fresh campaigns and payloads on "
              "trusted infrastructure (e.g. cloud storage) often score clean. Verify behaviorally._"]
    return "\n".join(lines)


# ---------- self-test (offline) ----------
def self_test() -> int:
    cases = [
        ("46.20.156[.]204", "ip"),
        ("hxxps://storage.googleapis[.]com/uniqueswse/x.html", "url"),
        ("dg8f.scopemedia[.]my.id", "domain"),
        ("44d88612fea8a8f36de82e1278abb02f", "hash"),
        ("2001:4860:4860::8888", "ip"),
    ]
    ok = True
    print("Offline self-test (type detection + refang/defang):")
    for raw, expected in cases:
        got = ioc_type(raw)
        status = "OK " if got == expected else "FAIL"
        if got != expected:
            ok = False
        print(f"  [{status}] {raw:<45} -> {got} (expected {expected}); refang={refang(raw)}")
    print("Self-test", "passed" if ok else "FAILED")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="Enrich IOCs against AbuseIPDB and VirusTotal.")
    ap.add_argument("iocs", nargs="*", help="IOCs to enrich (IP, domain, URL, hash). Use - for stdin.")
    ap.add_argument("-f", "--file", help="read IOCs from a file, one per line")
    ap.add_argument("-o", "--output", help="write a Markdown report to this path")
    ap.add_argument("--json", action="store_true", help="also print raw JSON results")
    ap.add_argument("--vt-delay", type=float, default=15.0,
                    help="seconds to sleep before each VirusTotal call (free tier ~4/min; default 15)")
    ap.add_argument("--self-test", action="store_true", help="run offline logic checks and exit")
    args = ap.parse_args()

    if args.self_test:
        sys.exit(self_test())

    iocs = list(args.iocs)
    if args.file:
        with open(args.file) as fh:
            iocs += [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
    if "-" in iocs:
        iocs.remove("-")
        iocs += [ln.strip() for ln in sys.stdin if ln.strip()]
    if not iocs:
        ap.error("no IOCs given (pass them as arguments, with -f FILE, or - for stdin)")

    vt_key = os.environ.get("VT_API_KEY")
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY")
    if not vt_key and not abuse_key:
        print("WARNING: neither VT_API_KEY nor ABUSEIPDB_API_KEY is set; "
              "export at least one. Running type-detection only.\n", file=sys.stderr)

    results = [enrich_one(i, vt_key, abuse_key, args.vt_delay) for i in iocs]
    render_console(results)
    if args.json:
        print("\n" + json.dumps(results, indent=2))
    if args.output:
        with open(args.output, "w") as fh:
            fh.write(render_markdown(results) + "\n")
        print(f"\nMarkdown report written to {args.output}")


if __name__ == "__main__":
    main()
