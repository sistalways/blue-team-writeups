# IOC Enrichment Script

A small command-line tool that enriches indicators of compromise (IOCs) against
**AbuseIPDB** and **VirusTotal**, then prints a defanged summary and an optional
Markdown report.

It automates the manual triage from the
[Account-Blocked Credential Harvest](../../alert-triage/phishing-gcs-credential-harvest/writeup.md)
phishing writeup: instead of opening three browser tabs for the sending IP,
sender domain, and payload URL, one command returns reputation for all of them.

## What it does

- Accepts **IPs, domains, URLs, and file hashes** (MD5/SHA1/SHA256), as arguments,
  from a file (`-f`), or from stdin (`-`).
- **Refangs** defanged input automatically (`46.20.156[.]204`, `hxxps://...`) so you
  can paste straight from a report, and **defangs** everything it prints back.
- Queries **AbuseIPDB** (IPs: abuse score, report count, country, ISP) and
  **VirusTotal** (IP/domain/URL/hash: malicious / suspicious engine counts).
- Prints a per-IOC summary with a one-line triage hint, and can write a Markdown
  table with `-o report.md`.
- Pure Python standard library, no dependencies.

## Setup

Get free API keys from [VirusTotal](https://www.virustotal.com/) and
[AbuseIPDB](https://www.abuseipdb.com/), then export them (never hardcode keys):

```bash
export VT_API_KEY="your_virustotal_key"
export ABUSEIPDB_API_KEY="your_abuseipdb_key"
```

## Usage

```bash
# A few IOCs directly
python3 ioc_enrich.py 46.20.156.204 scopemedia.my.id

# From a file, writing a Markdown report
python3 ioc_enrich.py -f iocs.txt -o report.md

# Paste a defanged IOC from stdin
echo "46.20.156[.]204" | python3 ioc_enrich.py -

# Offline check of the parsing/defang logic (no network, no keys)
python3 ioc_enrich.py --self-test
```

VirusTotal's public API allows roughly 4 requests/minute, so the script sleeps
before each VT call. Tune it with `--vt-delay` (default 15s); set `--vt-delay 0`
if you have a premium key.

## Why "reputation-clean" is not a clearance

When this tool was pointed at the Day 1 phishing IOCs, **every source came back
clean**: AbuseIPDB 0%, VirusTotal 0 detections, the domain unflagged. That email
was still a live credential harvester. Reputation is a *lagging* indicator:

- a **fresh sending IP** has no reports yet,
- a payload on **trusted cloud storage** (`storage.googleapis.com`) inherits the
  provider's good reputation,
- an **aged throwaway domain** dodges newly-registered-domain rules.

So the triage hint this tool prints ("no reputation hits") means *not yet flagged*,
not *safe*. Use it to speed up enrichment, then decide on headers and behavior.

## Files

- `ioc_enrich.py` - the tool
- `iocs.txt` - sample input (the Day 1 phishing IOCs, defanged)
- `requirements.txt` - none (standard library only)
