# Phishing Triage: "Account Blocked" Credential Harvest via Google Cloud Storage

| | |
|---|---|
| **Source** | Reported email (Gmail), analyzed from raw headers |
| **Vector** | Spearphishing link (credential harvesting) |
| **Verdict** | **True Positive** |
| **MITRE** | T1566.002 (Phishing: Spearphishing Link) |
| **Tools** | Gmail "Show original", manual header analysis, Base64 decode, urlscan.io, VirusTotal, AbuseIPDB |

## Summary
A bulk phishing email claimed the recipient's account was blocked and their "photos and videos" would be deleted unless they renewed a free subscription. The body linked to a credential-harvesting page hosted on Google Cloud Storage. SPF and DKIM both passed, and all three reputation lookups (AbuseIPDB, urlscan.io, VirusTotal) came back clean. The lesson: both facts are traps. Auth passed for the attacker's own throwaway domain, and reputation was clean because the campaign was fresh and the payload rode on trusted Google infrastructure. Header and behavioral analysis caught it anyway. Verdict: true positive.

## 1. Sender and authentication
| Field | Value | Read |
|---|---|---|
| From (display) | `girish.sista777` | Spoofs the recipient's own username to look familiar |
| From (actual) | `xkymunn@kesjqjex.dg8f.scopemedia[.]my.id` | Random mailbox on a throwaway `.my.id` subdomain |
| Return-Path | `return-xmzessd@dg8f.scopemedia[.]my.id` | Matches the attacker domain, not any real brand |
| SPF | **pass** (IP `46.20.156[.]204`) | Passes for the attacker's own domain only |
| DKIM | **pass** (`@kesjqjex.dg8f.scopemedia[.]my.id`) | Signed by the attacker's own domain |
| HELO / rDNS | `m.customerservice.macys.com` for `scopemedia[.]my.id` | Mismatched, Macy's-looking hostname on an unrelated domain |
| To | `me@aol.com` + `Precedence: bulk` | Real recipient hidden in the envelope; mass-mailed |

**Why SPF/DKIM "pass" does not mean safe:** these checks only prove the sending domain was not spoofed. An attacker who registers their own domain can pass both. The useful question during triage is *which* domain passed, here a random `.my.id` subdomain with no relationship to any service the user has.

## 2. Social engineering
Subject: *"We have blocked your account (emoji) Your photos and videos will be deleted ... (emoji) Renew your free subscription now!"* It pairs a fake authority ("we have blocked your account"), a loss-based deadline (photos deleted), and urgency (renew now) with scare emojis, standard phishing pressure to make the user click before thinking.

## 3. Payload
The HTML body (Base64-encoded) contained a link to a page on Google Cloud Storage:

```
hxxps://storage.googleapis[.]com/uniqueswse/erkermcsdasda.html#<per-recipient token>
```

Three variants appeared with different fragment tokens, consistent with automated, per-recipient tracking. Attackers abuse trusted cloud hosting (Google Cloud Storage) so the link looks legitimate and slips past domain-reputation filters; the fragment after `#` typically carries a token or the victim's address to pre-fill the fake login. The page was not visited directly; it was inspected with urlscan.io and VirusTotal.

## 4. IOCs (defanged)
| Type | Indicator |
|---|---|
| Sending IP | `46.20.156[.]204` |
| Sender domain | `dg8f.scopemedia[.]my.id` (and subdomain `kesjqjex.dg8f.scopemedia[.]my.id`) |
| Payload URL | `hxxps://storage.googleapis[.]com/uniqueswse/erkermcsdasda.html` |

## 5. Reputation enrichment (and why it did not catch it)
I enriched all three indicators. Every source came back clean, which is itself the finding: live phishing often has no reputation yet.

| Indicator | Source | Result | Why it is clean |
|---|---|---|---|
| `46.20.156[.]204` | AbuseIPDB | 0% abuse, "Low Risk," not in database (Dora Telekomunikasyon, Turkey, AS48737) | Fresh sending IP with no reports yet |
| `hxxps://storage.googleapis[.]com/uniqueswse/erkermcsdasda.html` | urlscan.io | "No classification"; main IP is Google LLC | The malicious object is hosted on legitimate Google Cloud Storage, so domain reputation is useless here |
| `scopemedia[.]my.id` | VirusTotal | 0 / 92 vendors; domain ~2 years old | Aged, low-profile domain, so "newly registered domain" rules would miss it too |

![AbuseIPDB result](screenshots/01-abuseipdb-ip.png)
![urlscan.io result](screenshots/02-urlscan-payload.png)
![VirusTotal result](screenshots/03-virustotal-domain.png)

**Takeaway:** reputation is a supporting signal, not a verdict. This email passed authentication and had a clean reputation on every indicator, yet the header analysis (auth passing for an unrelated throwaway domain, display-name spoofing, HELO/rDNS mismatch, a credential page on raw cloud storage, and urgency) made the verdict obvious.

> Automated with the [IOC enrichment tool](../../tools/ioc-enrichment/README.md).

> **Automated re-check (next day).** Re-running the same indicators through the [IOC enrichment tool](../../tools/ioc-enrichment/README.md) returned a shifted picture: VirusTotal now flags the payload URL as malicious (5/93 engines) and the sending IP as suspicious, while AbuseIPDB still shows the IP at 0%. Engines that had not classified the campaign at triage time had done so within a day. This is reputation catching up, and it confirms the point: the time to catch this was at triage, on the headers and behavior, not by waiting for reputation to agree.

## 6. Verdict and recommendations
**True Positive, credential-harvesting phishing (T1566.002).**

- **Containment:** block the sender domain and the sending IP at the mail gateway; block/sinkhole the payload URL path; search the mail logs for other recipients of the same campaign (same sender domain, subject pattern, or payload host).
- **User:** if anyone clicked and entered credentials, reset those credentials and revoke sessions.
- **Detection:** reputation and newly-registered-domain rules would all miss this (clean IP, aged domain, trusted payload host), so lean on behavioral signals: authentication passing for a sender domain unrelated to any brand the user deals with, display name equal to the recipient's own username, and inbound links to raw cloud-storage object URLs (e.g. `storage.googleapis.com/...html`) that render a login form.
- **Do not** click the link or the HTTP `List-Unsubscribe` link, which would confirm the address is live.

## What I practiced
Reading raw headers, interpreting SPF/DKIM/DMARC results correctly (pass is not trust), spotting display-name spoofing and HELO/rDNS mismatch, safely decoding a Base64 body to extract links without executing them, and turning the findings into IOCs and containment actions.
