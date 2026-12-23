# Blue Team Writeups

Hands-on SOC writeups by Girish Sista: triaging alerts, hunting threats, and reconstructing intrusions in a SIEM, each written so another analyst could follow the investigation end to end.

Three collections of writeups. Open a folder for the scenarios, or its README for how I work that kind of case.

## [Alert triage](alert-triage/)

Simulated SOC shifts from the [TryHackMe SOC Simulator](https://tryhackme.com/soc-sim): a live alert queue, a SIEM investigation, a true-positive or false-positive verdict, and a case report. Each writeup documents the attack chain, how I triaged every alert type, the result, and what I'd improve next time.

**Approach:** [alert-triage/README.md](alert-triage/README.md)

## [Threat hunts](threat-hunts/)

Hunts from the TryHackMe Threat Hunting Simulator. Each one starts from threat intelligence and a hypothesis, then proves or disproves it in the SIEM.

**Approach:** [threat-hunts/README.md](threat-hunts/README.md)

## [Intrusion analysis](intrusion-analysis/)

Full intrusion reconstructions in Elastic / Kibana, following an attack chain across multiple hosts from initial access to domain compromise.

**Approach:** [intrusion-analysis/README.md](intrusion-analysis/README.md)

## Writeups

| Scenario                                                     | Type               | Difficulty | Key techniques                             | Result                     | Link                                                                            |
| ------------------------------------------------------------ | ------------------ | ---------- | ------------------------------------------ | -------------------------- | ------------------------------------------------------------------------------- |
| Phishing Unfolding                                           | Alert Triage       | Medium     | T1566.001, T1059.001, T1048.003            | Passed, breach prevented   | [Read](alert-triage/phishing-unfolding/phishing-unfolding-writeup.md)           |
| Account-Blocked Credential Harvest (Phishing Email Analysis) | Alert Triage       | Medium     | T1566.002                                  | True Positive              | [Read](alert-triage/phishing-gcs-credential-harvest/writeup.md)                 |
| Health Hazard                                                | Threat Hunt        | Easy       | T1195.002, T1059.001, T1547.001            | Hypothesis proven, 322 pts | [Read](threat-hunts/health-hazard/HealthHazard.md)                              |
| Hunt Me II: Typo Squatters                                   | Intrusion Analysis | Medium     | T1204.002, T1003.001, T1550.002, T1003.006 | Full chain reconstructed   | [Read](intrusion-analysis/hunt-me-2-typo-squatters/hunt-me-2-typo-squatters.md) |

## Tools

| Tool | What it does | Link |
|---|---|---|
| IOC Enrichment | Enriches IPs, domains, URLs, and hashes against AbuseIPDB and VirusTotal; refangs/defangs automatically | [tools/ioc-enrichment](tools/ioc-enrichment/README.md) |

---

## Tools & Skills

**SIEM:** Splunk (SPL), Elastic / Kibana (KQL) · **Telemetry:** Sysmon, Windows Security logs, email logs · **Frameworks:** MITRE ATT&CK, Diamond Model · **Skills:** alert triage, threat hunting, attack-chain reconstruction, Base64/DNS exfiltration analysis, pass-the-hash and DCSync analysis, LSASS dump analysis, incident reporting, email header analysis, SPF/DKIM/DMARC interpretation, IOC enrichment (AbuseIPDB / urlscan / VirusTotal), Python, API automation

## About Me

- **BS Computer Science (Cybersecurity concentration)**, University of Delaware
- **CompTIA Security+**
- **CompTIA CySA+**
- **Microsoft Certified: Security Operations Analyst (SC-200)**
- **TryHackMe Security Analyst Level 1 (SAL1)**, professional certification
- **TryHackMe SOC Level 1**, training path