# TryHackMe SOC Simulator Writeups

Two collections of writeups. Open a folder for the scenarios, or its README for how I work that kind of case.

## [Alert triage](alert-triage/)

Simulated SOC shifts from the [TryHackMe SOC Simulator](https://tryhackme.com/soc-sim): a live alert queue, a SIEM investigation, a true-positive or false-positive verdict, and a case report. Each writeup documents the attack chain, how I triaged every alert type, the result, and what I'd improve next time.

**Approach:** [alert-triage/README.md](alert-triage/README.md)

## [Threat hunts](threat-hunts/)

Hunts from the TryHackMe Threat Hunting Simulator. Each one starts from threat intelligence and a hypothesis, then proves or disproves it in the SIEM.

**Approach:** [threat-hunts/README.md](threat-hunts/README.md)

## Writeups

| Scenario | Type | Difficulty | Key techniques | Result | Link |
|---|---|---|---|---|---|
| Phishing Unfolding | Alert Triage | Medium | T1566.001, T1059.001, T1048.003 | Passed, breach prevented | [Read](alert-triage/phishing-unfolding/phishing-unfolding-writup.md) |
| Health Hazard | Threat Hunt | Easy | T1195.002, T1059.001, T1547.001 | Hypothesis proven, 322 pts | [Read](threat-hunts/health-hazard/HealthHazard.md) |

---

## Tools & Skills
**SIEM:** Splunk (SPL) · **Telemetry:** Sysmon, email logs · **Frameworks:** MITRE ATT&CK · **Skills:** alert triage, log analysis, attack chain reconstruction, Base64/DNS exfiltration analysis, incident reporting

## About Me
- **BS Computer Science (Cybersecurity concentration)**, University of Delaware
- **CompTIA Security+**
- **CompTIA CySA+**
- **Microsoft Certified: Security Operations Analyst (SC-200)**
- **TryHackMe Security Analyst Level 1 (SAL1)**, professional certification
- **TryHackMe SOC Level 1**, training path
