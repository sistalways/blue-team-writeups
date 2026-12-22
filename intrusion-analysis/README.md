# Intrusion Analysis

Full intrusion reconstructions in Elastic / Kibana, following an attack chain across multiple hosts from initial access to domain compromise.

| Scenario                   | Difficulty | Result                   | Writeup                                                      |
| -------------------------- | ---------- | ------------------------ | ------------------------------------------------------------ |
| Hunt Me II: Typo Squatters | Medium     | Full chain reconstructed | [Read](hunt-me-2-typo-squatters/hunt-me-2-typo-squatters.md) |

## Investigation approach

I start from the first confirmed malicious activity and rebuild the chain in the SIEM. The same sequence keeps every reconstruction comparable.

```mermaid
flowchart TD
    A[Start from the first<br/>confirmed activity] --> B[Follow the parent PID,<br/>not the tool name]
    B --> C[Decode obfuscated activity<br/>and pivot again]
    C --> D[Scope across hosts]
    D --> E[Map the intrusion<br/>Diamond Model, MITRE,<br/>IOCs, detections]
```

### 1. Start from the first confirmed activity

The anchor is the earliest event I can already call malicious: a process, a logon, a file, or an alert. I pivot from that event and its host instead of starting from a hypothesis.

### 2. Follow the parent PID, not the tool name

Renamed and disguised tools still share a parent. I track the implant's parent process ID and treat every child of it as part of the intrusion, whatever the file is named.

### 3. Decode obfuscated activity, then pivot

Encoded commands, scripts, and disguised files get decoded before the next search. Whatever that content names, a host, a tool, a file, or an account, becomes the next pivot.

### 4. Scope across hosts

Once the behaviors are known, I search the other workstations and the domain controller to see how far the attacker reached.

### 5. Map the intrusion and report it

I map adversary, capability, infrastructure, and victim with the Diamond Model, then write the chain with MITRE techniques, IOCs, detections, and recommendations.
