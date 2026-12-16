# Threat Hunting

Writeups from the TryHackMe Threat Hunting Simulator. Each hunt documents the hypothesis, the investigation, and whether it was proven or disproven.

| Scenario | Difficulty | Result | Writeup |
|---|---|---|---|
| Health Hazard | Easy | Hypothesis proven, 322 pts | [Read](health-hazard/HealthHazard.md) |

## Hunt approach

I start from threat intelligence and a hypothesis, then use the SIEM to prove or disprove it. The same sequence keeps every hunt comparable.

```mermaid
flowchart TD
    A[Review threat intel<br/>and the hypothesis] --> B[Turn every IOC<br/>into a SIEM pivot]
    B --> C[Map hosts and event types<br/>stats by ComputerName, EventCode]
    C --> D[Walk the process tree<br/>parent, child, grandchild]
    D --> E[Decode obfuscated commands<br/>and pivot again]
    E --> F[Scope across all hosts]
    F --> G[Report the attack chain<br/>MITRE, full IOCs,<br/>detections, recommendations]
    G --> H[Prove or disprove<br/>the hypothesis]
```

### 1. Review threat intel and the hypothesis
I read the intelligence until I can state the hypothesis: how the attacker got in, what they staged, and what should show up in the logs if it is true.

### 2. Turn every IOC into a SIEM pivot
A package name, a domain, a dropped file, and a registry value each become a search. I do not stop after the first hit.

### 3. Map hosts and event types
Before chasing a lead, I run `stats count by ComputerName, EventCode` so I know which hosts are present and which event types each one has. When every event shares the same `host` value, I filter on `ComputerName`.

### 4. Walk the process tree
I start at the activity in the hypothesis and walk parent, then child, then grandchild, keeping the full command line at each step.

### 5. Decode obfuscated commands and pivot again
Encoded command lines get decoded before the next search. The decoded payload names the follow-on events: DNS queries, file writes, and registry changes.

### 6. Scope across all hosts
I group every IOC hit by host and review network connections so I can say whether the activity stayed on one machine or spread.

### 7. Report the attack chain
The report records MITRE techniques, full IOCs, detections, and recommendations, with command lines and registry paths written out in full.

### 8. Prove or disprove the hypothesis
The hunt ends with a verdict. The evidence either supports the hypothesis or it does not, and the report says which.
