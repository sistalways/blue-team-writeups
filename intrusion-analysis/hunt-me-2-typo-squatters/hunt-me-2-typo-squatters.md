# Hunt Me II: Typo Squatters

| | |
|---|---|
| **Platform** | TryHackMe (Hunt Me II: Typo Squatters) |
| **SIEM** | Elastic / Kibana |
| **Type** | Multi-host intrusion reconstruction |
| **Telemetry** | Sysmon, Windows Security logs, PowerShell Script Block / Module logging (Event IDs 4103, 4104, 800) |
| **Tools** | Elastic / Kibana (KQL), process-tree pivoting by parent PID |
| **MITRE** | T1204.002 · T1059.001 · T1105 · T1003.001 · T1036 · T1555.003 · T1550.002 · T1003.006 · T1021 |

## Scenario
A user installed what looked like 7-Zip but was a typo-squatted installer. From that single execution I reconstructed the full chain in Elastic: PowerShell tooling downloaded from attacker infrastructure, an LSASS dump disguised as a log file, browser credential theft, pass-the-hash movement to a second workstation, and finally a DCSync of domain hashes. The investigation moved across two hosts, WKSTN-03 (initial) and WKSTN-02 (lateral), and ended at the domain admin account.

## Investigation approach
1. **Start from the known-bad execution.** The typo-squatted installer gave me a first process and host (WKSTN-03). From there I pivoted on the installer's process ID.
2. **Follow the parent PID, not the tool name.** The attacker renamed and disguised tools, so I tracked the implant's **parent process ID** (4188 on WKSTN-03, 4220 on WKSTN-02) and treated every child of it as part of the intrusion, whatever it was named.
3. **Decode PowerShell, then pivot.** Script Block and Module logging (4103/4104/800) exposed the downloaded tooling and the credential-access commands; each new indicator became the next search.
4. **Scope across hosts.** Once I had the behaviors, I searched both workstations and the domain controller to find how far the attacker reached.

### Key searches (KQL)
Follow the implant's children by parent PID:
```
process.parent.pid: 4188 and host.name: "WKSTN-03"
```
Find the credential-access commands in PowerShell logs (DCSync leaves `aes256_hmac` in the decrypted script content):
```
event.code: (4103 or 4104 or 800) and powershell.script_block_text: *aes256_hmac*
```
Count suspicious file-creation activity (Sysmon Event ID 11) by process, to surface the dropped payload:
```
winlog.event_id: 11 and process.name: "bomb.exe"
```

## Attack chain

| Stage | Activity | MITRE |
|---|---|---|
| Initial access | User ran a typo-squatted 7-Zip installer on WKSTN-03 | T1204.002 |
| Execution / ingress | PowerShell ran `Invoke-PowerExtract`, downloading `pwrex.ps1` from `206.189.34[.]218` | T1059.001, T1105 |
| Credential access | NanoDump dumped LSASS, output disguised as `C:\Windows\Temp\trash.evtx` | T1003.001, T1036 |
| Credential access | SharpChrome stole browser-stored credentials (dropped as `chrome.exe` in a user Downloads folder) | T1555.003 |
| Lateral movement | Pass-the-hash with Invoke-SharpKatz / Mimikatz to WKSTN-02 | T1550.002 |
| Credential access | DCSync pulled domain hashes (`aes256_hmac` in PowerShell logs) | T1003.006 |

## Diamond Model of Intrusion Analysis
I mapped the intrusion to the Diamond Model to show how the four parts connect: who attacked, with what, from where, and against whom. Each edge is something I could pivot on during the investigation.

| Vertex | What I found |
|---|---|
| **Adversary** | Unattributed external actor. The goal was credential theft and domain-wide access, based on the LSASS dump, browser credential theft, pass-the-hash and DCSync. All tooling was public offensive tooling, which points to an opportunistic, credential-focused actor rather than a custom toolset. |
| **Capability** | Typo-squatted 7-Zip installer (T1204.002); `Invoke-PowerExtract` / `pwrex.ps1` (T1059.001, T1105); NanoDump LSASS dump disguised as `trash.evtx` (T1003.001, T1036); SharpChrome (T1555.003); Invoke-SharpKatz / Mimikatz pass-the-hash (T1550.002); DCSync (T1003.006). |
| **Infrastructure** | The typo-squatted 7-Zip download site, and `206.189.34[.]218`, which hosted `pwrex.ps1`. |
| **Victim** | Workstations WKSTN-03 and WKSTN-02; user accounts anna.jones (WKSTN-02) and james.cromwell; and the domain admin account SSF\itadmin, whose credentials were stolen via DCSync. |

### How the edges helped the investigation
- **Capability to Infrastructure:** the PowerShell download command pointed to `206.189.34[.]218`. In a real environment I would search proxy and firewall logs for every other host that contacted that IP.
- **Capability to Victim:** following the implant's parent process ID tied every later tool back to the same intrusion and showed which hosts were affected.
- **Adversary to Capability:** the attacker used only public tools, so existing detections for them apply. LSASS access by an unexpected process and DCSync from a non-domain-controller host are the two highest-value detections to build from this.

## IOCs
- `206.189.34[.]218` (hosted `pwrex.ps1`)
- `pwrex.ps1`, `trash.evtx` (disguised LSASS dump), `bomb.exe`
- Typo-squatted 7-Zip installer

## What I'd improve / recommend
- **Detections:** alert on LSASS handle access by non-system processes, on `aes256_hmac` / DCSync-style replication from a non-DC host, and on PowerShell downloading from raw IP addresses.
- **Response:** reset credentials for every affected account (anna.jones, james.cromwell) and the SSF\itadmin domain admin, since DCSync means domain hashes are compromised. Isolate WKSTN-03 and WKSTN-02.
- **Hardening:** application allowlisting would have blocked the typo-squatted installer at initial access; LSASS protection (Credential Guard / RunAsPPL) would have hindered the dump.
