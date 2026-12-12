# Wazuh Home SOC Lab

A self-built home lab for learning SIEM operations end to end: deploying Wazuh, onboarding an endpoint, enabling specific detection sources, and then simulating real attacker techniques to see how they appear as detections — mapped to MITRE ATT&CK where possible.

> This is a personal learning project, built and run entirely in VMware on a home PC. It is not a production deployment, and all activity was carried out against machines I own, inside an isolated virtual network.

## Why I built this

I wanted hands-on experience with a real SIEM pipeline rather than just reading about how one works: deploying the platform, onboarding an agent, enabling log sources, and then generating the actual activity those sources are meant to catch.

## Architecture

```
                 ┌─────────────────────────┐
                 │   Wazuh Server (OVA)     │
                 │   Manager + Indexer +    │
                 │   Dashboard              │
                 │   192.168.178.130        │
                 └───────────┬─────────────┘
                             │  NAT (VMware VMnet8, isolated from host LAN)
          ┌──────────────────┴──────────────────┐
          │                                     │
┌─────────▼────────┐                  ┌─────────▼────────┐
│  Windows 11 VM    │                  │   Kali Linux      │
│  192.168.178.129  │◄─────attacks─────│   192.168.178.128 │
│  Wazuh Agent +    │                  │   Attacker VM     │
│  Sysmon            │                  │                   │
└───────────────────┘                  └───────────────────┘
```

| Component | Role | Notes |
|---|---|---|
| Wazuh Server | SIEM manager, indexer, dashboard | Deployed from the official Wazuh OVA |
| Windows 11 (Evaluation) | Monitored endpoint / target | Wazuh agent + Sysmon (SwiftOnSecurity config) |
| Kali Linux | Attack platform | Source of all simulated attacks |

All VMs run on a shared NAT network (VMware VMnet8), isolated from the host's real home network (confirmed to be a separate subnet). Private IP addresses shown throughout this document (`192.168.178.x`) only exist inside this virtual lab network.

## Setup summary

- Deployed the Wazuh server from the official OVA in VMware Workstation.
- Resolved an AMD/Ryzen CPU virtualization compatibility issue (`cpuid` configuration in the VM's `.vmx` file) required for the OVA to boot on an AMD host.
- Configured all VMs on a shared NAT network, confirmed isolated from the host's real home network.
- Deployed the Wazuh agent on Windows via the dashboard's agent-deployment wizard.
- Installed Sysmon with the SwiftOnSecurity configuration and integrated it with the Wazuh agent via the `Microsoft-Windows-Sysmon/Operational` event channel.
- Configured real-time File Integrity Monitoring (`syscheck`) on a dedicated test directory.

## Detections observed

| # | Technique performed | Command (Kali, unless noted) | Detection | MITRE ATT&CK |
|---|---|---|---|---|
| 1 | Repeated failed Windows logons (local) | Manual failed logon attempts on `win-vm` | Logon failure alert (Event ID 4625) | — |
| 2 | Local discovery commands | `whoami`, `net user` (typed locally on Windows) | Sysmon process-creation alert; revealed `net user` actually spawns `net1.exe` | T1033 / discovery-related |
| 3 | File created / modified / deleted | Manual file operations in `C:\FIM_Test` | Separate FIM "Added" / "Modified" / "Deleted" alerts, each with path and hash | — |
| 4 | File rename | `Rename-Item` on a monitored file | Detected as a **delete** of the old name immediately followed by an **add** of the new name — no dedicated "rename" event | — |
| 5 | Remote SMB authentication | `crackmapexec smb 192.168.178.129 -u test -p "test"` | Successful remote logon alert, classified as a possible pass-the-hash pattern due to NTLM + network logon type | **T1550.002** (Pass the Hash), T1078.002 (Domain Accounts) |
| 6 | Local user creation (persistence) | `net user hacker Password123! /add` (run on Windows after obtaining admin rights) | Sysmon process-creation alert for `net1.exe` | T1087 (rule labeled this as discovery, not creation — see Findings) |
| 7 | Local admin group addition (privilege escalation) | `net localgroup administrators hacker /add` | Sysmon process-creation alert for `net.exe` | T1087, T1059.001 |

## Example: remote authentication, classified as pass-the-hash

- **Rule description:** "Successful Remote Logon Detected - User:\test - NTLM authentication, possible pass-the-hash attack."
- **MITRE technique:** T1550.002 (Pass the Hash), T1078.002 (Domain Accounts)
- **Source IP:** 192.168.178.128 (Kali)
- **Logon type:** 3 (network)

![SMB remote logon detection](./screenshots/smb-remote-logon-detection.png)

## Example: persistence via local account creation and privilege escalation

Sysmon captured both commands with their full command line and parent process:

```
net1 user hacker Password123 /add
net.exe localgroup administrators hacker /add
```

![Persistence - user created](./screenshots/persistence-user-created.png)
![Persistence - admin group added](./screenshots/persistence-admin-group-added.png)

## Example: File Integrity Monitoring

![FIM added](./screenshots/fim-added.png)
![FIM modified](./screenshots/fim-modified.png)
![FIM deleted](./screenshots/fim-deleted.png)

## Findings and challenges

**Detection rule granularity.** Both the `net user ... /add` (account creation) and `net localgroup administrators ... /add` (privilege escalation) commands were matched by Wazuh's built-in rules as generic "discovery" activity rather than being specifically classified as account creation or privilege escalation. This is a useful, real limitation of signature-based rules: they matched on the command pattern (`net user`, `net localgroup`) without distinguishing the `/add` flag's effect. A more complete detection setup would include custom rules in `local_rules.xml` to specifically flag these higher-severity actions.

**Authenticated remote command execution was blocked.** After obtaining valid credentials for a local administrator account, attempts to execute commands remotely via `crackmapexec`'s `-x` flag (testing `wmiexec`/`smbexec`-style execution) succeeded at authentication but never executed the requested command, with no explicit error returned. Diagnosis ruled out Windows Defender (no entries in `Get-MpThreatDetection`) and confirmed account creation/audit policy (`auditpol`) was correctly configured. The most likely cause is Windows' `LocalAccountTokenFilterPolicy` behavior, which strips administrative tokens from local (non-domain) accounts during remote connections — a well-known hardening behavior on modern, fully-patched Windows systems. This is consistent with testing against a current, patched Windows 11 build rather than a deliberately vulnerable target, and highlights the difference between *credential-based* lateral movement (which succeeded and was detected) and *exploitation-based* remote code execution (which requires a genuinely vulnerable target — see Planned work).

## Planned / in progress

- [ ] Build Metasploitable 3 (Windows Server 2008 R2 + Ubuntu 14.04) as a deliberately vulnerable target, to demonstrate true exploitation-based remote code execution (e.g. Jenkins script console, Tomcat Manager default credentials)
- [ ] SQL injection → SSH → root chain against the Metasploitable 3 Linux box
- [ ] Custom Wazuh rules to correctly classify account-creation and privilege-escalation commands (addressing the detection gap noted above)
- [ ] Network-layer detection (Suricata) to make port scans and flood-style attacks visible, since host-based monitoring alone has limited visibility into these

## What I learned

- FIM detects renames as a delete-then-add pair on the old and new paths, rather than a dedicated rename event — a useful pattern to recognize when investigating attacker attempts to disguise a file.
- Sysmon reveals the real process behind common commands (e.g. `net user` launching `net1.exe`), which is valuable for understanding process lineage during investigation.
- Built-in SIEM rules can correctly detect that *something* happened (a command ran) without correctly classifying *what* it means (discovery vs. persistence) — a reminder that out-of-the-box detection rules need tuning for a specific environment.
- Modern, patched Windows systems actively resist common authenticated remote-execution techniques (UAC remote restrictions), which is a real and useful distinction between testing against a hardened system versus a deliberately vulnerable one.

## Disclaimer

All activity in this lab was carried out against machines I own and control, entirely within an isolated virtual network with no path to the host's real network or the internet-facing side of it. No attacks were run against systems outside this lab.
