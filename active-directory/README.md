# Active Directory home lab

A small, deliberately weak Windows domain, ten detections that catch attacks on it, and a practice site. It sends its logs to the [Splunk lab](../README.md) in this repository.

**[Practise on the site](https://prathampal.github.io/Splunk-SOC-Home-Lab/ad/)**: work 18 alerts from one day of domain controller logs, then close the attacker's routes on a map. Nothing to install.

![The attack map: routes from any staff account to the whole domain](screenshot.png)

## What's in the lab

```
 host-only network 192.168.56.0/24, no internet
 ┌──────────────────────────────┐      ┌───────────────────────────┐
 │ DC01  .10  Windows Server    │◀─────│ OPS-WS04  Windows 11      │
 │ ad.kestrel.test              │      │ signed in as t.nowak      │
 └──────────────┬───────────────┘      └───────────────────────────┘
                │ Universal Forwarder, port 9997
                ▼
 Splunk in Docker on your computer (.1): index=ad, 10 detections, playbooks
```

- **Company:** 22 staff, 7 service accounts, 2 groups and 2 server entries, matching the practice site.
- **Weaknesses:** eight common mistakes that join up into routes to the whole domain. Each one can be added, checked and fixed on its own.
- **Detections:** 10 SPL rules mapped to MITRE ATT&CK, scheduled as Splunk alerts.
- **Playbooks:** what to check, when to escalate and what to write down.

## Try the detections without Windows

Start the [Docker lab](../README.md#run-it), then open the **Active Directory Lab** app in Splunk. The sample day, 15 December 2026, is already loaded.

## Build the domain

You need a computer with about 16 GB of memory, VirtualBox or Hyper-V, and two evaluation downloads from Microsoft: [Windows Server 2025](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025) (or 2022) and [Windows 11 Enterprise](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise). Use English copies. Give each VM 4 GB of memory and 60 GB of disk.

1. **Create both VMs.** Install Windows Server with the desktop. Evaluation servers must be activated online within 10 days, so leave the network on NAT at first and run Windows Update.
2. **Isolate them.** Switch both VMs to one host-only network, 192.168.56.0/24, with your computer at 192.168.56.1. If the network has its own DHCP server, turn it off or keep .10 out of its range. Give the Windows 11 VM the address 192.168.56.20. Take a snapshot of each.
3. **Copy the `setup` folder** to `C:\Lab` on the server. In PowerShell, as administrator:

   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass
   cd C:\Lab
   Get-NetAdapter                                      # find the interface name
   .\01-New-Domain.ps1 -InterfaceAlias 'Ethernet'      # restarts. Run it again, and it restarts once more
   .\02-New-Company.ps1
   .\03-Enable-Auditing.ps1
   .\Set-Weaknesses.ps1 -Action Add
   ```

4. **Join the workstation.** Copy the folder there too, and run `.\Join-Workstation.ps1 -InterfaceAlias 'Ethernet'` as administrator. After the restart, sign in as `KESTREL\t.nowak`.
5. **Take a snapshot of both.** This is the state to come back to.

## Send the logs to Splunk

1. In the repository's `.env`, set `FORWARDER_BIND=192.168.56.1`, then run `docker compose up -d`.
2. On DC01, install the [Splunk Universal Forwarder](https://www.splunk.com/en_us/download/universal-forwarder.html), running as Local System. Copy in [`setup/inputs.conf`](setup/inputs.conf) and [`../windows/outputs.conf`](../windows/outputs.conf), then restart it.
3. In Splunk, install the **Splunk Add-on for Microsoft Windows** from Splunkbase. It turns the XML events into the fields the detections use.
4. Check for data: `index=ad | stats count by host, EventCode`

## Use it

**Set off alerts.** `Invoke-LabEvents.ps1` triggers nine of the ten detections with ordinary Windows commands. It guesses no passwords, and it undoes what it changes in the directory.

```powershell
.\Invoke-LabEvents.ps1 -Part Workstation         # on OPS-WS04, as t.nowak
.\Invoke-LabEvents.ps1 -Part DomainController    # on DC01, as administrator
```

**Fix the domain.** Work out on the [attack map](https://prathampal.github.io/Splunk-SOC-Home-Lab/ad/#map) which two fixes close every route, then make them:

```powershell
.\Set-Weaknesses.ps1 -Action Check
.\Set-Weaknesses.ps1 -Action Fix -Id no-preauth, machine-quota
```

RC4 tickets need a note. Windows updates from 2026 make domain controllers refuse RC4 unless an account allows it by name ([KB5073381](https://support.microsoft.com/kb/5073381)). The lab allows it for `svc_sql` only, as part of its weakness.

## Detections

<!-- detections:start -->
| Detection | ATT&CK | Severity | Playbook |
|---|---|---|---|
| [Computer account created](detections/computer-account-created.spl) | [T1136.002 Domain Account](https://attack.mitre.org/techniques/T1136/002/) | medium | [directory-changes](playbooks/directory-changes.md) |
| [Directory replication by an account that is not a domain controller](detections/directory-replication.spl) | [T1003.006 DCSync](https://attack.mitre.org/techniques/T1003/006/) | critical | [replication-theft](playbooks/replication-theft.md) |
| [Group Policy changed](detections/group-policy-change.spl) | [T1484.001 Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/) | high | [group-policy](playbooks/group-policy.md) |
| [One source failing Kerberos logons for many accounts](detections/kerberos-spray.spl) | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | high | [kerberos-attacks](playbooks/kerberos-attacks.md) |
| [Sign-in key or delegation changed on an account](detections/key-or-delegation-change.spl) | [T1556 Modify Authentication Process](https://attack.mitre.org/techniques/T1556/) | high | [directory-changes](playbooks/directory-changes.md) |
| [Ticket issued without pre-authentication](detections/no-preauth-ticket.spl) | [T1558.004 AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/) | medium | [kerberos-attacks](playbooks/kerberos-attacks.md) |
| [Account added to a privileged group](detections/privileged-group-change.spl) | [T1098.007 Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) | high | [directory-changes](playbooks/directory-changes.md) |
| [Permissions changed on the domain or AdminSDHolder](detections/protected-object-permissions.spl) | [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) | critical | [directory-changes](playbooks/directory-changes.md) |
| [New service installed on a server](detections/service-on-server.spl) | [T1569.002 Service Execution](https://attack.mitre.org/techniques/T1569/002/) | high | [new-service](playbooks/new-service.md) |
| [One account requesting many service tickets](detections/service-ticket-burst.spl) | [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) | high | [kerberos-attacks](playbooks/kerberos-attacks.md) |
<!-- detections:end -->

## Change it

Edit the files in `detections`, `playbooks` or `training`, or the sample day in `../scripts/generate-ad.mjs`. Then run `npm run data && npm run build && npm test` in the repository root.

## What has been tested

- The tests run every detection against the sample day and check that it raises exactly the expected alerts.
- The PowerShell scripts pass a syntax check. **They have not yet been run on a real Windows Server.** Take the snapshots above before you run them.
- The sample events follow the layout of real Windows events, but they are synthetic. Live events carry more fields and may need tuning.
- The Splunk app has not yet been run in Splunk itself.

## Safety

Keep both VMs on a host-only network, and never use these scripts or passwords on a domain anyone relies on. The scripts stop unless they are on a domain controller of `ad.kestrel.test`. Every person and company here is made up.
