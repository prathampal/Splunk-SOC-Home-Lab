# SOC and Active Directory Home Lab

Two security labs built on Splunk Enterprise, each with a practice site that runs in the browser. Nothing to install to practise.

| Lab | What you do | Practice site | Set it up |
|---|---|---|---|
| **SOC** | Triage 16 alerts from Linux, Windows, network and web logs. 12 detections | [First Shift](https://prathampal.github.io/Splunk-SOC-Home-Lab/) | [Run it](#run-it) |
| **Active Directory** | Follow an attacker through a Windows domain in 18 alerts, then close their routes. 10 detections | [Second Shift](https://prathampal.github.io/Splunk-SOC-Home-Lab/ad/) | [Guide](active-directory/README.md) |

![SOC practice site: a queue of alerts on the left and an investigation on the right](docs/screenshot.png)

![Active Directory practice site: a map of the routes to the whole domain](active-directory/screenshot.png)

The rest of this page covers the SOC lab. The Active Directory lab has [its own guide](active-directory/README.md).

## What's in the SOC lab

```
 attacker ──nmap, hydra──▶ target (weak SSH server)      isolated network, no internet
                              │ auth.log, connections.json
 Windows VM (optional)        ▼
 Sysmon, Security log ──▶  Splunk ◀── sample logs (one full day)
                              │
                 12 detections ─▶ alerts ─▶ playbooks
```

- **Log ingestion:** Linux `auth.log`, connection records, web access logs, DNS, and Windows Security and Sysmon events through a Universal Forwarder.
- **Attack simulation:** Nmap and Hydra from an attacker container. They can only reach the lab's own target.
- **Detections:** 12 SPL rules mapped to MITRE ATT&CK, scheduled as Splunk alerts.
- **Playbooks:** triage checklists that say what to check, when to escalate and what to write down.

## Run it

You need Docker with about 4 GB of free memory, on an x86-64 computer.

```bash
git clone https://github.com/prathampal/Splunk-SOC-Home-Lab.git
cd Splunk-SOC-Home-Lab
cp .env.example .env      # set a password and accept Splunk's terms in this file
docker compose up -d --build
```

Splunk takes a few minutes to start. Then open <http://localhost:8000>, sign in as `admin` and choose **SOC Home Lab**. The dashboard shows the sample day, 14 December 2026, when the time range is **All time**.

Now set off some live alerts:

```bash
docker compose run --rm attacker scan
docker compose run --rm attacker brute-force
```

Within about five minutes, look under **Alerts** and then **Activity > Triggered Alerts**. Work each one with its playbook.

To add Windows logs, follow [windows/README.md](windows/README.md). To stop, run `docker compose down`. Add `-v` to delete the indexed data too.

Splunk's trial licence includes scheduled alerts and lasts 60 days. After that the free licence keeps search and dashboards but not alerting.

## Detections

<!-- detections:start -->
| Detection | ATT&CK | Severity | Playbook |
|---|---|---|---|
| [Account added to local Administrators](detections/admin-group-change.spl) | [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/) | high | [persistence](playbooks/persistence.md) |
| [Many long DNS lookups to one domain](detections/dns-tunnel.spl) | [T1071.004 DNS](https://attack.mitre.org/techniques/T1071/004/) | high | [command-and-control](playbooks/command-and-control.md) |
| [PowerShell started with an encoded command](detections/encoded-powershell.spl) | [T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) | high | [suspicious-powershell](playbooks/suspicious-powershell.md) |
| [Large outbound transfer to one address](detections/large-outbound-transfer.spl) | [T1048 Exfiltration Over Alternative Protocol](https://attack.mitre.org/techniques/T1048/) | high | [command-and-control](playbooks/command-and-control.md) |
| [One source failing against many accounts](detections/password-spray.spl) | [T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | high | [credential-attacks](playbooks/credential-attacks.md) |
| [One source touching many ports](detections/port-scan.spl) | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) | medium | [network-scan](playbooks/network-scan.md) |
| [Scheduled task running from a user folder](detections/scheduled-task-user-path.spl) | [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) | high | [persistence](playbooks/persistence.md) |
| [Windows security log cleared](detections/security-log-cleared.spl) | [T1070.001 Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/) | critical | [persistence](playbooks/persistence.md) |
| [SSH brute force from one source](detections/ssh-brute-force.spl) | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | medium | [credential-attacks](playbooks/credential-attacks.md) |
| [SSH login after repeated failures](detections/ssh-success-after-failures.spl) | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | critical | [credential-attacks](playbooks/credential-attacks.md) |
| [Web attack patterns from one source](detections/web-probing.spl) | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/) | medium | [web-attack](playbooks/web-attack.md) |
| [Repeated failed logons for one Windows account](detections/windows-failed-logons.spl) | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | medium | [credential-attacks](playbooks/credential-attacks.md) |
<!-- detections:end -->

## Change it

You need Node.js 20 or later. There are no packages to install.

| To do this | Edit | Then run |
|---|---|---|
| Add or tune a detection | `detections/*.spl` | `npm run build && npm test` |
| Change the sample day | `scripts/generate-data.mjs` | `npm run data && npm run build && npm test` |
| Change the training alerts or drills | `training/*.json` | `npm run build && npm test` |
| Get sample logs dated in the last 24 hours | nothing | `npm run data:now` |

`npm run build` writes the Splunk alerts, the dashboard, the site's data and the table above. The site itself is the `docs/` folder.

## What has been tested

- The tests run every detection against the sample day and check that it raises exactly the expected alerts.
- They also run the detections on logs recorded from real Nmap and Hydra runs of the lab scripts.
- The tests use `docs/spl.js`, a small SPL engine written for the practice site. It covers the common commands, not all of Splunk.
- The generated Splunk app and the Compose file pass syntax checks, but have not yet been run in Splunk itself.
- The Windows detections have been tested only on sample events, not on a live Windows machine.

## Safety

Run the attack scripts only inside this lab. The target container is weak on purpose: it publishes no ports and its network has no route out. Every company, person and domain in the sample data is made up, and the outside addresses come from ranges reserved for documentation.
