# Add a Windows endpoint

The Docker lab covers Linux and network logs. For live Windows logs, add a Windows 10 or 11 virtual machine. Microsoft offers evaluation copies.

1. Create the VM on a host-only network, so it can reach your computer and nothing else. Take a snapshot.
2. In `.env`, set `FORWARDER_BIND` to your computer's address on that network, then run `docker compose up -d` again.
3. In the VM, install [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) with a configuration such as [SwiftOnSecurity's](https://github.com/SwiftOnSecurity/sysmon-config): `sysmon64.exe -accepteula -i sysmonconfig.xml`
4. Install the [Splunk Universal Forwarder](https://www.splunk.com/en_us/download/universal-forwarder.html), then copy in `inputs.conf` and `outputs.conf` from this folder. Change the address in `outputs.conf`.
5. The forwarder needs permission to read the Security and Sysmon logs. Run its service as Local System if either is missing.
6. In Splunk, install the **Splunk Add-on for Microsoft Windows** and the **Splunk Add-on for Sysmon** from Splunkbase. They turn the XML events into the fields the detections use, such as `TargetUserName`, `IpAddress` and `CommandLine`.
7. Restart the forwarder and check for data: `index=windows | stats count by host, EventCode`
8. Run `generate-test-events.ps1` as administrator to set off three detections safely.
