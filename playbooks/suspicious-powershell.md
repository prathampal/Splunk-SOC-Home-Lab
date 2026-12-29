# Suspicious PowerShell

Use when PowerShell starts with an encoded command.

## Check
- Decode the command. It is Base64 over UTF-16 text.
- What started it? Office programs and browsers have no normal reason to start PowerShell.
- Which user ran it? SYSTEM under a management agent is common. A person under Word is not.
- Did it reach the network? Look for DNS and firewall events seconds later.
- What ran next on the same machine?

## If it is malicious
- Escalate and recommend isolating the machine from the network.
- Collect the original document or email, and find who else received it.
- Keep the machine powered on so memory can be collected.

## If it is expected
- Confirm the parent program and script against the approved software list.
- Tune by exact parent path and user. Do not exclude encoded commands as a whole.

## Record
- Machine, user, parent program, decoded command, addresses and files involved.
