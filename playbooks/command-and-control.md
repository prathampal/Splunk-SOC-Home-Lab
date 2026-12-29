# Command and control, and data leaving

Use for unusual DNS traffic and large outbound transfers.

## Check
- Is the destination on the approved services list?
- Is the timing normal? Compare with the schedule of backups and other jobs.
- For DNS, look for long random names, many unique names and TXT records to one domain.
- Which process or user is behind it? Pivot to other alerts on the same machine.
- How much data left, and from which machine?

## If it is not approved
- Escalate and recommend isolating the machine.
- Block the domain and address across the network.
- Find out what data the machine could reach. Legal or privacy teams may need to know.

## If it is approved
- Close it and tune by source and destination together.

## Record
- Source, destination, amount of data, start and end, and related alerts.
