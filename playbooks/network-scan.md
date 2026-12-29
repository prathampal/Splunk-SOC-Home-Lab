# Network scan

Use when one source touches many ports.

## Check
- Is the source an approved scanner, and is it inside its scheduled window?
- Which machines and ports did it reach? Allowed connections matter more than blocked ones.
- What process on the source did it? Look for new programs around the start time.
- Did the source log in to anything it found?

## If it is not approved
- Escalate. A scan from inside the network can mean a compromised machine or a person testing limits.
- Recommend isolating the source while its owner is contacted by phone or in person.

## If it is approved
- Close it and tune by the scanner's address and its schedule.

## Record
- Source, targets, number of ports, connections allowed, and the process that ran it.
