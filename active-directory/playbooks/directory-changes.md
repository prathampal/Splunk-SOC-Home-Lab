# Directory changes

Use for group changes, permission changes, new computer accounts, and key or delegation changes.

## Check
- Who made the change, and does an approved change cover that person, object and time?
- Did the account change something about itself? Administrators rarely add themselves.
- Is it a service account? They should not be editing the directory.
- Use the logon ID to find the machine it came from.
- What else did the same account do in the next 30 minutes?

## If there is no approved change
- Escalate. Permission changes on the domain or AdminSDHolder are critical at any hour.
- Leave the change in place until the incident lead has recorded it, then have it reversed.
- AdminSDHolder is copied onto administrator accounts every hour, so check those accounts too.

## If it matches a change
- Check that the details match, not only the time. Record the number and close.

## Record
- Account, object, what changed, logon ID, source address, and change number if any.
