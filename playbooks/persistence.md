# Persistence and tampering

Use for scheduled tasks, administrator changes and cleared logs.

## Check
- Who made the change, and is there an approved change for it at that time?
- For a task, where is the program stored? User folders are writable without admin rights, so they are suspicious.
- What started the command?
- For a cleared log, look at other sources. Copies already sent to Splunk are still there.
- What happened on the same machine in the hours before?

## If there is no approved change
- Escalate. Clearing logs or adding persistence usually comes after a break-in.
- Recommend isolating the machine and keeping it powered on.
- Search other machines for the same task name, file or account.

## If it matches a change
- Record the change number and close.

## Record
- Machine, account, exact command or event, change number if any, and related alerts.
