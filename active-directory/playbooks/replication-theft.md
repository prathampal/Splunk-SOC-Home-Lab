# Directory replication

Use when an account that is not a domain controller replicates the directory.

## Check
- Is it the Entra Connect sync account, coming from the sync server, on its usual schedule? That is expected.
- For anything else, take the logon ID from the event and find the matching 4624 logon. It gives you the source address.
- How did the account get the right? Look for a permission change on the domain just before.

## If it is not the sync account
- Escalate at once and call the incident lead. Treat every password in the domain as stolen.
- Recommend isolating the source machine and disabling the account.
- The `krbtgt` password has to be reset twice, with time for replication in between. Plan this with the directory team.
- Look for logons by administrator accounts from the same address.

## Record
- Account, logon ID, source address, number of requests, and the permission change that allowed it.
