# Kerberos attacks

Use for service ticket bursts, tickets without pre-authentication and Kerberos password spraying.

## Check
- Whose machine is the source address? Kerberos events write it as `::ffff:10.10.10.41`, so search with a wildcard in front.
- Would that account need those services? Six services in a few seconds is a tool, not a person.
- Which encryption was used? `0x12` is AES. `0x17` is RC4, which is much faster to guess offline.
- For spraying, did any account get a ticket (4768, status `0x0`) from the same address afterwards?

## If it is not explained
- Escalate a ticket burst or an unlisted account without pre-authentication. The guessing happens offline, so you will see no failed logons.
- Recommend new, long, random passwords for every service account that was requested.
- Watch those service accounts for logons from the same machine.

## If it is explained
- Record the change number or the documented exception, then close.
- Tune for that account and address together, never for the account alone.

## Record
- Source address, requesting account, services or accounts named, encryption type, and first and last time.
