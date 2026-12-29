# Credential attacks

Use for SSH brute force, repeated failed logons and password spraying.

## Check
- Did any attempt succeed? Search for a success from the same address after the failures. This decides everything else.
- Is the source inside or outside the network? Look it up in the asset list.
- One account or many? One points to guessing or a broken service. Many points to spraying.
- For Windows, read the sub-status: `0xC000006A` is a wrong password, `0xC0000064` is an unknown user, `0xC0000234` is a locked account.
- Was a password changed recently? Services often keep using the old one.

## If a login succeeded
- Escalate straight away.
- Recommend disabling the account's sessions and resetting its password.
- Block the source address.
- List everything the account did after the login.

## If nothing succeeded
- Block the source if it is outside the network, then close with a note.
- For a service using an old password, raise a ticket with its owner.

## Record
- Source address, target host, accounts tried, first and last attempt, and whether any succeeded.
