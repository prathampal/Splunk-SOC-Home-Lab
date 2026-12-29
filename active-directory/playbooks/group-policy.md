# Group Policy changes

Use when a policy is edited.

## Check
- Which policy is it? `{31B2F340-016D-11D2-945F-00C04FB984F9}` is always the Default Domain Policy.
- Is there an approved change for this policy, by this person, now?
- Did the edit come from that person's own machine? Match the logon ID to a 4624 logon.

## If it is not approved
- Escalate. A policy can run a program on every machine within about two hours.
- Ask the directory team to export the policy and compare it with the last backup before restoring it.

## If it matches a change
- Record the change number and close.

## Record
- Policy, editor, source address, time, and change number if any.
