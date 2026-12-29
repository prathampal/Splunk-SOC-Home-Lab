# New service on a server

Use when a service is installed on a server or domain controller.

## Check
- What is the program and where is it stored? A random name in the Windows folder is a bad sign.
- Who installed it, and from which address? Match the logon ID to a 4624 logon.
- Is there a software change planned for that server?

## If it is not explained
- Escalate. On a domain controller, treat the whole domain as taken over.
- Do not delete the service or its file. They are evidence.
- Recommend isolating the source machine first, since the attacker works from there.

## If it is explained
- Check the program's path matches the product, record the change and close.

## Record
- Server, service name, program path, installing account, source address, and change number if any.
