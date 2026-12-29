# Web attack

Use when requests look like injection, path traversal or hunting for admin pages.

## Check
- What did the server answer? 403 and 404 mean refused. A 200 or 500 to an attack request needs a closer look.
- Compare response sizes. One answer much larger than the rest may be leaked data.
- Did the same address make other requests that worked?
- Did the web server start any new processes or connections afterwards?

## If something worked
- Escalate with the exact request and response.
- Recommend taking the page offline or blocking the pattern.

## If everything was refused
- Block the address if policy allows, then close with a note. This happens daily on public servers.

## Record
- Source, number of requests, patterns tried, response codes, and any success.
