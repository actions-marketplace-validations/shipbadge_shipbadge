# M4 checklist (UI port)

Carry these into the ported pages. They are facts about what the service stores, so the public text
must match the code.

## Privacy page must state

- Scan logs pair a **pseudonymous keyed hash of the visitor's IP address** (an HMAC; the address
  itself is never stored or logged) with the **hostname** that was scanned, for **14 days**.
- **Reports are cached for up to 10 minutes** (served again to anyone who scans the same site's home
  page in that window) and **stored for up to 2 days** before they are purged. Reports contain
  redacted previews of any secrets found, never full values.
- Request counters per client and per network (IPv4 /24, IPv6 /48) are kept for the current and the
  previous UTC day.

## UI behaviour

- Show a "cached" label with the time (`cachedAt`) when the response has `cached: true`.
- Handle the daily limit (`RATE_LIMITED`, "try again tomorrow") and the short burst limit
  (`RATE_LIMITED_BURST`, "wait a few seconds") with different wording.
- Handle `SCANNER_BUSY` (503, `Retry-After`) and a non-JSON 403 from the managed firewall.
