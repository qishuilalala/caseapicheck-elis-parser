# Security & Zero-PII Policy

## Architecture Guarantee
`caseapicheck-elis-parser` (`src/engine.mjs` and `src/n400-engine.mjs`) is strictly verified to have **zero** DOM, `window`, `fetch`, cookie, or persistent storage dependencies. Every unit test in `test/engine.test.mjs` enforces that no network calls or side effects exist inside the parser layer.

## Privacy & Redaction Contract
- **No Unmasked Receipts in Exports**: `redactCaseForShare()` strips names, A-Numbers, street addresses, and raw receipt strings according to the caller's chosen mask mode (`prefix` -> `IOE092XXXXXXX`, `last4` -> `XXXXXXXXX0001`, `full` -> `[REDACTED]`).
- **Official Site Integration**: The hosted browser app at [https://caseapicheck.com/](https://caseapicheck.com/) executes exclusively in browser memory under a strict Content Security Policy with zero `'unsafe-inline'`.

## Reporting Issues
To report a security concern or parser edge case, email `support@caseapicheck.com` without attaching sensitive unredacted USCIS receipts or A-Numbers.
