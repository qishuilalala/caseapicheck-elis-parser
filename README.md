# caseapicheck-elis-parser

Zero-dependency JavaScript ES module (`src/engine.mjs`) for decoding personal **myUSCIS (`my.uscis.gov`) ELIS case status JSON** payloads, detecting backend silent updates ("silent touches"), redacting receipt PII before sharing, and auditing **Form N-400 physical presence days** (`INA § 316(a)` 913-day / `INA § 319(a)` 548-day rules) directly in browser or Node.js memory.

- **Live Browser Tool**: [CaseAPICheck — USCIS API Check & Case JSON Decoder](https://caseapicheck.com/)
- **ELIS & NIEM Event Codes Reference**: [35 USCIS Event Codes List (`FTA0`, `FTA1`, `H008`, `IAF`)](https://caseapicheck.com/event-codes)
- **Step-by-Step Guide & HTTP Error Fix**: [How to Check USCIS API Updates Safely](https://caseapicheck.com/how-to-check)
- **N-400 913-Day Presence & CBP I-94 Auditor**: [N-400 Physical Presence Calculator](https://caseapicheck.com/n400-presence-calculator)

> **Unofficial Tool Disclaimer**: `caseapicheck-elis-parser` and [CaseAPICheck](https://caseapicheck.com/) are independent civic developer utilities **not affiliated with USCIS, DHS, or CBP**. Never upload unredacted receipt numbers or USCIS session credentials to third-party servers.

---

## Why This Parser Exists

While signed into `my.uscis.gov`, applicants with electronic `IOE` receipt numbers can view their own raw JSON payload at:

```text
https://my.uscis.gov/account/case-service/api/cases/<RECEIPT>
```

Most third-party trackers require uploading receipt numbers or paywalling timestamp diffs. This module runs 100% locally with zero DOM, `fetch`, cookies, or storage dependencies.

## Quickstart (`Node >= 18` or Browser ESM)

```js
import {
  buildMyUscisEndpoint,
  parseCasePayload,
  analyzeCase,
  diffSnapshots,
  redactCaseForShare,
  parseCbpTravelHistory,
  calculateN400Presence,
} from "./src/engine.mjs";

// 1. Validate a 13-character receipt number (checks IOE vs legacy prefixes)
const endpoint = buildMyUscisEndpoint("ioe0929990001");
// -> { valid: true, isElisIoe: true, url: "https://my.uscis.gov/account/case-service/api/cases/IOE0929990001" }

// 2. Parse & analyze raw myUSCIS JSON locally
const parsed = parseCasePayload(rawJsonString);
if (parsed.ok) {
  const analysis = analyzeCase(parsed.data);
  console.log({
    formType: analysis.formType,
    silentTouchDetected: analysis.silentTouchDetected,
    events: analysis.events.map((e) => `${e.date} ${e.code} (${e.sourceType})`),
  });

  // 3. Mask receipt PII before posting screenshots/logs
  const safeShare = redactCaseForShare(analysis, { maskMode: "prefix" });
  console.log(safeShare.maskedReceipt); // "IOE092XXXXXXX"
}

// 4. Parse CBP I-94 travel rows & compute INA § 316(a) 913-day presence
const trips = parseCbpTravelHistory("2024-06-10 -> 2024-06-24 Canada");
const n400 = calculateN400Presence({
  residentSince: "2021-12-09",
  targetFilingDate: "2026-12-09",
  ruleYears: 5,
  trips: trips.trips,
});
console.log(n400.daysPresent, n400.meetsPresenceRequirement, n400.earliestFilingDate);
```

## Key Capabilities

1. **NIEM vs. Community Event Attribution (`EVENT_CODES`, 35 codes)**:
   - Distinguishes official DHS NIEM schema codes (`IAF`, `BiometricsScheduled`, `BiometricsReuse`, `RFEIssued`, `RFEReceived`, `InterviewScheduled`, `CaseTransferred`, `CaseApproved`) from community-observed internal ELIS routing codes (`FTA0`, `FTA1`, `FTA2`, `H008`, `SA`, `SJ`, `HA`).
   - Clarifies common myths (e.g., `FTA0` / `FTA1` are routine automated file-transfer/database acknowledgements paired with `ackedByAdjudicatorAndCms`, **not** "Failure to Appear").
2. **Silent-Touch Detector (`analyzeCase` / `diffSnapshots`)**:
   - Compares top-level `updatedAtTimestamp` against the latest visible `events[].eventDateTime` (>60s threshold) and computes exact event & adjudicator-flag diffs between saved local snapshots.
3. **USCIS Physical Presence Rules (`calculateN400Presence`)**:
   - Counts both departure and return days as partial days inside the United States (`daysOutside = max(0, daysBetween(departure, return) - 1)`), computes 90-day early filing windows, flags 180-day continuous-residence presumptions & 365-day breaks, and exports RFC-4180 Part 8 CSV.

## Companion Manifest V3 Chrome Extension (Optional)

A minimal helper extension (`activeTab` permission only, zero `<all_urls>`, zero cookie/credential reads) is attached to [Release v1.0.0](https://github.com/qishuilalala/caseapicheck-elis-parser/releases/tag/v1.0.0) (`caseapicheck-chrome-extension-v1.0.0.zip`) to help format your `my.uscis.gov` case API URL in one click.

## Run Tests

```bash
npm test
# Runs 29 zero-dependency unit tests via node --test
```

## License

MIT — Powered by [CaseAPICheck](https://caseapicheck.com/).
