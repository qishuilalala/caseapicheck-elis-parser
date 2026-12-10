# caseapicheck-elis-parser

Zero-dependency JavaScript ES modules (`src/engine.mjs` & `src/n400-engine.mjs`) for decoding personal **myUSCIS (`my.uscis.gov`) ELIS case status JSON** payloads across **52 verified NIEM 5.0 & ELIS codes**, detecting silent backend updates (`updatedAtTimestamp` touches), extracting inter-event dwell deltas (`+Xd`), redacting receipt PII before sharing, and auditing **Form N-400 physical presence days** (`INA § 316(a)` 913-day / `INA § 319(a)` 548-day rules) strictly in browser or Node.js memory.

- **Live Browser Decoder (5 Languages)**: [CaseAPICheck (EN)](https://caseapicheck.com/) · [ES](https://caseapicheck.com/es/) · [ZH](https://caseapicheck.com/zh/) · [JA](https://caseapicheck.com/ja/) · [KO](https://caseapicheck.com/ko/)
- **52 Verified ELIS & NIEM 5.0 Event Codes**: [caseapicheck.com/event-codes](https://caseapicheck.com/event-codes)
- **Step-by-Step Guide & HTTP Error Fix**: [caseapicheck.com/how-to-check](https://caseapicheck.com/how-to-check)
- **N-400 913-Day Presence & CBP I-94 Auditor**: [caseapicheck.com/n400-presence-calculator](https://caseapicheck.com/n400-presence-calculator)

> **Unofficial Civic Tool Disclaimer**: `caseapicheck-elis-parser` and [CaseAPICheck](https://caseapicheck.com/) are independent open-source utilities **NOT affiliated with USCIS, DHS, or CBP**. Never upload unredacted receipt numbers or USCIS session cookies to third-party servers.

---

## 1. Internal myUSCIS API Endpoints Comparison

While signed into `https://my.uscis.gov` (with 2FA) in the same browser session, electronic `IOE` receipts expose three complementary internal GET JSON endpoints:

| Endpoint URL Pattern | Key Fields Returned | Best Use Case |
| --- | --- | --- |
| `https://my.uscis.gov/account/case-service/api/cases/{RECEIPT}` | `updatedAtTimestamp`, `events[]`, `notices[]`, `evidenceRequests[]`, adjudicator flags | **Primary payload** for silent-touch detection, event dwell timing, and CaseAPICheck decoding |
| `https://my.uscis.gov/account/case-service/api/case_status/{RECEIPT}` | `currentActionCode`, `currentActionCodeDate`, `statusTitle`, `historicalCaseStatuses` | Quick action-code and public-facing status headline check |
| `https://my.uscis.gov/secure-messaging/api/case-service/receipt_info/{RECEIPT}` | `jurisdiction`, `jurisdictionDescription` (service center / field office code) | Check office transfer / jurisdiction (USCIS periodically omits this on newer IOE receipts) |

---

## 2. Troubleshooting HTTP 401, 403, Null, and Non-IOE Responses

| Symptom | Root Cause | Exact Browser Fix |
| --- | --- | --- |
| `HTTP 401` or `{"data":null,"error":{"status":"401"...}}` | `my.uscis.gov` session expired or unauthenticated | Sign in again (2FA) at `my.uscis.gov`, see your case card, then reload the API tab |
| `HTTP 403` | Cross-origin fetch blocked or mismatched tab session | Open the generated API URL directly in the address bar of the logged-in browser profile |
| HTML login page pasted instead of JSON | Unauthenticated redirect returned login HTML | Re-authenticate on `my.uscis.gov` and ensure page begins with `{"data":` before copying |
| `data: null` with `MSC`, `LIN`, `EAC`, `SRC`, or `WAC` prefix | Legacy paper-system receipts lack granular ELIS JSON logs | Normal USCIS behavior; only digital ELIS `IOE` receipts expose rich event logs |

---

## 3. Verified 52 USCIS ELIS & DHS NIEM 5.0 Event Codes Reference

Every entry separates verified DHS NIEM 5.0 vocabulary (44 codes) from consistent ELIS community logs (8 codes):

| Code | Stage | Attribution | Meaning & Summary | Myth Check |
| --- | --- | --- | --- | --- |
| `AALB` | Intake | NIEM Official | **Received at the Lockbox** — NIEM 5.0 intake code confirming a paper packet reached a USCIS Lockbox facility. | Early intake scan milestone; adjudication has not started yet. |
| `IAF` | Intake | NIEM Official | **Receipt Letter Emailed** — NIEM 5.0 definition: RECEIPT LETTER EMAILED. ELIS logged initial filing receipt confirmation. | Often misread online as 'Intake Application Filed'; it simply marks routine receipt confirmation. |
| `AAB` | Intake | NIEM Official | **Received - Fingerprint Fee** — NIEM 5.0 intake code logging receipt and validation of the biometrics fee. | Routine payment milestone; biometrics scheduling happens separately. |
| `ABA` | Intake | NIEM Official | **Received, Fee Waived** — NIEM 5.0 intake code indicating the filing was accepted with a fee waiver. | Fee waiver acceptance only; merits review occurs later. |
| `AA0` | Intake | NIEM Official | **Attorney Attached (G-28)** — NIEM 5.0 code AA0 (listed under AAO ATTORNEY ATTACHED) linking Form G-28 counsel to the file. | NIEM encodes this with digit zero (AA0); confirms legal representative link in ELIS. |
| `AF` | Intake | NIEM Official | **Rejected** — NIEM 5.0 intake code indicating the filing package was rejected at intake (e.g. fee or signature). | Intake rejection returns an unfiled packet; distinct from a merits denial (EA/H016). |
| `FN` | Biometrics | NIEM Official | **Fingerprint / Agency Checks Ordered** — NIEM 5.0 code logged when USCIS orders initial fingerprint or agency background checks. | Internal check order; wait for FNA/IMAF or reuse confirmation for ASC instructions. |
| `FNA` | Biometrics | NIEM Official | **Fingerprint Appointment Notice Ordered** — NIEM 5.0 code indicating an ASC biometrics notice was ordered for generation. | Notice generation precedes physical mail; check Documents tab for the PDF. |
| `IMAF` | Biometrics | NIEM Official | **Fingerprint Appointment Notice Sent** — NIEM 5.0 code logged when USCIS dispatches the ASC biometrics appointment notice. | Download your Form I-797C notice PDF in myUSCIS Documents for date and ASC location. |
| `IMAG` | Biometrics | Community Log | **Biometrics Appointment Generated / Scheduled** — Community-observed ELIS event paired with ASC biometrics slot booking and notice PDF. | Frequently appears alongside IMAF/FNA when an ASC slot is booked. |
| `FNB` | Biometrics | NIEM Official | **Fingerprints Taken** — NIEM 5.0 code confirming ASC captured applicant fingerprints and photograph. | Does not trigger immediate interview or approval; cases often wait silently afterward. |
| `FNC` | Biometrics | NIEM Official | **FD-258 Sent to FBI** — NIEM 5.0 code showing fingerprint cards or digital prints were routed to the FBI. | Standard FBI fingerprint check step; wait for FNG/FNH completion. |
| `FNG` | Biometrics | NIEM Official | **Fingerprint Processing Complete - Ident** — NIEM 5.0 code meaning FBI fingerprint processing finished with a record match. | Indicates an existing record hit returned for officer review; not an automatic denial. |
| `FNH` | Biometrics | NIEM Official | **Fingerprint Processing Complete - Non-Ident** — NIEM 5.0 code meaning FBI fingerprint processing completed with no match (clear). | Routine fingerprint clearance; case proceeds to adjudication queues. |
| `FTA0` | Review | NIEM Official | **Database Checks Received** — NIEM 5.0 definition: DATABASE CHECKS RECEIVED. Routine background/database screening ping. | NOT 'Failure to Appear' (which is FL) and NOT 'File Transfer'. Multiple FTA0 events are normal. |
| `FTA1` | Review | Community Log | **Secondary / Supervisory Review Database Check** — Community-observed ELIS review refresh seen post-intake, post-interview, or post-RFE. | NOT 'Failure to Appear' (FL) and NOT just early intake; often paired with ackedByAdjudicatorAndCms. |
| `IP` | Review | NIEM Official | **Transfer Notice Sent** — NIEM 5.0 code logged when USCIS issues a transfer notice between offices or centers. | Usually workload balancing across NBC, service centers, or field offices. |
| `FOA` | Review | NIEM Official | **File Transfer Ordered (Processing Not Suspended)** — NIEM 5.0 code ordering A-file or case transfer while adjudication stays active. | Processing is NOT suspended (unlike FOB). |
| `FT` | Review | NIEM Official | **Processing Hold Lifted** — NIEM 5.0 code confirming a prior processing hold or suspension was cleared. | Clears hold state; watch updatedAtTimestamp for next adjudication action. |
| `HC` | Review | NIEM Official | **Investigative Report / Agency Checks Received** — NIEM 5.0 code logged when external investigative or agency security checks return. | Internal clearance receipt; public status text often stays unchanged. |
| `HD` | Review | NIEM Official | **Correspondence Received** — NIEM 5.0 code logging incoming correspondence or inquiry attached to the file. | Confirms receipt of correspondence; not an approval or RFE. |
| `IG` | Review | NIEM Official | **Duplicate Notice Sent** — NIEM 5.0 code indicating USCIS generated and sent a duplicate copy of a notice. | Check myUSCIS Documents for the re-issued PDF. |
| `IH` | Review | NIEM Official | **Amended Notice Sent** — NIEM 5.0 code indicating USCIS issued a corrected or amended notice. | Review the amended PDF in Documents carefully for corrected dates or terms. |
| `FOB` | Hold | NIEM Official | **File Transfer Ordered (Processing Suspended)** — NIEM 5.0 code ordering physical/electronic transfer while suspending active adjudication. | Temporary suspension awaiting file arrival; lifted once FT or a later milestone posts. |
| `HB` | Hold | NIEM Official | **Notice Returned as Undeliverable** — NIEM 5.0 code meaning USPS returned an official USCIS notice as undeliverable. | Urgent: verify mailing address / file AR-11 and download the notice PDF in myUSCIS Documents. |
| `IK` | Evidence | NIEM Official | **Request for Additional Evidence (RFE) Sent** — NIEM 5.0 code: REQUEST FOR ADDITIONAL EVIDENCE SENT. Formal RFE issued. | URGENT action item (NOT routine queue): check Documents tab for Form I-797E and strict deadline. |
| `IKA` | Evidence | Community Log | **Initial Evidence Request (RFIE/RFE) Sent** — Community-observed ELIS code matching issuance of an initial/additional evidence request. | URGENT: open myUSCIS Documents immediately for the RFE/RFIE PDF and response deadline. |
| `IKE` | Evidence | NIEM Official | **Initial Evidence Requested via E-Filing System** — NIEM 5.0 code for an initial evidence request issued electronically inside ELIS. | Check actionRequired and Documents tab immediately for upload instructions and deadline. |
| `HA` | Evidence | NIEM Official | **Response to Request Notice Received** — NIEM 5.0 code confirming USCIS received your RFE or NOID response packet. | Evidence response logged (NOT an administrative hold); case returns to review queue. |
| `II` | Evidence | NIEM Official | **Notice of Intent to Deny (NOID) Sent** — NIEM 5.0 code warning USCIS intends to deny unless rebutted before a strict short deadline. | Critical deadline (often 30 days); download PDF immediately and consider immigration counsel. |
| `IO` | Evidence | NIEM Official | **Reopening Notice Sent** — NIEM 5.0 code issued when USCIS sends a reopening notice on a previously decided case. | Check Documents tab and updatedAtTimestamp closely for new deadlines or actions. |
| `IR` | Evidence | NIEM Official | **Revocation Notice Sent** — NIEM 5.0 code indicating a revocation notice or intent-to-revoke notice was sent. | Serious adverse notice; check Documents tab immediately and consult qualified counsel. |
| `FH` | Interview | NIEM Official | **Placed in Interview Queue** — NIEM 5.0 code: PLACE IN INTERVIEW QUE. Case entered the field-office interview queue. | Queued for scheduling; actual date appears only after FJ/IM notice generation. |
| `FHB` | Interview | NIEM Official | **Ready for Interview Scheduling** — NIEM 5.0 code confirming pre-interview checks cleared and the file awaits a slot. | Wait times still depend on local field office backlog. |
| `FJ` | Interview | NIEM Official | **Interview Scheduled / Notice Ordered** — NIEM 5.0 code: INTERVIEW SCHEDULED/NOTICE ORDERED. Field office scheduled an interview. | Not a vague routing log; check Documents tab for Form I-797C date and address. |
| `IM` | Interview | NIEM Official | **Interview Notice Sent** — NIEM 5.0 code confirming USCIS sent the official interview appointment notice. | Download the Form I-797C PDF in Documents if paper mail has not arrived. |
| `FKA` | Interview | NIEM Official | **Interview Descheduled** — NIEM 5.0 code logged when a scheduled interview is cancelled or descheduled. | Does not always mean denial; occurs on reschedules and interview waivers too. |
| `FKB` | Interview | NIEM Official | **Interview Cancelled by Request** — NIEM 5.0 code indicating interview cancellation following an applicant or office request. | Watch for FM reschedule or new notice PDF. |
| `FM` | Interview | NIEM Official | **Interview Rescheduled** — NIEM 5.0 code indicating a cancelled/postponed interview received a new slot. | Verify new date and time in the updated Form I-797C PDF. |
| `FL` | Interview | NIEM Official | **Failed to Appear (Interview or ADIT)** — NIEM 5.0 code: FAILED TO APPEAR FOR INTERVIEW OR ADIT PROCESSING. | THIS is the real Failure to Appear code (NOT FTA0/FTA1); check notice immediately. |
| `DA` | Decision | NIEM Official | **Approved / Notice Ordered** — NIEM 5.0 definition: APPROVED/NOTICE ORDERED. Approval recorded and notice queued. | Verify the official Approval Notice PDF in Documents and watch closed flag. |
| `DB` | Decision | NIEM Official | **Approved & Certified / Notice Ordered** — NIEM 5.0 definition: APPROVED & CERTIFIED/NOTICE ORDERED. | Check Documents tab for the certified approval notice. |
| `H008` | Decision | Community Log | **Case Approved / Decision Rendered** — Community-observed ELIS approval code logged when an officer renders an approval. | NOT an internal hold! Note: a July 22–23, 2026 USCIS glitch briefly flashed H008 on unapproved cases—always verify an Approval PDF in Documents. |
| `SA` | Decision | Community Log | **Status Adjusted / Approval Milestone** — Community-observed ELIS milestone commonly logged at status adjustment or approval. | Confirm with official notice PDF in Documents and closed flag. |
| `EA` | Decision | NIEM Official | **Denial Notice Ordered** — NIEM 5.0 definition: DENIAL NOTICE ORDERED. Adverse denial decision recorded. | Adverse decision (NOT evidence upload!). Check Documents immediately for Form I-290B / N-336 deadlines. |
| `EB` | Decision | NIEM Official | **Denial & Certification Notice Ordered** — NIEM 5.0 definition: DENIAL & CERTIFICATION NOTICE ORDERED. | Adverse certified denial; review notice PDF urgently with qualified counsel. |
| `H016` | Decision | Community Log | **Case Terminated / Denied** — Community-observed ELIS code indicating termination or denial (counterpart to H008). | Verify the written decision notice PDF in myUSCIS Documents immediately. |
| `IT` | Decision | NIEM Official | **Withdrawal Acknowledgment Notice Sent** — NIEM 5.0 code confirming USCIS acknowledged withdrawal and sent closing notice. | Withdrawals close the filing; verify notice PDF in Documents. |
| `FP` | Decision | NIEM Official | **ADIT Processing Requested After Approval** — NIEM 5.0 code initiating post-approval ADIT / card-production processing. | Post-approval fulfillment step leading toward IN or card delivery. |
| `IN` | Decision | NIEM Official | **ADIT Notice Sent** — NIEM 5.0 code confirming temporary evidence / ADIT notice was dispatched. | Check Documents tab for instructions or notice details. |
| `LEE` | Decision | Community Log | **Card / Document Picked Up by USPS** — Community-observed ELIS fulfillment code when USPS picks up the produced card. | Watch myUSCIS or USPS Informed Delivery for tracking updates. |
| `LED` | Decision | Community Log | **Card / Document Delivered by USPS** — Community-observed ELIS fulfillment code when USPS confirms card delivery. | Check your mailbox and verify card details once received. |

---

## 4. Form N-400 Physical Presence Rules (Part 8 / Legacy Part 9)

- **Statutory Thresholds**: `INA § 316(a)` requires **913 days** in the 5-year window; `INA § 319(a)` requires **548 days** in the 3-year spouse window. Early filing opens **90 calendar days** before anniversary (`INA § 334(a)`).
- **USCIS Day Counting**: Both departure day and return day count as physically present in the U.S.: `daysOutside = Math.max(0, daysBetween(depart, return) - 1)`. Same-day cross-border trips count as `0` days outside.
- **Continuous Residence Triggers**: Single trips **180–364 days** trigger a rebuttable presumption of disrupted continuous residence; **≥ 365 days** automatically break continuous residence unless an exception applies.
- **Edition Compatibility**: On current Form N-400 editions (`04/01/24`+), international travel appears in **Part 8**; on pre-2024 editions it appeared in **Part 9**.

---

## 5. Quickstart (`Node >= 18` or Browser ESM)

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

const endpoint = buildMyUscisEndpoint("ioe0929990001");
const parsed = parseCasePayload(rawJsonString);
if (parsed.ok) {
  const analysis = analyzeCase(parsed.data);
  const safeShare = redactCaseForShare(analysis, { maskMode: "prefix" }); // "IOE092XXXXXXX"
}
```

## Run Tests

```bash
npm test
# Runs 37 zero-dependency tests (DOM/storage-free verification + ELIS + N-400)
```

## Companion Manifest V3 Chrome Extension

Minimal `activeTab`-only helper extension (`caseapicheck-chrome-extension-v1.0.0.zip`, zero cookies/credentials read) is attached in Releases.

## License

MIT — Powered by [CaseAPICheck](https://caseapicheck.com/).
