# caseapicheck-elis-parser

Zero-dependency JavaScript ES modules (`src/engine.mjs` & `src/n400-engine.mjs`) for decoding personal **myUSCIS (`my.uscis.gov`) ELIS case status JSON** payloads across **42 event codes**, detecting silent backend updates (`updatedAtTimestamp` touches), extracting inter-event dwell deltas (`+Xd`), redacting receipt PII before sharing, and auditing **Form N-400 physical presence days** (`INA § 316(a)` 913-day / `INA § 319(a)` 548-day rules) strictly in browser or Node.js memory.

- **Live Browser Decoder (5 Languages)**: [CaseAPICheck (EN)](https://caseapicheck.com/) · [ES](https://caseapicheck.com/es/) · [ZH](https://caseapicheck.com/zh/) · [JA](https://caseapicheck.com/ja/) · [KO](https://caseapicheck.com/ko/)
- **42 ELIS & NIEM Event Codes Reference**: [caseapicheck.com/event-codes](https://caseapicheck.com/event-codes)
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

## 3. Complete 42 USCIS ELIS Event & Action Codes Reference

Every entry separates official DHS NIEM schema semantics from community-observed internal routing logs:

| Code | Stage | Attribution | Meaning & Summary | Myth Check |
| --- | --- | --- | --- | --- |
| `IAF` | Intake | NIEM Official | **Intake Application Filed** — Initial ELIS intake record confirming the e-filed or scanned packet entered the digital case ledger. | Routine filing milestone. It does not mean an adjudicator has reviewed the merits yet. |
| `I001` | Intake | Community Log | **Initial Intake Processing** — Early intake queue marker observed after receipt generation and initial fee/form validation. | Automated system step; does not signal an approval or RFE. |
| `C001` | Intake | Community Log | **Case Record Created in ELIS** — Backend case shell initialized or linked across service center tracking databases. | Often appears alongside early receipt syncs; harmless if repeated during system migration. |
| `FTA0` | Review | Community Log | **Pre-Adjudication / Background Check Update** — Frequently observed in ELIS logs during initial security/background screening or early file routing. | Despite the letters 'FTA', this is NOT 'Failure to Appear'. Multiple FTA0 timestamps usually reflect automated background-check or queue pings. |
| `FTA1` | Intake | Community Log | **Automated Intake / Database Check Acknowledged** — Routine early ELIS intake and background-database check marker commonly paired with ackedByAdjudicatorAndCms. | NOT 'Failure to Appear'. In ELIS JSON, FTA1 and ackedByAdjudicatorAndCms are routine early intake acknowledgements and do not indicate a missed appointment. |
| `FTA2` | Review | Community Log | **Secondary Background / Routing Check** — Community-observed follow-up routing or automated check recorded after initial intake or biometrics. | Also NOT 'Failure to Appear'. Typically precedes queue movement to a field office or adjudicator. |
| `BiometricsRequested` | Biometrics | NIEM Official | **Biometrics Requested** — USCIS system requested an Application Support Center (ASC) biometrics appointment or fingerprint check. | Wait for the generated notice or BiometricsScheduled event for the actual appointment date. |
| `BiometricsScheduled` | Biometrics | NIEM Official | **Biometrics Appointment Scheduled** — ASC biometrics appointment slot has been booked and a notice PDF is typically generated. | Check the Documents tab in myUSCIS if the paper notice has not arrived in the mail yet. |
| `BiometricsReuse` | Biometrics | NIEM Official | **Previously Captured Biometrics Reused** — USCIS determined existing fingerprints and photo on file satisfy biometrics requirements for this filing. | No ASC visit is needed unless USCIS later issues a separate scheduling notice. |
| `BiometricsCompleted` | Biometrics | NIEM Official | **Biometrics Captured / Completed** — ASC confirmed fingerprint and photograph capture; case moves toward background check completion. | Completing biometrics does not guarantee an immediate interview or approval; cases often sit quietly afterward. |
| `B001` | Biometrics | Community Log | **Biometrics Queue / Fingerprint Action** — Community-observed backend biometrics processing marker logged around ASC scheduling or FBI fingerprint return. | Normal biometrics pipeline code; check noticesCount or events for whether an appointment or reuse notice was issued. |
| `F001` | Biometrics | Community Log | **Fingerprint / File Check Logged** — Backend code commonly reported around fingerprint clearance or initial file verification. | Internal milestone only; does not change the public status banner by itself. |
| `IK` | Review | Community Log | **Initial Case Queue / Intake Routing** — Community-observed routing code indicating the case was placed into an active processing or review queue. | Seeing IK without a public status change simply reflects internal queue placement. |
| `IKA` | Review | Community Log | **Queue Assignment / Adjudication Readiness** — Observed when a file transitions from initial intake checks into an officer or field-office review pool. | Does not guarantee immediate officer action; wait times still vary by service center or field office. |
| `SA` | Review | Community Log | **Supervisory / Secondary Review Action** — Community-reported code appearing when a case undergoes secondary, supervisory, or quality-assurance touch. | Can appear on routine approvals as well as holds; it is not automatically adverse. |
| `FJ` | Review | Community Log | **File / Adjudication Action Logged** — Community-observed ELIS backend code often appearing shortly before or around officer review milestones. | Exact internal label is unpublished by USCIS; treat only as evidence of backend file activity. |
| `CaseTransferred` | Review | NIEM Official | **Case Transferred Between Offices** — Jurisdiction moved from one service center, lockbox, or National Benefits Center to another office. | Transfers are routinely used for workload balancing and do not necessarily indicate a problem. |
| `RFEIssued` | Evidence | NIEM Official | **Request for Evidence (RFE) Issued** — USCIS issued a formal Request for Evidence requiring additional documentation by the stated deadline. | Check actionRequired and the Documents tab immediately; missing an RFE deadline risks denial. |
| `RFEReceived` | Evidence | NIEM Official | **Response to RFE Received** — USCIS logged receipt of your RFE response and returned the case to the adjudicator review queue. | Processing times after RFEReceived vary widely depending on whether the file is at a service center or field office. |
| `RE` | Evidence | Community Log | **Evidence Request Action** — Community-observed short backend code associated with Request for Evidence generation or processing. | Verify whether evidenceRequestsCount > 0 or a new notice PDF is present in your myUSCIS Documents tab. |
| `EA` | Evidence | Community Log | **Evidence Acknowledged / Added to File** — Community-observed marker when unsolicited evidence or an RFE response is indexed into the digital file. | Uploading unsolicited evidence is logged here, though officers review it at their discretion. |
| `NOIDIssued` | Evidence | NIEM Official | **Notice of Intent to Deny (NOID) Issued** — Formal warning that USCIS intends to deny unless rebutted with compelling evidence by the strict deadline. | More serious than an RFE and typically carries a shorter 30-day response window; review the notice PDF urgently. |
| `InterviewScheduled` | Interview | NIEM Official | **Interview Scheduled** — Field office scheduled an in-person interview and generated the appointment notice. | If interview notice has not arrived by mail, download it from myUSCIS Documents before the interview date. |
| `InterviewCancelled` | Interview | NIEM Official | **Interview Cancelled / Descheduled** — Previously scheduled interview was cancelled or postponed by USCIS (or waived in eligible categories). | Do not assume denial; USCIS sometimes cancels interviews when waiving them for I-485/I-751 or rescheduling. |
| `H008` | Hold | Community Log | **Internal Hold / Pending Background or Visa Availability** — Community-observed hold marker frequently seen during extended security checks, A-file wait, or visa retrogression. | H008 does not mean denial; it indicates the file is paused awaiting an external clearance, physical file, or visa number. |
| `HA` | Hold | Community Log | **Administrative / File Hold Action** — Community-observed hold or suspense code logged while a case awaits internal routing or external verification. | May clear silently without a public status update once the underlying dependency resolves. |
| `CaseReopened` | Hold | NIEM Official | **Case Reopened / Motion Logged** — Previously closed or denied record reopened for further review or correction. | Monitor updatedAtTimestamp and notices closely for new RFE or interview actions. |
| `DA` | Decision | Community Log | **Decision / Approval Action Logged** — Community-observed decision-stage marker often seen around final adjudication or notice generation. | Wait for CaseApproved, CardProduced, or an official notice PDF in Documents to confirm the exact outcome. |
| `D1` | Decision | Community Log | **Primary Decision Milestone** — Community-observed adjudication sign-off code commonly seen right before approval or card production. | Not an official public status; check closed flag and official notices before celebrating. |
| `D2` | Decision | Community Log | **Post-Decision Fulfillment / Dispatch** — Community-observed code following decision sign-off during notice printing or card fulfillment. | Typically followed by CardProduced or CardMailed for card-bearing benefits. |
| `CaseApproved` | Decision | NIEM Official | **Case Approved** — Adjudicator approved the underlying immigration benefit application or petition. | Approval notice and any associated card production happen in separate post-decision steps. |
| `CardProduced` | Decision | NIEM Official | **Card Was Produced** — Secure document facility printed and encoded the EAD, Green Card, or travel document. | USPS tracking usually appears only after CardMailed fires. |
| `CardMailed` | Decision | NIEM Official | **Card Was Mailed** — USCIS handed the produced card to USPS for delivery to the address of record. | Check your myUSCIS case status or USPS Informed Delivery for the tracking number. |
| `OathScheduled` | Decision | NIEM Official | **Naturalization Oath Ceremony Scheduled** — N-400 applicant has been scheduled for the administrative or judicial Oath of Allegiance ceremony. | You remain a permanent resident until you actually take the Oath and receive your Certificate of Naturalization. |
| `CaseDenied` | Decision | NIEM Official | **Case Denied** — USCIS issued a denial decision; reasons and appeal/motion rights appear in the written decision notice. | Review the written notice immediately for strict Form I-290B or N-336 filing deadlines. |
| `CaseClosed` | Decision | NIEM Official | **Case Administratively Closed** — ELIS marked the filing closed following final adjudication, withdrawal, or administrative closure. | Administrative closure is distinct from denial; verify the closing notice PDF in myUSCIS Documents. |
| `BiometricsWaived` | Biometrics | NIEM Official | **Biometrics Requirement Waived** — USCIS waived biometrics capture for this petition based on eligibility rules or existing records. | No ASC appointment is required unless USCIS subsequently schedules one. |
| `OathCompleted` | Decision | NIEM Official | **Naturalization Oath Completed** — Applicant took the Oath of Allegiance and USCIS recorded completion of naturalization. | Keep your Certificate of Naturalization safe and update Social Security and passport records. |
| `NoticeMailed` | Review | NIEM Official | **Official Notice Generated & Mailed** — USCIS generated an official Form I-797 notice and queued physical USPS mailing. | Digital PDFs in your myUSCIS Documents tab usually appear days before the paper letter arrives. |
| `AddressUpdated` | Intake | NIEM Official | **Applicant Address Updated (AR-11)** — USCIS recorded an address change on the active electronic case file. | Verify that upcoming mailed notices and cards reflect your updated mailing address. |
| `RFEExpired` | Hold | NIEM Official | **RFE Response Window Elapsed** — System flagged that an evidence response deadline passed without a logged timely response. | If you submitted your RFE response on time, verify delivery proof and contact USCIS immediately. |
| `AppealFiled` | Hold | NIEM Official | **Appeal or Motion to Reopen Logged** — Form I-290B or N-336 appeal/motion packet was linked to the underlying electronic case. | Appeals and motions are routed separately from initial processing queues. |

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
# Runs 35 zero-dependency tests (DOM/storage-free verification + ELIS + N-400)
```

## Companion Manifest V3 Chrome Extension

Minimal `activeTab`-only helper extension (`caseapicheck-chrome-extension-v1.0.0.zip`, zero cookies/credentials read) is attached in Releases.

## License

MIT — Powered by [CaseAPICheck](https://caseapicheck.com/).
