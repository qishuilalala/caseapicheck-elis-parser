/**
 * Pure zero-DOM core engine for CaseAPICheck.
 * Decodes myUSCIS ELIS JSON payloads, detects silent updates, diffs snapshots,
 * redacts PII for sharing, parses CBP travel history, and calculates N-400 presence.
 */

export const MYUSCIS_CASE_API_BASE =
  "https://my.uscis.gov/account/case-service/api/cases/";

const RECEIPT_REGEX = /^[A-Z]{3}[0-9]{10}$/;
const NON_ELIS_PREFIXES = new Set(["MSC", "LIN", "EAC", "SRC", "WAC"]);
const SILENT_TOUCH_THRESHOLD_MS = 60_000;
const DAY_MS = 86_400_000;

export const VALID_STAGES = Object.freeze([
  "Intake",
  "Biometrics",
  "Review",
  "Evidence",
  "Interview",
  "Decision",
  "Hold",
]);

/**
 * Curated NIEM / ELIS & community-observed USCIS backend event codes.
 * Note: Community codes are not officially documented by USCIS; summaries reflect
 * verified schema definitions ("niem") or corroborated applicant observations ("community").
 */
export const EVENT_CODES = Object.freeze([
  {
    code: "IAF",
    stage: "Intake",
    title: "Intake Application Filed",
    summary:
      "Initial ELIS intake record confirming the e-filed or scanned packet entered the digital case ledger.",
    sourceType: "niem",
    mythNote:
      "Routine filing milestone. It does not mean an adjudicator has reviewed the merits yet.",
  },
  {
    code: "I001",
    stage: "Intake",
    title: "Initial Intake Processing",
    summary:
      "Early intake queue marker observed after receipt generation and initial fee/form validation.",
    sourceType: "community",
    mythNote:
      "Automated system step; does not signal an approval or RFE.",
  },
  {
    code: "C001",
    stage: "Intake",
    title: "Case Record Created in ELIS",
    summary:
      "Backend case shell initialized or linked across service center tracking databases.",
    sourceType: "community",
    mythNote:
      "Often appears alongside early receipt syncs; harmless if repeated during system migration.",
  },
  {
    code: "FTA0",
    stage: "Review",
    title: "Pre-Adjudication / Background Check Update",
    summary:
      "Frequently observed in ELIS logs during initial security/background screening or early file routing.",
    sourceType: "community",
    mythNote:
      "Despite the letters 'FTA', this is NOT 'Failure to Appear'. Multiple FTA0 timestamps usually reflect automated background-check or queue pings.",
  },
  {
    code: "FTA1",
    stage: "Intake",
    title: "Automated Intake / Database Check Acknowledged",
    summary:
      "Routine early ELIS intake and background-database check marker commonly paired with ackedByAdjudicatorAndCms.",
    sourceType: "community",
    mythNote:
      "NOT 'Failure to Appear'. In ELIS JSON, FTA1 and ackedByAdjudicatorAndCms are routine early intake acknowledgements and do not indicate a missed appointment.",
  },
  {
    code: "FTA2",
    stage: "Review",
    title: "Secondary Background / Routing Check",
    summary:
      "Community-observed follow-up routing or automated check recorded after initial intake or biometrics.",
    sourceType: "community",
    mythNote:
      "Also NOT 'Failure to Appear'. Typically precedes queue movement to a field office or adjudicator.",
  },
  {
    code: "BiometricsRequested",
    stage: "Biometrics",
    title: "Biometrics Requested",
    summary:
      "USCIS system requested an Application Support Center (ASC) biometrics appointment or fingerprint check.",
    sourceType: "niem",
    mythNote:
      "Wait for the generated notice or BiometricsScheduled event for the actual appointment date.",
  },
  {
    code: "BiometricsScheduled",
    stage: "Biometrics",
    title: "Biometrics Appointment Scheduled",
    summary:
      "ASC biometrics appointment slot has been booked and a notice PDF is typically generated.",
    sourceType: "niem",
    mythNote:
      "Check the Documents tab in myUSCIS if the paper notice has not arrived in the mail yet.",
  },
  {
    code: "BiometricsReuse",
    stage: "Biometrics",
    title: "Previously Captured Biometrics Reused",
    summary:
      "USCIS determined existing fingerprints and photo on file satisfy biometrics requirements for this filing.",
    sourceType: "niem",
    mythNote:
      "No ASC visit is needed unless USCIS later issues a separate scheduling notice.",
  },
  {
    code: "BiometricsCompleted",
    stage: "Biometrics",
    title: "Biometrics Captured / Completed",
    summary:
      "ASC confirmed fingerprint and photograph capture; case moves toward background check completion.",
    sourceType: "niem",
    mythNote:
      "Completing biometrics does not guarantee an immediate interview or approval; cases often sit quietly afterward.",
  },
  {
    code: "B001",
    stage: "Biometrics",
    title: "Biometrics Queue / Fingerprint Action",
    summary:
      "Community-observed backend biometrics processing marker logged around ASC scheduling or FBI fingerprint return.",
    sourceType: "community",
    mythNote:
      "Normal biometrics pipeline code; check noticesCount or events for whether an appointment or reuse notice was issued.",
  },
  {
    code: "F001",
    stage: "Biometrics",
    title: "Fingerprint / File Check Logged",
    summary:
      "Backend code commonly reported around fingerprint clearance or initial file verification.",
    sourceType: "community",
    mythNote:
      "Internal milestone only; does not change the public status banner by itself.",
  },
  {
    code: "IK",
    stage: "Review",
    title: "Initial Case Queue / Intake Routing",
    summary:
      "Community-observed routing code indicating the case was placed into an active processing or review queue.",
    sourceType: "community",
    mythNote:
      "Seeing IK without a public status change simply reflects internal queue placement.",
  },
  {
    code: "IKA",
    stage: "Review",
    title: "Queue Assignment / Adjudication Readiness",
    summary:
      "Observed when a file transitions from initial intake checks into an officer or field-office review pool.",
    sourceType: "community",
    mythNote:
      "Does not guarantee immediate officer action; wait times still vary by service center or field office.",
  },
  {
    code: "SA",
    stage: "Review",
    title: "Supervisory / Secondary Review Action",
    summary:
      "Community-reported code appearing when a case undergoes secondary, supervisory, or quality-assurance touch.",
    sourceType: "community",
    mythNote:
      "Can appear on routine approvals as well as holds; it is not automatically adverse.",
  },
  {
    code: "FJ",
    stage: "Review",
    title: "File / Adjudication Action Logged",
    summary:
      "Community-observed ELIS backend code often appearing shortly before or around officer review milestones.",
    sourceType: "community",
    mythNote:
      "Exact internal label is unpublished by USCIS; treat only as evidence of backend file activity.",
  },
  {
    code: "CaseTransferred",
    stage: "Review",
    title: "Case Transferred Between Offices",
    summary:
      "Jurisdiction moved from one service center, lockbox, or National Benefits Center to another office.",
    sourceType: "niem",
    mythNote:
      "Transfers are routinely used for workload balancing and do not necessarily indicate a problem.",
  },
  {
    code: "RFEIssued",
    stage: "Evidence",
    title: "Request for Evidence (RFE) Issued",
    summary:
      "USCIS issued a formal Request for Evidence requiring additional documentation by the stated deadline.",
    sourceType: "niem",
    mythNote:
      "Check actionRequired and the Documents tab immediately; missing an RFE deadline risks denial.",
  },
  {
    code: "RFEReceived",
    stage: "Evidence",
    title: "Response to RFE Received",
    summary:
      "USCIS logged receipt of your RFE response and returned the case to the adjudicator review queue.",
    sourceType: "niem",
    mythNote:
      "Processing times after RFEReceived vary widely depending on whether the file is at a service center or field office.",
  },
  {
    code: "RE",
    stage: "Evidence",
    title: "Evidence Request Action",
    summary:
      "Community-observed short backend code associated with Request for Evidence generation or processing.",
    sourceType: "community",
    mythNote:
      "Verify whether evidenceRequestsCount > 0 or a new notice PDF is present in your myUSCIS Documents tab.",
  },
  {
    code: "EA",
    stage: "Evidence",
    title: "Evidence Acknowledged / Added to File",
    summary:
      "Community-observed marker when unsolicited evidence or an RFE response is indexed into the digital file.",
    sourceType: "community",
    mythNote:
      "Uploading unsolicited evidence is logged here, though officers review it at their discretion.",
  },
  {
    code: "NOIDIssued",
    stage: "Evidence",
    title: "Notice of Intent to Deny (NOID) Issued",
    summary:
      "Formal warning that USCIS intends to deny unless rebutted with compelling evidence by the strict deadline.",
    sourceType: "niem",
    mythNote:
      "More serious than an RFE and typically carries a shorter 30-day response window; review the notice PDF urgently.",
  },
  {
    code: "InterviewScheduled",
    stage: "Interview",
    title: "Interview Scheduled",
    summary:
      "Field office scheduled an in-person interview and generated the appointment notice.",
    sourceType: "niem",
    mythNote:
      "If interview notice has not arrived by mail, download it from myUSCIS Documents before the interview date.",
  },
  {
    code: "InterviewCancelled",
    stage: "Interview",
    title: "Interview Cancelled / Descheduled",
    summary:
      "Previously scheduled interview was cancelled or postponed by USCIS (or waived in eligible categories).",
    sourceType: "niem",
    mythNote:
      "Do not assume denial; USCIS sometimes cancels interviews when waiving them for I-485/I-751 or rescheduling.",
  },
  {
    code: "H008",
    stage: "Hold",
    title: "Internal Hold / Pending Background or Visa Availability",
    summary:
      "Community-observed hold marker frequently seen during extended security checks, A-file wait, or visa retrogression.",
    sourceType: "community",
    mythNote:
      "H008 does not mean denial; it indicates the file is paused awaiting an external clearance, physical file, or visa number.",
  },
  {
    code: "HA",
    stage: "Hold",
    title: "Administrative / File Hold Action",
    summary:
      "Community-observed hold or suspense code logged while a case awaits internal routing or external verification.",
    sourceType: "community",
    mythNote:
      "May clear silently without a public status update once the underlying dependency resolves.",
  },
  {
    code: "CaseReopened",
    stage: "Hold",
    title: "Case Reopened / Motion Logged",
    summary:
      "Previously closed or denied record reopened for further review or correction.",
    sourceType: "niem",
    mythNote:
      "Monitor updatedAtTimestamp and notices closely for new RFE or interview actions.",
  },
  {
    code: "DA",
    stage: "Decision",
    title: "Decision / Approval Action Logged",
    summary:
      "Community-observed decision-stage marker often seen around final adjudication or notice generation.",
    sourceType: "community",
    mythNote:
      "Wait for CaseApproved, CardProduced, or an official notice PDF in Documents to confirm the exact outcome.",
  },
  {
    code: "D1",
    stage: "Decision",
    title: "Primary Decision Milestone",
    summary:
      "Community-observed adjudication sign-off code commonly seen right before approval or card production.",
    sourceType: "community",
    mythNote:
      "Not an official public status; check closed flag and official notices before celebrating.",
  },
  {
    code: "D2",
    stage: "Decision",
    title: "Post-Decision Fulfillment / Dispatch",
    summary:
      "Community-observed code following decision sign-off during notice printing or card fulfillment.",
    sourceType: "community",
    mythNote:
      "Typically followed by CardProduced or CardMailed for card-bearing benefits.",
  },
  {
    code: "CaseApproved",
    stage: "Decision",
    title: "Case Approved",
    summary:
      "Adjudicator approved the underlying immigration benefit application or petition.",
    sourceType: "niem",
    mythNote:
      "Approval notice and any associated card production happen in separate post-decision steps.",
  },
  {
    code: "CardProduced",
    stage: "Decision",
    title: "Card Was Produced",
    summary:
      "Secure document facility printed and encoded the EAD, Green Card, or travel document.",
    sourceType: "niem",
    mythNote:
      "USPS tracking usually appears only after CardMailed fires.",
  },
  {
    code: "CardMailed",
    stage: "Decision",
    title: "Card Was Mailed",
    summary:
      "USCIS handed the produced card to USPS for delivery to the address of record.",
    sourceType: "niem",
    mythNote:
      "Check your myUSCIS case status or USPS Informed Delivery for the tracking number.",
  },
  {
    code: "OathScheduled",
    stage: "Decision",
    title: "Naturalization Oath Ceremony Scheduled",
    summary:
      "N-400 applicant has been scheduled for the administrative or judicial Oath of Allegiance ceremony.",
    sourceType: "niem",
    mythNote:
      "You remain a permanent resident until you actually take the Oath and receive your Certificate of Naturalization.",
  },
  {
    code: "CaseDenied",
    stage: "Decision",
    title: "Case Denied",
    summary:
      "USCIS issued a denial decision; reasons and appeal/motion rights appear in the written decision notice.",
    sourceType: "niem",
    mythNote:
      "Review the written notice immediately for strict Form I-290B or N-336 filing deadlines.",
  },
  {
    code: "CaseClosed",
    stage: "Decision",
    title: "Case Administratively Closed",
    summary:
      "ELIS marked the filing closed following final adjudication, withdrawal, or administrative closure.",
    sourceType: "niem",
    mythNote:
      "Administrative closure is distinct from denial; verify the closing notice PDF in myUSCIS Documents.",
  },
  {
    code: "BiometricsWaived",
    stage: "Biometrics",
    title: "Biometrics Requirement Waived",
    summary:
      "USCIS waived biometrics capture for this petition based on eligibility rules or existing records.",
    sourceType: "niem",
    mythNote:
      "No ASC appointment is required unless USCIS subsequently schedules one.",
  },
  {
    code: "OathCompleted",
    stage: "Decision",
    title: "Naturalization Oath Completed",
    summary:
      "Applicant took the Oath of Allegiance and USCIS recorded completion of naturalization.",
    sourceType: "niem",
    mythNote:
      "Keep your Certificate of Naturalization safe and update Social Security and passport records.",
  },
  {
    code: "NoticeMailed",
    stage: "Review",
    title: "Official Notice Generated & Mailed",
    summary:
      "USCIS generated an official Form I-797 notice and queued physical USPS mailing.",
    sourceType: "niem",
    mythNote:
      "Digital PDFs in your myUSCIS Documents tab usually appear days before the paper letter arrives.",
  },
  {
    code: "AddressUpdated",
    stage: "Intake",
    title: "Applicant Address Updated (AR-11)",
    summary:
      "USCIS recorded an address change on the active electronic case file.",
    sourceType: "niem",
    mythNote:
      "Verify that upcoming mailed notices and cards reflect your updated mailing address.",
  },
  {
    code: "RFEExpired",
    stage: "Hold",
    title: "RFE Response Window Elapsed",
    summary:
      "System flagged that an evidence response deadline passed without a logged timely response.",
    sourceType: "niem",
    mythNote:
      "If you submitted your RFE response on time, verify delivery proof and contact USCIS immediately.",
  },
  {
    code: "AppealFiled",
    stage: "Hold",
    title: "Appeal or Motion to Reopen Logged",
    summary:
      "Form I-290B or N-336 appeal/motion packet was linked to the underlying electronic case.",
    sourceType: "niem",
    mythNote:
      "Appeals and motions are routed separately from initial processing queues.",
  },
]);

const EVENT_CODE_MAP = new Map();
const EVENT_CODE_LOWER_MAP = new Map();
for (const entry of EVENT_CODES) {
  EVENT_CODE_MAP.set(entry.code, entry);
  EVENT_CODE_LOWER_MAP.set(entry.code.toLowerCase(), entry);
}

/**
 * Look up an ELIS / NIEM event code, returning a structured fallback if unlisted.
 * @param {string} code
 */
export function lookupEventCode(code) {
  const normalized = String(code ?? "").trim();
  if (!normalized) {
    return {
      code: "UNKNOWN",
      stage: "Unlisted",
      title: "Unlisted Backend Code",
      summary: "No event code was present in this entry.",
      sourceType: "community",
      mythNote: "",
    };
  }
  const hit =
    EVENT_CODE_MAP.get(normalized) ||
    EVENT_CODE_LOWER_MAP.get(normalized.toLowerCase());
  if (hit) {
    return { ...hit };
  }
  return {
    code: normalized,
    stage: "Unlisted",
    title: "Unlisted Backend Code",
    summary: `Code "${normalized}" is not yet in the curated NIEM/ELIS catalog. Treat it as an internal backend marker and check your Documents tab or updatedAtTimestamp for concrete actions.`,
    sourceType: "community",
    mythNote: "",
  };
}

export const SAMPLE_CASE_BEFORE = Object.freeze({
  data: {
    receiptNumber: "IOE0929990001",
    submissionDate: "2026-06-12",
    submissionTimestamp: "2026-06-12T14:22:10.000Z",
    formType: "I-485",
    formName: "Application to Register Permanent Residence or Adjust Status",
    updatedAt: "2026-06-28",
    updatedAtTimestamp: "2026-06-28T16:40:00.000Z",
    cmsFailure: false,
    closed: false,
    ackedByAdjudicatorAndCms: true,
    elisChannelType: "E-File",
    nonElisPaperFiled: false,
    isPremiumProcessed: false,
    actionRequired: false,
    evidenceRequests: [],
    notices: [
      {
        letterId: "NTC-2026-001",
        generationDate: "2026-06-28",
        letterDescription: "ASC Biometrics Appointment Notice",
      },
    ],
    events: [
      {
        receiptNumber: "IOE0929990001",
        eventId: "evt-sample-1",
        eventCode: "IAF",
        createdAt: "2026-06-12",
        createdAtTimestamp: "2026-06-12T14:22:15.000Z",
        updatedAt: "2026-06-12",
        updatedAtTimestamp: "2026-06-12T14:22:15.000Z",
        eventDateTime: "2026-06-12T14:22:15.000Z",
        eventTimestamp: "2026-06-12T14:22:15.000Z",
      },
      {
        receiptNumber: "IOE0929990001",
        eventId: "evt-sample-2",
        eventCode: "BiometricsScheduled",
        createdAt: "2026-06-28",
        createdAtTimestamp: "2026-06-28T16:39:45.000Z",
        updatedAt: "2026-06-28",
        updatedAtTimestamp: "2026-06-28T16:39:45.000Z",
        eventDateTime: "2026-06-28T16:39:45.000Z",
        eventTimestamp: "2026-06-28T16:39:45.000Z",
      },
    ],
  },
  error: null,
});

export const SAMPLE_CASE_AFTER = Object.freeze({
  data: {
    receiptNumber: "IOE0929990001",
    submissionDate: "2026-06-12",
    submissionTimestamp: "2026-06-12T14:22:10.000Z",
    formType: "I-485",
    formName: "Application to Register Permanent Residence or Adjust Status",
    updatedAt: "2026-07-19",
    updatedAtTimestamp: "2026-07-19T19:15:30.000Z",
    cmsFailure: false,
    closed: false,
    ackedByAdjudicatorAndCms: true,
    elisChannelType: "E-File",
    nonElisPaperFiled: false,
    isPremiumProcessed: false,
    actionRequired: false,
    evidenceRequests: [],
    notices: [
      {
        letterId: "NTC-2026-001",
        generationDate: "2026-06-28",
        letterDescription: "ASC Biometrics Appointment Notice",
      },
    ],
    events: [
      {
        receiptNumber: "IOE0929990001",
        eventId: "evt-sample-1",
        eventCode: "IAF",
        createdAt: "2026-06-12",
        createdAtTimestamp: "2026-06-12T14:22:15.000Z",
        updatedAt: "2026-06-12",
        updatedAtTimestamp: "2026-06-12T14:22:15.000Z",
        eventDateTime: "2026-06-12T14:22:15.000Z",
        eventTimestamp: "2026-06-12T14:22:15.000Z",
      },
      {
        receiptNumber: "IOE0929990001",
        eventId: "evt-sample-2",
        eventCode: "BiometricsScheduled",
        createdAt: "2026-06-28",
        createdAtTimestamp: "2026-06-28T16:39:45.000Z",
        updatedAt: "2026-06-28",
        updatedAtTimestamp: "2026-06-28T16:39:45.000Z",
        eventDateTime: "2026-06-28T16:39:45.000Z",
        eventTimestamp: "2026-06-28T16:39:45.000Z",
      },
      {
        receiptNumber: "IOE0929990001",
        eventId: "evt-sample-3",
        eventCode: "FTA0",
        createdAt: "2026-07-15",
        createdAtTimestamp: "2026-07-15T11:05:00.000Z",
        updatedAt: "2026-07-15",
        updatedAtTimestamp: "2026-07-15T11:05:00.000Z",
        eventDateTime: "2026-07-15T11:05:00.000Z",
        eventTimestamp: "2026-07-15T11:05:00.000Z",
      },
    ],
  },
  error: null,
});

export {
  SAMPLE_TRIPS_5YR,
  parseCbpTravelHistory,
  calculateN400Presence,
} from "./n400-engine.mjs";

/**
 * Validate and normalize a 13-character USCIS receipt number and construct
 * the user's personal myUSCIS case-service API endpoint URL.
 * @param {string} rawReceipt
 */
export function buildMyUscisEndpoint(rawReceipt) {
  const normalized = String(rawReceipt ?? "")
    .replace(/\s+/g, "")
    .toUpperCase();
  const prefix = normalized.slice(0, 3);

  if (!normalized) {
    return {
      valid: false,
      normalized: "",
      prefix: "",
      isElisIoe: false,
      url: "",
      errorCode: "EMPTY_RECEIPT",
      error: "Enter a 13-character USCIS receipt number (e.g., IOE0929990001).",
    };
  }

  if (!RECEIPT_REGEX.test(normalized)) {
    return {
      valid: false,
      normalized,
      prefix,
      isElisIoe: false,
      url: "",
      errorCode: "INVALID_FORMAT",
      error:
        "Receipt numbers must be 3 letters followed by 10 digits (e.g., IOE0929990001 or MSC2390012345).",
    };
  }

  const isElisIoe = prefix === "IOE";
  const url = `${MYUSCIS_CASE_API_BASE}${normalized}`;
  const result = {
    valid: true,
    normalized,
    prefix,
    isElisIoe,
    isKnownLegacyPrefix: NON_ELIS_PREFIXES.has(prefix),
    url,
  };

  if (!isElisIoe) {
    result.warning = NON_ELIS_PREFIXES.has(prefix)
      ? `${prefix} is a legacy service-center/paper prefix. The myUSCIS API endpoint often returns minimal metadata or omits detailed ELIS event codes for ${prefix} receipts.`
      : `${prefix} is not an IOE ELIS prefix. Detailed internal event arrays may be unavailable for non-IOE filings.`;
  }

  return result;
}

/**
 * Parse raw pasted text from the myUSCIS API endpoint into a structured case object.
 * Detects HTML login pages, empty input, "null", API error envelopes, and unwrapped payloads.
 * @param {string} rawText
 */
export function parseCasePayload(rawText) {
  if (typeof rawText !== "string") {
    return {
      ok: false,
      errorCode: "EMPTY_INPUT",
      errorHint: "Paste the JSON response returned by my.uscis.gov.",
    };
  }

  let trimmed = rawText.replace(/^\uFEFF/, "").trim();
  if (trimmed.startsWith("```")) {
    trimmed = trimmed.replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "").trim();
  }
  if (!trimmed) {
    return {
      ok: false,
      errorCode: "EMPTY_INPUT",
      errorHint: "Input is empty. Copy the full JSON text from your myUSCIS API tab.",
    };
  }

  const lower = trimmed.toLowerCase();
  const looksLikeHtml =
    lower.startsWith("<") ||
    lower.includes("<!doctype") ||
    lower.includes("<html") ||
    lower.includes("<form") ||
    (lower.includes("sign in") && !trimmed.startsWith("{"));

  if (looksLikeHtml) {
    return {
      ok: false,
      errorCode: "HTML_LOGIN_PAGE",
      errorHint:
        "It looks like you pasted the myUSCIS HTML Sign-In page instead of JSON. Log in at my.uscis.gov in that same browser tab first, then re-open the API URL.",
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return {
      ok: false,
      errorCode: "INVALID_JSON",
      errorHint:
        "Could not parse JSON. Make sure you copied the entire response starting with '{' and ending with '}'.",
    };
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      errorCode: "NULL_PAYLOAD",
      errorHint:
        "USCIS returned null instead of a case object. This usually means your session expired, the receipt is not linked to your signed-in account, or the receipt is not in ELIS.",
    };
  }

  if (parsed.error || (Array.isArray(parsed.errors) && parsed.errors.length > 0)) {
    const errObj = parsed.error || parsed.errors[0];
    const detail =
      typeof errObj === "string"
        ? errObj
        : errObj?.developerMessage || errObj?.userMessage || errObj?.message || "";
    return {
      ok: false,
      errorCode: "USCIS_API_ERROR",
      errorDetail: detail ? String(detail) : "",
      errorHint: detail
        ? `USCIS API returned an error: ${detail}`
        : "USCIS API returned an error envelope. Confirm you are signed into my.uscis.gov and own this receipt.",
    };
  }

  const candidate =
    parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
      ? parsed.data
      : parsed;

  if (
    !candidate ||
    typeof candidate !== "object" ||
    (!candidate.receiptNumber && !candidate.formType && !Array.isArray(candidate.events))
  ) {
    return {
      ok: false,
      errorCode: "MISSING_CASE_DATA",
      errorHint:
        "JSON parsed, but it does not contain receiptNumber, formType, or events from a myUSCIS case payload.",
    };
  }

  return { ok: true, data: candidate };
}

function parseIsoMs(value) {
  if (!value || typeof value !== "string") return NaN;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : NaN;
}

function fnv1aHex(str) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

/**
 * Format millisecond difference into compact signed human-readable delta (e.g., "+3d 4h 12m").
 * @param {number} deltaMs
 */
export function formatDurationDelta(deltaMs) {
  if (!Number.isFinite(deltaMs) || deltaMs === 0) return "0m";
  const sign = deltaMs < 0 ? "-" : "+";
  const abs = Math.abs(deltaMs);
  const totalMinutes = Math.floor(abs / 60_000);
  if (totalMinutes === 0) {
    const secs = Math.max(1, Math.floor(abs / 1000));
    return `${sign}${secs}s`;
  }
  const days = Math.floor(totalMinutes / 1440);
  const hours = Math.floor((totalMinutes % 1440) / 60);
  const mins = totalMinutes % 60;
  const parts = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0 || (days > 0 && mins > 0)) parts.push(`${hours}h`);
  if (mins > 0 || parts.length === 0) parts.push(`${mins}m`);
  return `${sign}${parts.join(" ")}`;
}

/**
 * Analyze a parsed (or wrapped) myUSCIS case payload.
 * @param {object} data
 * @param {string} [nowIso]
 */
export function analyzeCase(data, nowIso) {
  const raw =
    data && typeof data === "object" && data.data && typeof data.data === "object"
      ? data.data
      : data;

  if (!raw || typeof raw !== "object") {
    throw new TypeError("analyzeCase requires a valid case data object.");
  }

  const receiptNumber = String(raw.receiptNumber ?? "").trim().toUpperCase();
  const formType = String(raw.formType ?? "").trim();
  const formName = String(raw.formName ?? "").trim();

  const submissionTimestamp =
    raw.submissionTimestamp ||
    (raw.submissionDate ? `${String(raw.submissionDate).slice(0, 10)}T00:00:00.000Z` : "");
  const submissionDate =
    raw.submissionDate || (submissionTimestamp ? String(submissionTimestamp).slice(0, 10) : "");

  const updatedAtTimestamp =
    raw.updatedAtTimestamp ||
    (raw.updatedAt ? `${String(raw.updatedAt).slice(0, 10)}T00:00:00.000Z` : "");
  const updatedAt =
    raw.updatedAt || (updatedAtTimestamp ? String(updatedAtTimestamp).slice(0, 10) : "");

  const rawEvents = Array.isArray(raw.events) ? raw.events : [];
  const events = rawEvents
    .map((ev, idx) => {
      const eventCode = String(ev?.eventCode ?? ev?.code ?? "").trim();
      const eventDateTime = String(
        ev?.createdAtTimestamp ||
          ev?.eventDateTime ||
          ev?.eventTimestamp ||
          ev?.updatedAtTimestamp ||
          (ev?.createdAt ? `${String(ev.createdAt).slice(0, 10)}T00:00:00.000Z` : "") ||
          ""
      );
      const ts = parseIsoMs(eventDateTime);
      return {
        eventCode,
        eventDateTime,
        timestamp: Number.isFinite(ts) ? ts : null,
        decoded: lookupEventCode(eventCode),
        _order: idx,
      };
    })
    .sort((a, b) => {
      if (a.timestamp !== null && b.timestamp !== null && a.timestamp !== b.timestamp) {
        return a.timestamp - b.timestamp;
      }
      if (a.timestamp !== null && b.timestamp === null) return -1;
      if (a.timestamp === null && b.timestamp !== null) return 1;
      return a._order - b._order;
    })
    .map(({ _order, ...rest }) => rest);

  let latestEvent = null;
  for (const ev of events) {
    if (ev.timestamp !== null) {
      if (!latestEvent || ev.timestamp >= latestEvent.timestamp) {
        latestEvent = ev;
      }
    }
  }
  const lastEventTimestamp = latestEvent ? latestEvent.eventDateTime : "";

  const updatedMs = parseIsoMs(updatedAtTimestamp);
  const submissionMs = parseIsoMs(submissionTimestamp);
  const lastEventMs = latestEvent ? latestEvent.timestamp : NaN;

  let silentTouchDetected = false;
  let silentTouchMode = "synced";
  let silentTouchEventCode = "";
  let silentTouchDeltaLabel = "";
  let silentTouchReason =
    "No silent touch detected; updatedAtTimestamp aligns with the latest logged event.";

  if (Number.isFinite(updatedMs) && Number.isFinite(lastEventMs)) {
    const gap = updatedMs - lastEventMs;
    if (gap > SILENT_TOUCH_THRESHOLD_MS) {
      silentTouchDetected = true;
      silentTouchMode = "ahead_of_event";
      silentTouchEventCode = latestEvent.eventCode;
      silentTouchDeltaLabel = formatDurationDelta(gap).slice(1);
      silentTouchReason = `updatedAtTimestamp is ${silentTouchDeltaLabel} newer than the latest logged event (${latestEvent.eventCode}), indicating an internal backend update without a new public event code.`;
    }
  } else if (
    Number.isFinite(updatedMs) &&
    events.length === 0 &&
    Number.isFinite(submissionMs) &&
    updatedMs - submissionMs > SILENT_TOUCH_THRESHOLD_MS
  ) {
    silentTouchDetected = true;
    silentTouchMode = "empty_events";
    silentTouchDeltaLabel = formatDurationDelta(updatedMs - submissionMs).slice(1);
    silentTouchReason =
      "updatedAtTimestamp advanced after submission with zero logged events in the events array.";
  }

  const nowMs = nowIso ? parseIsoMs(nowIso) : Date.now();
  const effectiveNowMs = Number.isFinite(nowMs) ? nowMs : Date.now();
  const daysSinceUpdate = Number.isFinite(updatedMs)
    ? Math.max(0, Math.floor((effectiveNowMs - updatedMs) / DAY_MS))
    : null;
  const daysSinceSubmission = Number.isFinite(submissionMs)
    ? Math.max(0, Math.floor((effectiveNowMs - submissionMs) / DAY_MS))
    : null;

  const flags = {
    closed: Boolean(raw.closed),
    actionRequired: Boolean(raw.actionRequired),
    cmsFailure: Boolean(raw.cmsFailure),
    ackedByAdjudicatorAndCms: Boolean(raw.ackedByAdjudicatorAndCms),
    isPremiumProcessed: Boolean(raw.isPremiumProcessed),
    nonElisPaperFiled: Boolean(raw.nonElisPaperFiled),
  };

  const elisChannelType = String(raw.elisChannelType ?? "").trim();
  const notices = Array.isArray(raw.notices)
    ? raw.notices.map((n) => ({
        letterId: String(n?.letterId ?? n?.noticeId ?? "").trim(),
        generationDate: String(n?.generationDate ?? n?.createdAt ?? "").slice(0, 10),
        description: String(n?.letterDescription ?? n?.noticeType ?? n?.title ?? "USCIS Notice").trim(),
      }))
    : [];
  const evidenceRequests = Array.isArray(raw.evidenceRequests)
    ? raw.evidenceRequests.map((er) => ({
        requestId: String(er?.evidenceRequestId ?? er?.id ?? "").trim(),
        createdAt: String(er?.createdAt ?? er?.generationDate ?? "").slice(0, 10),
        responseDeadline: String(er?.responseDeadline ?? er?.dueDate ?? "").slice(0, 10),
        status: String(er?.status ?? er?.noticeType ?? "Pending").trim(),
      }))
    : [];
  const evidenceRequestsCount = Array.isArray(raw.evidenceRequests)
    ? raw.evidenceRequests.length
    : Number(raw.evidenceRequestsCount || 0);
  const noticesCount = Array.isArray(raw.notices)
    ? raw.notices.length
    : Number(raw.noticesCount || 0);

  const stageOrder = ["Intake", "Biometrics", "Review", "Evidence", "Interview", "Decision"];
  const reachedStagesSet = new Set(["Intake"]);
  const stageDates = {};
  if (submissionDate) stageDates.Intake = submissionDate;
  let hasHold = false;
  let highestIdx = 0;
  let prevMs = Number.isFinite(submissionMs) ? submissionMs : null;

  for (const ev of events) {
    let deltaFromPrevDays = null;
    let deltaFromPrevLabel = "";
    if (ev.timestamp !== null && prevMs !== null && Number.isFinite(prevMs)) {
      const diffDays = Math.max(0, Math.round((ev.timestamp - prevMs) / DAY_MS));
      deltaFromPrevDays = diffDays;
      deltaFromPrevLabel = `+${diffDays}d`;
    }
    ev.deltaFromPrevDays = deltaFromPrevDays;
    ev.deltaFromPrevLabel = deltaFromPrevLabel;
    if (ev.timestamp !== null) prevMs = ev.timestamp;

    const st = ev.decoded?.stage;
    const evDate = ev.eventDateTime ? ev.eventDateTime.slice(0, 10) : "";
    if (st && evDate) {
      stageDates[st] = evDate;
    }
    if (st === "Hold") {
      hasHold = true;
      continue;
    }
    const idx = stageOrder.indexOf(st);
    if (idx !== -1) {
      reachedStagesSet.add(st);
      if (idx > highestIdx) highestIdx = idx;
    }
  }
  if (flags.closed) {
    reachedStagesSet.add("Decision");
    highestIdx = stageOrder.length - 1;
    if (!stageDates.Decision && updatedAt) stageDates.Decision = updatedAt;
  }
  const currentStage = hasHold && !flags.closed ? "Hold" : stageOrder[highestIdx];
  const reachedStages = stageOrder.filter((s) => reachedStagesSet.has(s));

  let diagnosisKey = "ROUTINE_PROGRESS";
  if (flags.closed) diagnosisKey = "CLOSED";
  else if (flags.actionRequired || evidenceRequestsCount > 0) diagnosisKey = "ACTION_REQUIRED";
  else if (flags.cmsFailure) diagnosisKey = "CMS_FAILURE";
  else if (currentStage === "Hold") diagnosisKey = "HOLD_WAIT";
  else if (currentStage === "Interview") diagnosisKey = "INTERVIEW_UPCOMING";
  else if (silentTouchDetected && noticesCount > 0) diagnosisKey = "SILENT_TOUCH_WITH_NOTICES";
  else if (silentTouchDetected) diagnosisKey = "SILENT_TOUCH_ACTIVE";

  const nextActions = [];
  if (flags.actionRequired || evidenceRequestsCount > 0) {
    nextActions.push("ACTION_REQUIRED_URGENT");
  }
  if (flags.cmsFailure) {
    nextActions.push("CMS_SYNC_FAILURE");
  }
  if (silentTouchDetected && noticesCount > 0) {
    nextActions.push("SILENT_TOUCH_CHECK_DOCS");
  } else if (silentTouchDetected) {
    nextActions.push("SILENT_TOUCH_MONITOR");
  }
  if (flags.nonElisPaperFiled || (receiptNumber && !receiptNumber.startsWith("IOE"))) {
    nextActions.push("NON_ELIS_LEGACY");
  }
  if (flags.closed) {
    nextActions.push("CASE_CLOSED_VERIFY");
  }
  if (nextActions.length === 0) {
    nextActions.push("ROUTINE_QUEUE_WAIT");
  }

  // Non-PII structural fingerprint (excludes applicantName, A-number, address, and raw receipt).
  const fingerprintInput = JSON.stringify({
    prefix: receiptNumber.slice(0, 3),
    formType,
    submissionTimestamp,
    updatedAtTimestamp,
    flags,
    evidenceRequestsCount,
    noticesCount,
    events: events.map((e) => `${e.eventCode}@${e.eventDateTime}`),
  });
  const rawHash = `cac_${fnv1aHex(fingerprintInput)}`;

  return {
    receiptNumber,
    formType,
    formName,
    submissionDate,
    submissionTimestamp,
    updatedAt,
    updatedAtTimestamp,
    lastEventTimestamp,
    silentTouchDetected,
    silentTouchMode,
    silentTouchEventCode,
    silentTouchDeltaLabel,
    silentTouchReason,
    daysSinceUpdate,
    daysSinceSubmission,
    flags,
    elisChannelType,
    evidenceRequestsCount,
    noticesCount,
    notices,
    evidenceRequests,
    currentStage,
    reachedStages,
    stageDates,
    hasHold,
    diagnosisKey,
    nextActions,
    events,
    rawHash,
  };
}

/**
 * Compare two analyzed case snapshots and summarize timestamp deltas, new events, and flag flips.
 * @param {object} prevAnalyzed
 * @param {object} currAnalyzed
 */
export function diffSnapshots(prevAnalyzed, currAnalyzed) {
  if (!prevAnalyzed || !currAnalyzed) {
    throw new TypeError("diffSnapshots requires both prevAnalyzed and currAnalyzed.");
  }

  const prevStamp = prevAnalyzed.updatedAtTimestamp || prevAnalyzed.updatedAt || "";
  const currStamp = currAnalyzed.updatedAtTimestamp || currAnalyzed.updatedAt || "";
  const prevMs = parseIsoMs(prevStamp);
  const currMs = parseIsoMs(currStamp);

  const updatedAtChanged = prevStamp !== currStamp;
  const updatedAtDeltaMs =
    Number.isFinite(prevMs) && Number.isFinite(currMs) ? currMs - prevMs : 0;
  const updatedAtDeltaLabel = formatDurationDelta(updatedAtDeltaMs);

  const prevCounts = new Map();
  for (const ev of prevAnalyzed.events || []) {
    const key = `${ev.eventCode}::${ev.eventDateTime}`;
    prevCounts.set(key, (prevCounts.get(key) || 0) + 1);
  }

  const addedEvents = [];
  for (const ev of currAnalyzed.events || []) {
    const key = `${ev.eventCode}::${ev.eventDateTime}`;
    const seen = prevCounts.get(key) || 0;
    if (seen > 0) {
      prevCounts.set(key, seen - 1);
    } else {
      addedEvents.push(ev);
    }
  }

  const flagKeys = new Set([
    ...Object.keys(prevAnalyzed.flags || {}),
    ...Object.keys(currAnalyzed.flags || {}),
  ]);
  const flagChanges = [];
  for (const flag of flagKeys) {
    const from = Boolean(prevAnalyzed.flags?.[flag]);
    const to = Boolean(currAnalyzed.flags?.[flag]);
    if (from !== to) {
      flagChanges.push({ flag, from, to });
    }
  }

  const hasChanges =
    updatedAtChanged ||
    addedEvents.length > 0 ||
    flagChanges.length > 0 ||
    prevAnalyzed.rawHash !== currAnalyzed.rawHash;

  let summary = "No changes detected between snapshots.";
  if (hasChanges) {
    const parts = [];
    if (updatedAtChanged) parts.push(`updatedAt moved ${updatedAtDeltaLabel}`);
    if (addedEvents.length > 0) {
      const codes = addedEvents.map((e) => e.eventCode).join(", ");
      parts.push(`${addedEvents.length} new event(s) (${codes})`);
    }
    if (flagChanges.length > 0) {
      parts.push(`${flagChanges.length} flag change(s)`);
    }
    if (parts.length === 0) {
      parts.push("Case metadata fingerprint changed");
    }
    summary = parts.join("; ") + ".";
  }

  return {
    hasChanges,
    updatedAtChanged,
    updatedAtDeltaMs,
    updatedAtDeltaLabel,
    addedEvents,
    flagChanges,
    summary,
  };
}

function maskReceipt(receiptNumber, maskMode = "prefix") {
  const clean = String(receiptNumber ?? "").trim().toUpperCase();
  if (!clean) return "REDACTED";
  if (maskMode === "full") return "REDACTED";
  if (maskMode === "last4") {
    if (clean.length <= 4) return "X".repeat(clean.length);
    return `${"X".repeat(clean.length - 4)}${clean.slice(-4)}`;
  }
  // Default: "prefix" -> keep first 6 chars (e.g., IOE092XXXXXXX)
  if (clean.length <= 6) {
    return `${clean.slice(0, 3)}${"X".repeat(Math.max(0, clean.length - 3))}`;
  }
  return `${clean.slice(0, 6)}${"X".repeat(clean.length - 6)}`;
}

/**
 * Redact an analyzed case snapshot for safe public sharing (forums, Discord, Reddit, PNG cards).
 * Never emits raw receiptNumber, A-Number, applicant name, or street address.
 * @param {object} analyzed
 * @param {{ maskMode?: "prefix" | "last4" | "full" }} [options]
 */
export function redactCaseForShare(analyzed, options = {}) {
  if (!analyzed || typeof analyzed !== "object") {
    throw new TypeError("redactCaseForShare requires an analyzed case object.");
  }

  const maskMode = options?.maskMode || "prefix";
  const maskedReceipt = maskReceipt(analyzed.receiptNumber, maskMode);
  const flags = analyzed.flags || {};

  let statusLabel = "Active / Pending";
  if (flags.closed) statusLabel = "Closed";
  else if (flags.actionRequired) statusLabel = "Action Required";
  else if (flags.cmsFailure) statusLabel = "CMS Failure Flagged";
  else if (analyzed.silentTouchDetected) statusLabel = "Silent Touch Detected";

  const flagsSummary = [];
  if (flags.ackedByAdjudicatorAndCms) flagsSummary.push("Acked by Adjudicator & CMS");
  if (flags.actionRequired) flagsSummary.push("Action Required");
  if (flags.cmsFailure) flagsSummary.push("CMS Failure");
  if (flags.closed) flagsSummary.push("Closed");
  if (flags.isPremiumProcessed) flagsSummary.push("Premium Processing");
  if (flags.nonElisPaperFiled) flagsSummary.push("Non-ELIS Paper Filed");

  const events = (analyzed.events || []).map((ev) => ({
    code: String(ev.eventCode || ""),
    date: String(ev.eventDateTime || "").slice(0, 10),
    stage: String(ev.decoded?.stage || "Unlisted"),
    title: String(ev.decoded?.title || "Unlisted Backend Code"),
  }));

  return {
    maskedReceipt,
    formType: String(analyzed.formType || ""),
    formName: String(analyzed.formName || ""),
    submissionDate: String(analyzed.submissionDate || ""),
    updatedAt: String(analyzed.updatedAt || ""),
    silentTouchDetected: Boolean(analyzed.silentTouchDetected),
    daysSinceUpdate:
      typeof analyzed.daysSinceUpdate === "number" ? analyzed.daysSinceUpdate : null,
    statusLabel,
    flagsSummary,
    currentStage: String(analyzed.currentStage || "Intake"),
    reachedStages: Array.isArray(analyzed.reachedStages) ? [...analyzed.reachedStages] : ["Intake"],
    hasHold: Boolean(analyzed.hasHold),
    events,
  };
}
