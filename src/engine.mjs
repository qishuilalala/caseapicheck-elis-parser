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
 * Verified NIEM 5.0 (BenefitDocumentStatusCategoryCodeSimpleType) & corroborated
 * community-observed myUSCIS ELIS backend event codes (52 codes total).
 */
export const EVENT_CODES = Object.freeze([
  // --- Intake (6 NIEM) ---
  {
    code: "AALB",
    stage: "Intake",
    title: "Received at the Lockbox",
    summary: "NIEM 5.0 intake code confirming a paper packet reached a USCIS Lockbox facility.",
    sourceType: "niem",
    mythNote: "Early intake scan milestone; adjudication has not started yet.",
  },
  {
    code: "IAF",
    stage: "Intake",
    title: "Receipt Letter Emailed",
    summary: "NIEM 5.0 definition: RECEIPT LETTER EMAILED. ELIS logged initial filing receipt confirmation.",
    sourceType: "niem",
    mythNote: "Often misread online as 'Intake Application Filed'; it simply marks routine receipt confirmation.",
  },
  {
    code: "AAB",
    stage: "Intake",
    title: "Received - Fingerprint Fee",
    summary: "NIEM 5.0 intake code logging receipt and validation of the biometrics fee.",
    sourceType: "niem",
    mythNote: "Routine payment milestone; biometrics scheduling happens separately.",
  },
  {
    code: "ABA",
    stage: "Intake",
    title: "Received, Fee Waived",
    summary: "NIEM 5.0 intake code indicating the filing was accepted with a fee waiver.",
    sourceType: "niem",
    mythNote: "Fee waiver acceptance only; merits review occurs later.",
  },
  {
    code: "AA0",
    stage: "Intake",
    title: "Attorney Attached (G-28)",
    summary: "NIEM 5.0 code AA0 (listed under AAO ATTORNEY ATTACHED) linking Form G-28 counsel to the file.",
    sourceType: "niem",
    mythNote: "NIEM encodes this with digit zero (AA0); confirms legal representative link in ELIS.",
  },
  {
    code: "AF",
    stage: "Intake",
    title: "Rejected",
    summary: "NIEM 5.0 intake code indicating the filing package was rejected at intake (e.g. fee or signature).",
    sourceType: "niem",
    mythNote: "Intake rejection returns an unfiled packet; distinct from a merits denial (EA/H016).",
  },
  // --- Biometrics (7 NIEM + 1 Community) ---
  {
    code: "FN",
    stage: "Biometrics",
    title: "Fingerprint / Agency Checks Ordered",
    summary: "NIEM 5.0 code logged when USCIS orders initial fingerprint or agency background checks.",
    sourceType: "niem",
    mythNote: "Internal check order; wait for FNA/IMAF or reuse confirmation for ASC instructions.",
  },
  {
    code: "FNA",
    stage: "Biometrics",
    title: "Fingerprint Appointment Notice Ordered",
    summary: "NIEM 5.0 code indicating an ASC biometrics notice was ordered for generation.",
    sourceType: "niem",
    mythNote: "Notice generation precedes physical mail; check Documents tab for the PDF.",
  },
  {
    code: "IMAF",
    stage: "Biometrics",
    title: "Fingerprint Appointment Notice Sent",
    summary: "NIEM 5.0 code logged when USCIS dispatches the ASC biometrics appointment notice.",
    sourceType: "niem",
    mythNote: "Download your Form I-797C notice PDF in myUSCIS Documents for date and ASC location.",
  },
  {
    code: "IMAG",
    stage: "Biometrics",
    title: "Biometrics Appointment Generated / Scheduled",
    summary: "Community-observed ELIS event paired with ASC biometrics slot booking and notice PDF.",
    sourceType: "community",
    mythNote: "Frequently appears alongside IMAF/FNA when an ASC slot is booked.",
  },
  {
    code: "FNB",
    stage: "Biometrics",
    title: "Fingerprints Taken",
    summary: "NIEM 5.0 code confirming ASC captured applicant fingerprints and photograph.",
    sourceType: "niem",
    mythNote: "Does not trigger immediate interview or approval; cases often wait silently afterward.",
  },
  {
    code: "FNC",
    stage: "Biometrics",
    title: "FD-258 Sent to FBI",
    summary: "NIEM 5.0 code showing fingerprint cards or digital prints were routed to the FBI.",
    sourceType: "niem",
    mythNote: "Standard FBI fingerprint check step; wait for FNG/FNH completion.",
  },
  {
    code: "FNG",
    stage: "Biometrics",
    title: "Fingerprint Processing Complete - Ident",
    summary: "NIEM 5.0 code meaning FBI fingerprint processing finished with a record match.",
    sourceType: "niem",
    mythNote: "Indicates an existing record hit returned for officer review; not an automatic denial.",
  },
  {
    code: "FNH",
    stage: "Biometrics",
    title: "Fingerprint Processing Complete - Non-Ident",
    summary: "NIEM 5.0 code meaning FBI fingerprint processing completed with no match (clear).",
    sourceType: "niem",
    mythNote: "Routine fingerprint clearance; case proceeds to adjudication queues.",
  },
  // --- Review (8 NIEM + 1 Community) ---
  {
    code: "FTA0",
    stage: "Review",
    title: "Database Checks Received",
    summary: "NIEM 5.0 definition: DATABASE CHECKS RECEIVED. Routine background/database screening ping.",
    sourceType: "niem",
    mythNote: "NOT 'Failure to Appear' (which is FL) and NOT 'File Transfer'. Multiple FTA0 events are normal.",
  },
  {
    code: "FTA1",
    stage: "Review",
    title: "Secondary / Supervisory Review Database Check",
    summary: "Community-observed ELIS review refresh seen post-intake, post-interview, or post-RFE.",
    sourceType: "community",
    mythNote: "NOT 'Failure to Appear' (FL) and NOT just early intake; often paired with ackedByAdjudicatorAndCms.",
  },
  {
    code: "IP",
    stage: "Review",
    title: "Transfer Notice Sent",
    summary: "NIEM 5.0 code logged when USCIS issues a transfer notice between offices or centers.",
    sourceType: "niem",
    mythNote: "Usually workload balancing across NBC, service centers, or field offices.",
  },
  {
    code: "FOA",
    stage: "Review",
    title: "File Transfer Ordered (Processing Not Suspended)",
    summary: "NIEM 5.0 code ordering A-file or case transfer while adjudication stays active.",
    sourceType: "niem",
    mythNote: "Processing is NOT suspended (unlike FOB).",
  },
  {
    code: "FT",
    stage: "Review",
    title: "Processing Hold Lifted",
    summary: "NIEM 5.0 code confirming a prior processing hold or suspension was cleared.",
    sourceType: "niem",
    mythNote: "Clears hold state; watch updatedAtTimestamp for next adjudication action.",
  },
  {
    code: "HC",
    stage: "Review",
    title: "Investigative Report / Agency Checks Received",
    summary: "NIEM 5.0 code logged when external investigative or agency security checks return.",
    sourceType: "niem",
    mythNote: "Internal clearance receipt; public status text often stays unchanged.",
  },
  {
    code: "HD",
    stage: "Review",
    title: "Correspondence Received",
    summary: "NIEM 5.0 code logging incoming correspondence or inquiry attached to the file.",
    sourceType: "niem",
    mythNote: "Confirms receipt of correspondence; not an approval or RFE.",
  },
  {
    code: "IG",
    stage: "Review",
    title: "Duplicate Notice Sent",
    summary: "NIEM 5.0 code indicating USCIS generated and sent a duplicate copy of a notice.",
    sourceType: "niem",
    mythNote: "Check myUSCIS Documents for the re-issued PDF.",
  },
  {
    code: "IH",
    stage: "Review",
    title: "Amended Notice Sent",
    summary: "NIEM 5.0 code indicating USCIS issued a corrected or amended notice.",
    sourceType: "niem",
    mythNote: "Review the amended PDF in Documents carefully for corrected dates or terms.",
  },
  // --- Hold (2 NIEM) ---
  {
    code: "FOB",
    stage: "Hold",
    title: "File Transfer Ordered (Processing Suspended)",
    summary: "NIEM 5.0 code ordering physical/electronic transfer while suspending active adjudication.",
    sourceType: "niem",
    mythNote: "Temporary suspension awaiting file arrival; lifted once FT or a later milestone posts.",
  },
  {
    code: "HB",
    stage: "Hold",
    title: "Notice Returned as Undeliverable",
    summary: "NIEM 5.0 code meaning USPS returned an official USCIS notice as undeliverable.",
    sourceType: "niem",
    mythNote: "Urgent: verify mailing address / file AR-11 and download the notice PDF in myUSCIS Documents.",
  },
  // --- Evidence (6 NIEM + 1 Community) ---
  {
    code: "IK",
    stage: "Evidence",
    title: "Request for Additional Evidence (RFE) Sent",
    summary: "NIEM 5.0 code: REQUEST FOR ADDITIONAL EVIDENCE SENT. Formal RFE issued.",
    sourceType: "niem",
    mythNote: "URGENT action item (NOT routine queue): check Documents tab for Form I-797E and strict deadline.",
  },
  {
    code: "IKA",
    stage: "Evidence",
    title: "Initial Evidence Request (RFIE/RFE) Sent",
    summary: "Community-observed ELIS code matching issuance of an initial/additional evidence request.",
    sourceType: "community",
    mythNote: "URGENT: open myUSCIS Documents immediately for the RFE/RFIE PDF and response deadline.",
  },
  {
    code: "IKE",
    stage: "Evidence",
    title: "Initial Evidence Requested via E-Filing System",
    summary: "NIEM 5.0 code for an initial evidence request issued electronically inside ELIS.",
    sourceType: "niem",
    mythNote: "Check actionRequired and Documents tab immediately for upload instructions and deadline.",
  },
  {
    code: "HA",
    stage: "Evidence",
    title: "Response to Request Notice Received",
    summary: "NIEM 5.0 code confirming USCIS received your RFE or NOID response packet.",
    sourceType: "niem",
    mythNote: "Evidence response logged (NOT an administrative hold); case returns to review queue.",
  },
  {
    code: "II",
    stage: "Evidence",
    title: "Notice of Intent to Deny (NOID) Sent",
    summary: "NIEM 5.0 code warning USCIS intends to deny unless rebutted before a strict short deadline.",
    sourceType: "niem",
    mythNote: "Critical deadline (often 30 days); download PDF immediately and consider immigration counsel.",
  },
  {
    code: "IO",
    stage: "Evidence",
    title: "Reopening Notice Sent",
    summary: "NIEM 5.0 code issued when USCIS sends a reopening notice on a previously decided case.",
    sourceType: "niem",
    mythNote: "Check Documents tab and updatedAtTimestamp closely for new deadlines or actions.",
  },
  {
    code: "IR",
    stage: "Evidence",
    title: "Revocation Notice Sent",
    summary: "NIEM 5.0 code indicating a revocation notice or intent-to-revoke notice was sent.",
    sourceType: "niem",
    mythNote: "Serious adverse notice; check Documents tab immediately and consult qualified counsel.",
  },
  // --- Interview (8 NIEM) ---
  {
    code: "FH",
    stage: "Interview",
    title: "Placed in Interview Queue",
    summary: "NIEM 5.0 code: PLACE IN INTERVIEW QUE. Case entered the field-office interview queue.",
    sourceType: "niem",
    mythNote: "Queued for scheduling; actual date appears only after FJ/IM notice generation.",
  },
  {
    code: "FHB",
    stage: "Interview",
    title: "Ready for Interview Scheduling",
    summary: "NIEM 5.0 code confirming pre-interview checks cleared and the file awaits a slot.",
    sourceType: "niem",
    mythNote: "Wait times still depend on local field office backlog.",
  },
  {
    code: "FJ",
    stage: "Interview",
    title: "Interview Scheduled / Notice Ordered",
    summary: "NIEM 5.0 code: INTERVIEW SCHEDULED/NOTICE ORDERED. Field office scheduled an interview.",
    sourceType: "niem",
    mythNote: "Not a vague routing log; check Documents tab for Form I-797C date and address.",
  },
  {
    code: "IM",
    stage: "Interview",
    title: "Interview Notice Sent",
    summary: "NIEM 5.0 code confirming USCIS sent the official interview appointment notice.",
    sourceType: "niem",
    mythNote: "Download the Form I-797C PDF in Documents if paper mail has not arrived.",
  },
  {
    code: "FKA",
    stage: "Interview",
    title: "Interview Descheduled",
    summary: "NIEM 5.0 code logged when a scheduled interview is cancelled or descheduled.",
    sourceType: "niem",
    mythNote: "Does not always mean denial; occurs on reschedules and interview waivers too.",
  },
  {
    code: "FKB",
    stage: "Interview",
    title: "Interview Cancelled by Request",
    summary: "NIEM 5.0 code indicating interview cancellation following an applicant or office request.",
    sourceType: "niem",
    mythNote: "Watch for FM reschedule or new notice PDF.",
  },
  {
    code: "FM",
    stage: "Interview",
    title: "Interview Rescheduled",
    summary: "NIEM 5.0 code indicating a cancelled/postponed interview received a new slot.",
    sourceType: "niem",
    mythNote: "Verify new date and time in the updated Form I-797C PDF.",
  },
  {
    code: "FL",
    stage: "Interview",
    title: "Failed to Appear (Interview or ADIT)",
    summary: "NIEM 5.0 code: FAILED TO APPEAR FOR INTERVIEW OR ADIT PROCESSING.",
    sourceType: "niem",
    mythNote: "THIS is the real Failure to Appear code (NOT FTA0/FTA1); check notice immediately.",
  },
  // --- Decision (7 NIEM + 5 Community) ---
  {
    code: "DA",
    stage: "Decision",
    title: "Approved / Notice Ordered",
    summary: "NIEM 5.0 definition: APPROVED/NOTICE ORDERED. Approval recorded and notice queued.",
    sourceType: "niem",
    mythNote: "Verify the official Approval Notice PDF in Documents and watch closed flag.",
  },
  {
    code: "DB",
    stage: "Decision",
    title: "Approved & Certified / Notice Ordered",
    summary: "NIEM 5.0 definition: APPROVED & CERTIFIED/NOTICE ORDERED.",
    sourceType: "niem",
    mythNote: "Check Documents tab for the certified approval notice.",
  },
  {
    code: "H008",
    stage: "Decision",
    title: "Case Approved / Decision Rendered",
    summary: "Community-observed ELIS approval code logged when an officer renders an approval.",
    sourceType: "community",
    mythNote: "NOT an internal hold! Note: a July 22–23, 2026 USCIS glitch briefly flashed H008 on unapproved cases—always verify an Approval PDF in Documents.",
  },
  {
    code: "SA",
    stage: "Decision",
    title: "Status Adjusted / Approval Milestone",
    summary: "Community-observed ELIS milestone commonly logged at status adjustment or approval.",
    sourceType: "community",
    mythNote: "Confirm with official notice PDF in Documents and closed flag.",
  },
  {
    code: "EA",
    stage: "Decision",
    title: "Denial Notice Ordered",
    summary: "NIEM 5.0 definition: DENIAL NOTICE ORDERED. Adverse denial decision recorded.",
    sourceType: "niem",
    mythNote: "Adverse decision (NOT evidence upload!). Check Documents immediately for Form I-290B / N-336 deadlines.",
  },
  {
    code: "EB",
    stage: "Decision",
    title: "Denial & Certification Notice Ordered",
    summary: "NIEM 5.0 definition: DENIAL & CERTIFICATION NOTICE ORDERED.",
    sourceType: "niem",
    mythNote: "Adverse certified denial; review notice PDF urgently with qualified counsel.",
  },
  {
    code: "H016",
    stage: "Decision",
    title: "Case Terminated / Denied",
    summary: "Community-observed ELIS code indicating termination or denial (counterpart to H008).",
    sourceType: "community",
    mythNote: "Verify the written decision notice PDF in myUSCIS Documents immediately.",
  },
  {
    code: "IT",
    stage: "Decision",
    title: "Withdrawal Acknowledgment Notice Sent",
    summary: "NIEM 5.0 code confirming USCIS acknowledged withdrawal and sent closing notice.",
    sourceType: "niem",
    mythNote: "Withdrawals close the filing; verify notice PDF in Documents.",
  },
  {
    code: "FP",
    stage: "Decision",
    title: "ADIT Processing Requested After Approval",
    summary: "NIEM 5.0 code initiating post-approval ADIT / card-production processing.",
    sourceType: "niem",
    mythNote: "Post-approval fulfillment step leading toward IN or card delivery.",
  },
  {
    code: "IN",
    stage: "Decision",
    title: "ADIT Notice Sent",
    summary: "NIEM 5.0 code confirming temporary evidence / ADIT notice was dispatched.",
    sourceType: "niem",
    mythNote: "Check Documents tab for instructions or notice details.",
  },
  {
    code: "LEE",
    stage: "Decision",
    title: "Card / Document Picked Up by USPS",
    summary: "Community-observed ELIS fulfillment code when USPS picks up the produced card.",
    sourceType: "community",
    mythNote: "Watch myUSCIS or USPS Informed Delivery for tracking updates.",
  },
  {
    code: "LED",
    stage: "Decision",
    title: "Card / Document Delivered by USPS",
    summary: "Community-observed ELIS fulfillment code when USPS confirms card delivery.",
    sourceType: "community",
    mythNote: "Check your mailbox and verify card details once received.",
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
        eventCode: "IMAF",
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
        eventCode: "IMAF",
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
    if (ev.eventCode === "FT" || st === "Interview" || st === "Decision") {
      hasHold = false;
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
  else if (currentStage === "Decision") diagnosisKey = "DECISION";
  else if (currentStage === "Evidence") diagnosisKey = "EVIDENCE";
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
