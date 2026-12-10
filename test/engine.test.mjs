import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  EVENT_CODES,
  SAMPLE_CASE_BEFORE,
  SAMPLE_CASE_AFTER,
  SAMPLE_TRIPS_5YR,
  lookupEventCode,
  buildMyUscisEndpoint,
  parseCasePayload,
  analyzeCase,
  diffSnapshots,
  redactCaseForShare,
  parseCbpTravelHistory,
  calculateN400Presence,
  formatDurationDelta,
} from "../src/engine.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_PATH = path.resolve(__dirname, "../src/engine.mjs");

function stripCommentsAndStrings(src) {
  let out = "";
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (c === "/" && n === "/") {
      while (i < src.length && src[i] !== "\n") i += 1;
    } else if (c === "/" && n === "*") {
      i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i += 1;
      i += 2;
    } else if (c === '"' || c === "'" || c === "`") {
      const q = c;
      i += 1;
      while (i < src.length && src[i] !== q) {
        if (src[i] === "\\") i += 2;
        else i += 1;
      }
      i += 1;
      out += " ";
    } else {
      out += c;
      i += 1;
    }
  }
  return out;
}

test("1. engine.mjs has zero DOM, window, or localStorage dependencies", () => {
  const codeOnly = stripCommentsAndStrings(fs.readFileSync(ENGINE_PATH, "utf8"));
  assert.doesNotMatch(codeOnly, /\bwindow\b/);
  assert.doesNotMatch(codeOnly, /\bdocument\b/);
  assert.doesNotMatch(codeOnly, /\blocalStorage\b/);
  assert.doesNotMatch(codeOnly, /\bsessionStorage\b/);
});

test("2. EVENT_CODES contains 52 verified codes across all 7 stages and includes key NIEM & community codes", () => {
  assert.equal(EVENT_CODES.length, 52, `Expected 52 verified codes, got ${EVENT_CODES.length}`);
  const required = [
    "AALB", "IAF", "AAB", "ABA", "AA0", "AF",
    "FN", "FNA", "IMAF", "IMAG", "FNB", "FNC", "FNG", "FNH",
    "FTA0", "FTA1", "IP", "FOA", "FT", "HC", "HD", "IG", "IH",
    "FOB", "HB", "IK", "IKA", "IKE", "HA", "II", "IO", "IR",
    "FH", "FHB", "FJ", "IM", "FKA", "FKB", "FM", "FL",
    "DA", "DB", "H008", "SA", "EA", "EB", "H016", "IT", "FP", "IN", "LEE", "LED",
  ];
  const codeSet = new Set(EVENT_CODES.map((e) => e.code));
  for (const code of required) {
    assert.ok(codeSet.has(code), `Missing required code: ${code}`);
  }
  const stages = new Set(EVENT_CODES.map((e) => e.stage));
  for (const stage of ["Intake", "Biometrics", "Review", "Evidence", "Interview", "Decision", "Hold"]) {
    assert.ok(stages.has(stage), `Missing stage coverage: ${stage}`);
  }
  for (const entry of EVENT_CODES) {
    assert.ok(entry.sourceType === "niem" || entry.sourceType === "community");
    assert.equal(typeof entry.mythNote, "string");
  }
});

test("3. FTA1 mythNote clarifies it is NOT Failure to Appear and mentions ackedByAdjudicatorAndCms", () => {
  const fta1 = lookupEventCode("FTA1");
  assert.equal(fta1.code, "FTA1");
  assert.match(fta1.mythNote, /not.*failure to appear/i);
  assert.match(fta1.mythNote, /ackedByAdjudicatorAndCms/);
});

test("4. lookupEventCode handles case-insensitivity, unknown codes, and empty input", () => {
  const hit = lookupEventCode("  imaf ");
  assert.equal(hit.code, "IMAF");
  assert.equal(hit.stage, "Biometrics");

  const unknown = lookupEventCode("XYZ999");
  assert.equal(unknown.code, "XYZ999");
  assert.equal(unknown.stage, "Unlisted");
  assert.equal(unknown.title, "Unlisted Backend Code");
  assert.equal(unknown.sourceType, "community");
  assert.equal(unknown.mythNote, "");

  const empty = lookupEventCode("");
  assert.equal(empty.stage, "Unlisted");
});

test("5. buildMyUscisEndpoint normalizes whitespace/case and builds IOE endpoint", () => {
  const res = buildMyUscisEndpoint("  ioe 092 999 0001 \n");
  assert.equal(res.valid, true);
  assert.equal(res.normalized, "IOE0929990001");
  assert.equal(res.prefix, "IOE");
  assert.equal(res.isElisIoe, true);
  assert.equal(
    res.url,
    "https://my.uscis.gov/account/case-service/api/cases/IOE0929990001"
  );
  assert.equal(res.warning, undefined);
});

test("6. buildMyUscisEndpoint warns on non-IOE prefixes (MSC, LIN, EAC, SRC, WAC)", () => {
  for (const prefix of ["MSC", "LIN", "EAC", "SRC", "WAC"]) {
    const res = buildMyUscisEndpoint(`${prefix}2490012345`);
    assert.equal(res.valid, true);
    assert.equal(res.isElisIoe, false);
    assert.equal(res.prefix, prefix);
    assert.ok(res.warning && res.warning.includes(prefix));
  }
});

test("7. buildMyUscisEndpoint rejects invalid receipt formats and empty input", () => {
  for (const bad of ["", "   ", "IOE123", "1234567890123", "IOE092999000A", "IOE-0929990001"]) {
    const res = buildMyUscisEndpoint(bad);
    assert.equal(res.valid, false);
    assert.equal(res.url, "");
    assert.ok(res.error);
  }
});

test("8. parseCasePayload detects HTML login page pastes", () => {
  const html1 = "<!DOCTYPE html><html><head><title>Sign In - myUSCIS</title></head></html>";
  const res1 = parseCasePayload(html1);
  assert.equal(res1.ok, false);
  assert.equal(res1.errorCode, "HTML_LOGIN_PAGE");

  const html2 = "Sign in to your USCIS online account\n<form action='/login'></form>";
  const res2 = parseCasePayload(html2);
  assert.equal(res2.ok, false);
  assert.equal(res2.errorCode, "HTML_LOGIN_PAGE");
});

test("9. parseCasePayload rejects empty string, null literal, invalid JSON, and error envelopes", () => {
  assert.equal(parseCasePayload("").errorCode, "EMPTY_INPUT");
  assert.equal(parseCasePayload("   \n ").errorCode, "EMPTY_INPUT");
  assert.equal(parseCasePayload("null").errorCode, "NULL_PAYLOAD");
  assert.equal(parseCasePayload("{bad json").errorCode, "INVALID_JSON");

  const apiErr = parseCasePayload(
    JSON.stringify({ data: null, error: { developerMessage: "Unauthorized" } })
  );
  assert.equal(apiErr.ok, false);
  assert.equal(apiErr.errorCode, "USCIS_API_ERROR");
  assert.match(apiErr.errorHint, /Unauthorized/);
});

test("10. parseCasePayload unwraps { data: {...} } and direct { receiptNumber } payloads", () => {
  const wrapped = parseCasePayload(JSON.stringify(SAMPLE_CASE_BEFORE));
  assert.equal(wrapped.ok, true);
  assert.equal(wrapped.data.receiptNumber, "IOE0929990001");

  const direct = parseCasePayload(JSON.stringify(SAMPLE_CASE_BEFORE.data));
  assert.equal(direct.ok, true);
  assert.equal(direct.data.formType, "I-485");

  const missing = parseCasePayload(JSON.stringify({ foo: "bar" }));
  assert.equal(missing.ok, false);
  assert.equal(missing.errorCode, "MISSING_CASE_DATA");
});

test("11. analyzeCase decodes SAMPLE_CASE_BEFORE without silent touch", () => {
  const analyzed = analyzeCase(SAMPLE_CASE_BEFORE, "2026-07-08T16:40:00.000Z");
  assert.equal(analyzed.receiptNumber, "IOE0929990001");
  assert.equal(analyzed.formType, "I-485");
  assert.equal(analyzed.silentTouchDetected, false);
  assert.equal(analyzed.daysSinceUpdate, 10);
  assert.equal(analyzed.daysSinceSubmission, 26);
  assert.equal(analyzed.flags.ackedByAdjudicatorAndCms, true);
  assert.equal(analyzed.flags.closed, false);
  assert.equal(analyzed.evidenceRequestsCount, 0);
  assert.equal(analyzed.noticesCount, 1);
  assert.equal(analyzed.events.length, 2);
  assert.equal(analyzed.events[0].eventCode, "IAF");
  assert.equal(analyzed.events[1].decoded.stage, "Biometrics");
  assert.match(analyzed.rawHash, /^cac_[0-9a-f]{8}$/);
});

test("12. analyzeCase detects silent touch on SAMPLE_CASE_AFTER and respects 60s threshold", () => {
  const after = analyzeCase(SAMPLE_CASE_AFTER, "2026-07-20T19:15:30.000Z");
  assert.equal(after.silentTouchDetected, true);
  assert.match(after.silentTouchReason, /FTA0/);
  assert.equal(after.lastEventTimestamp, "2026-07-15T11:05:00.000Z");

  // Exactly 60s gap -> not silent touch; 61s gap -> silent touch
  const base = {
    receiptNumber: "IOE0920000001",
    updatedAtTimestamp: "2026-07-01T12:01:00.000Z",
    events: [{ eventCode: "IAF", createdAtTimestamp: "2026-07-01T12:00:00.000Z" }],
  };
  assert.equal(analyzeCase(base).silentTouchDetected, false);

  const over = {
    ...base,
    updatedAtTimestamp: "2026-07-01T12:01:01.000Z",
  };
  assert.equal(analyzeCase(over).silentTouchDetected, true);
});

test("13. analyzeCase detects silent touch when events array is empty but updatedAt advanced", () => {
  const emptyEventsCase = {
    receiptNumber: "IOE0920000002",
    submissionTimestamp: "2026-06-01T10:00:00.000Z",
    updatedAtTimestamp: "2026-06-15T10:00:00.000Z",
    events: [],
  };
  const res = analyzeCase(emptyEventsCase, "2026-06-20T10:00:00.000Z");
  assert.equal(res.silentTouchDetected, true);
  assert.equal(res.lastEventTimestamp, "");
});

test("14. analyzeCase sorts out-of-order events chronologically and produces deterministic rawHash", () => {
  const unordered = {
    receiptNumber: "IOE0920000003",
    formType: "N-400",
    updatedAtTimestamp: "2026-07-10T10:00:00.000Z",
    events: [
      { eventCode: "FTA0", createdAtTimestamp: "2026-07-10T10:00:00.000Z" },
      { eventCode: "IAF", createdAtTimestamp: "2026-07-01T10:00:00.000Z" },
    ],
  };
  const a1 = analyzeCase(unordered);
  const a2 = analyzeCase({
    ...unordered,
    applicantName: "Should Not Change Non-PII Hash",
    events: [...unordered.events].reverse(),
  });
  assert.equal(a1.events[0].eventCode, "IAF");
  assert.equal(a1.events[1].eventCode, "FTA0");
  assert.equal(a1.rawHash, a2.rawHash);
});

test("15. diffSnapshots computes timestamp delta, addedEvents, and flagChanges", () => {
  const prev = analyzeCase(SAMPLE_CASE_BEFORE, "2026-07-20T00:00:00.000Z");
  const curr = analyzeCase(SAMPLE_CASE_AFTER, "2026-07-20T00:00:00.000Z");
  const diff = diffSnapshots(prev, curr);

  assert.equal(diff.hasChanges, true);
  assert.equal(diff.updatedAtChanged, true);
  assert.equal(diff.updatedAtDeltaMs, 1823730000);
  assert.equal(diff.updatedAtDeltaLabel, "+21d 2h 35m");
  assert.equal(diff.addedEvents.length, 1);
  assert.equal(diff.addedEvents[0].eventCode, "FTA0");
  assert.deepEqual(diff.flagChanges, []);

  const sameDiff = diffSnapshots(prev, prev);
  assert.equal(sameDiff.hasChanges, false);
  assert.equal(sameDiff.updatedAtDeltaLabel, "0m");
});

test("16. diffSnapshots detects flagChanges accurately", () => {
  const prev = analyzeCase(SAMPLE_CASE_BEFORE);
  const curr = analyzeCase({
    ...SAMPLE_CASE_BEFORE.data,
    actionRequired: true,
    closed: true,
  });
  const diff = diffSnapshots(prev, curr);
  assert.equal(diff.hasChanges, true);
  assert.equal(diff.flagChanges.length, 2);
  assert.deepEqual(
    diff.flagChanges.map((f) => f.flag).sort(),
    ["actionRequired", "closed"]
  );
});

test("17. redactCaseForShare masks receipt in prefix, last4, and full modes and strips PII", () => {
  const analyzed = analyzeCase({
    ...SAMPLE_CASE_AFTER.data,
    applicantName: "Jane Doe",
    aNumber: "A098765432",
    address: "123 Main St",
  });

  const prefixMode = redactCaseForShare(analyzed, { maskMode: "prefix" });
  assert.equal(prefixMode.maskedReceipt, "IOE092XXXXXXX");
  assert.equal(prefixMode.statusLabel, "Silent Touch Detected");

  const last4Mode = redactCaseForShare(analyzed, { maskMode: "last4" });
  assert.equal(last4Mode.maskedReceipt, "XXXXXXXXX0001");

  const fullMode = redactCaseForShare(analyzed, { maskMode: "full" });
  assert.equal(fullMode.maskedReceipt, "REDACTED");

  const serialized = JSON.stringify(prefixMode);
  assert.ok(!serialized.includes("IOE0929990001"), "Raw receipt leaked");
  assert.ok(!serialized.includes("Jane Doe"), "Applicant name leaked");
  assert.ok(!serialized.includes("A098765432"), "A-Number leaked");
  assert.ok(!serialized.includes("123 Main St"), "Address leaked");
});

test("18. formatDurationDelta handles positive, negative, seconds, and zero", () => {
  assert.equal(formatDurationDelta(0), "0m");
  assert.equal(formatDurationDelta(45_000), "+45s");
  assert.equal(formatDurationDelta(-3 * 86_400_000 - 4 * 3_600_000 - 12 * 60_000), "-3d 4h 12m");
});

test("19. parseCbpTravelHistory parses paired YYYY-MM-DD, MM/DD/YYYY, and CSV lines", () => {
  const input = [
    "Departure,Return,Notes",
    "2024-01-10 -> 2024-01-25 Canada",
    "03/05/2025, 03/12/2025, Mexico trip",
  ].join("\n");

  const res = parseCbpTravelHistory(input);
  assert.equal(res.warnings.length, 0);
  assert.equal(res.trips.length, 2);
  assert.deepEqual(res.trips[0], {
    departDate: "2024-01-10",
    returnDate: "2024-01-25",
    note: "Canada",
  });
  assert.deepEqual(res.trips[1], {
    departDate: "2025-03-05",
    returnDate: "2025-03-12",
    note: "Mexico trip",
  });
});

test("20. parseCbpTravelHistory pairs reverse-chronological CBP I-94 Arrival/Departure rows", () => {
  const cbpPaste = [
    "Date\tType\tLocation",
    "2025-05-14\tArrival\tSFO - San Francisco",
    "2025-05-01\tDeparture\tSFO - San Francisco",
    "2024-08-19\tArrival\tJFK - New York",
    "2024-08-03\tDeparture\tJFK - New York",
  ].join("\n");

  const res = parseCbpTravelHistory(cbpPaste);
  assert.equal(res.warnings.length, 0);
  assert.equal(res.trips.length, 2);
  assert.deepEqual(res.trips[0], {
    departDate: "2024-08-03",
    returnDate: "2024-08-19",
    note: "JFK - New York",
  });
  assert.deepEqual(res.trips[1], {
    departDate: "2025-05-01",
    returnDate: "2025-05-14",
    note: "SFO - San Francisco",
  });
});

test("21. parseCbpTravelHistory emits warnings for unmatched CBP events and reversed dates", () => {
  const messy = [
    "2024-01-10\tArrival\tLAX",
    "2024-06-15 -> 2024-06-01 Bad reversed trip",
    "2025-02-01\tDeparture\tORD",
  ].join("\n");

  const res = parseCbpTravelHistory(messy);
  assert.equal(res.trips.length, 0);
  assert.equal(res.warnings.length, 3);
});

test("22. calculateN400Presence USCIS day-counting: same-day = 0, overnight = 0, 2-day span = 1 day outside", () => {
  const res = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-01-01",
    trips: [
      { departDate: "2024-05-01", returnDate: "2024-05-01", note: "Same day" },
      { departDate: "2024-06-01", returnDate: "2024-06-02", note: "Overnight" },
      { departDate: "2024-07-01", returnDate: "2024-07-03", note: "2-day span" },
    ],
  });

  assert.equal(res.part8Rows[0].daysOutside, 0);
  assert.equal(res.part8Rows[1].daysOutside, 0);
  assert.equal(res.part8Rows[2].daysOutside, 1);
  assert.equal(res.totalDaysOutside, 1);
});

test("23. calculateN400Presence distinguishes 179-day safe vs 180-day presumption vs 364-day vs 365-day break", () => {
  // 179 days outside: depart 2024-01-01 -> return 2024-06-29 (daysBetween=180 -> 179 outside)
  const safe179 = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-01-01",
    trips: [{ departDate: "2024-01-01", returnDate: "2024-06-29", note: "179d" }],
  });
  assert.equal(safe179.part8Rows[0].daysOutside, 179);
  assert.equal(safe179.has180DayWarning, false);
  assert.equal(safe179.has365DayBreak, false);

  // 180 days outside: depart 2024-01-01 -> return 2024-06-30 (daysBetween=181 -> 180 outside)
  const warn180 = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-01-01",
    trips: [{ departDate: "2024-01-01", returnDate: "2024-06-30", note: "180d" }],
  });
  assert.equal(warn180.part8Rows[0].daysOutside, 180);
  assert.equal(warn180.has180DayWarning, true);
  assert.equal(warn180.has365DayBreak, false);

  // 364 days outside: 2023-01-01 -> 2024-01-01 (365 between -> 364 outside) -> 180 warning, NOT 365 break
  const warn364 = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-01-01",
    trips: [{ departDate: "2023-01-01", returnDate: "2024-01-01", note: "364d" }],
  });
  assert.equal(warn364.part8Rows[0].daysOutside, 364);
  assert.equal(warn364.has180DayWarning, true);
  assert.equal(warn364.has365DayBreak, false);

  // 365 days outside: 2023-01-01 -> 2024-01-02 (366 between -> 365 outside) -> 365 automatic break!
  const break365 = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-01-01",
    trips: [{ departDate: "2023-01-01", returnDate: "2024-01-02", note: "365d" }],
  });
  assert.equal(break365.part8Rows[0].daysOutside, 365);
  assert.equal(break365.has365DayBreak, true);
  assert.equal(break365.meetsPresenceRequirement, false);
});

test("24. calculateN400Presence clips trips straddling windowStart and targetFilingDate", () => {
  // Target 2026-07-01 => windowStart = 2021-07-01.
  // Trip 1: 2021-06-20 -> 2021-07-10 => 19 days outside total; July 1..July 9 = 9 days inside window
  // Trip 2: 2026-06-25 -> 2026-07-10 => 14 days outside total; June 26..June 30 = 5 days inside window
  const res = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-07-01",
    trips: [
      { departDate: "2021-06-20", returnDate: "2021-07-10", note: "Start straddle" },
      { departDate: "2026-06-25", returnDate: "2026-07-10", note: "End straddle" },
    ],
  });

  assert.equal(res.part8Rows[0].daysOutside, 19);
  assert.equal(res.part8Rows[0].daysOutsideInWindow, 9);
  assert.equal(res.part8Rows[0].clippedToWindow, true);

  assert.equal(res.part8Rows[1].daysOutside, 14);
  assert.equal(res.part8Rows[1].daysOutsideInWindow, 5);
  assert.equal(res.part8Rows[1].clippedToWindow, true);

  assert.equal(res.totalDaysOutside, 14);
});

test("25. calculateN400Presence supports 3-year rule (548 days) and exact 90-day early filing date", () => {
  // residentSince 2023-06-15 + 3yr = 2026-06-15; minus 90 calendar days = 2026-03-17
  const res = calculateN400Presence({
    ruleYears: 3,
    residentSince: "2023-06-15",
    targetFilingDate: "2026-03-17",
    trips: [],
  });
  assert.equal(res.requiredPresenceDays, 548);
  assert.equal(res.statutoryWindowDays, 1095);
  assert.equal(res.earliestFilingDate, "2026-03-17");
  assert.equal(res.canFileEarlyOnTarget, true);
  assert.equal(res.meetsPresenceRequirement, true);

  // Filing 1 day before earliestFilingDate fails early filing check
  const tooSoon = calculateN400Presence({
    ruleYears: 3,
    residentSince: "2023-06-15",
    targetFilingDate: "2026-03-16",
    trips: [],
  });
  assert.equal(tooSoon.canFileEarlyOnTarget, false);
  assert.equal(tooSoon.meetsPresenceRequirement, false);
  assert.ok(tooSoon.warnings.some((w) => w.code === "EARLY_FILING_TOO_SOON"));
});

test("26. calculateN400Presence handles leap-year Feb 29 anniversary and SAMPLE_TRIPS_5YR", () => {
  // 2020-02-29 + 5yr -> 2025-02-28; minus 90 days = 2024-11-30
  const leap = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-02-29",
    targetFilingDate: "2025-03-01",
    trips: SAMPLE_TRIPS_5YR,
  });
  assert.equal(leap.anniversaryDate, "2025-02-28");
  assert.equal(leap.earliestFilingDate, "2024-11-30");
  assert.equal(leap.part8Rows.length, 4);
  assert.equal(leap.meetsPresenceRequirement, true);
  assert.ok(leap.daysPresent > 913);
});

test("27. calculateN400Presence deduplicates overlapping trips and formats RFC-4180 CSV", () => {
  const res = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-01-01",
    trips: [
      { departDate: "2024-03-01", returnDate: "2024-03-11", note: 'Visit "Rome, IT"' },
      { departDate: "2024-03-05", returnDate: "2024-03-15", note: "Overlap trip" },
    ],
  });
  // Abroad days: Mar 2..10 (9 days) U Mar 6..14 (9 days) = Mar 2..14 = 13 unique days
  assert.equal(res.totalDaysOutside, 13);
  assert.ok(res.warnings.some((w) => w.code === "OVERLAPPING_TRIPS"));
  assert.match(res.csvText, /^Trip,Departure Date,Return Date/);
  assert.match(res.csvText, /"Visit ""Rome, IT"""/);
});

test("28. calculateN400Presence flags insufficient physical presence (< 913 days)", () => {
  const res = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-01-01",
    trips: [
      { departDate: "2022-01-01", returnDate: "2022-12-01", note: "Long trip 1" },
      { departDate: "2023-02-01", returnDate: "2023-12-01", note: "Long trip 2" },
      { departDate: "2024-02-01", returnDate: "2024-12-01", note: "Long trip 3" },
    ],
  });
  assert.equal(res.meetsPhysicalPresenceOnly, false);
  assert.equal(res.meetsPresenceRequirement, false);
  assert.ok(res.warnings.some((w) => w.code === "INSUFFICIENT_PHYSICAL_PRESENCE"));
});

test("29. parseCbpTravelHistory does not misinterpret Indiana 'IN' as arrival", () => {
  const res = parseCbpTravelHistory([
    "2024-05-12\tArrival\tIndianapolis, IN",
    "2024-05-01\tDeparture\tIndianapolis, IN",
  ].join("\n"));
  assert.equal(res.warnings.length, 0);
  assert.equal(res.trips.length, 1);
  assert.equal(res.trips[0].departDate, "2024-05-01");
  assert.equal(res.trips[0].returnDate, "2024-05-12");
});

test("30. analyzeCase extracts notices, evidenceRequests, currentStage, reachedStages, and nextActions", () => {
  const before = analyzeCase(SAMPLE_CASE_BEFORE, "2026-07-08T16:40:00.000Z");
  assert.equal(before.notices.length, 1);
  assert.equal(before.notices[0].letterId, "NTC-2026-001");
  assert.equal(before.currentStage, "Biometrics");
  assert.deepEqual(before.reachedStages, ["Intake", "Biometrics"]);
  assert.deepEqual(before.nextActions, ["ROUTINE_QUEUE_WAIT"]);

  const after = analyzeCase(SAMPLE_CASE_AFTER, "2026-07-20T19:15:30.000Z");
  assert.equal(after.currentStage, "Review");
  assert.deepEqual(after.reachedStages, ["Intake", "Biometrics", "Review"]);
  assert.ok(after.nextActions.includes("SILENT_TOUCH_CHECK_DOCS"));

  const urgent = analyzeCase({
    ...SAMPLE_CASE_BEFORE.data,
    actionRequired: true,
    cmsFailure: true,
    evidenceRequests: [{ evidenceRequestId: "EV-1", createdAt: "2026-07-01", responseDeadline: "2026-09-20", status: "Open" }],
  });
  assert.equal(urgent.evidenceRequests.length, 1);
  assert.ok(urgent.nextActions.includes("ACTION_REQUIRED_URGENT"));
  assert.ok(urgent.nextActions.includes("CMS_SYNC_FAILURE"));
});

test("31. parseCasePayload handles UTF-8 BOM and markdown code fences cleanly", () => {
  const bomFenced = `\uFEFF\`\`\`json\n${JSON.stringify(SAMPLE_CASE_BEFORE)}\n\`\`\``;
  const res = parseCasePayload(bomFenced);
  assert.equal(res.ok, true);
  assert.equal(res.data.receiptNumber, "IOE0929990001");
});

test("32. parseCbpTravelHistory supports month-name dates and ISO timestamps", () => {
  const input = [
    "May 14, 2025\tArrival\tSFO",
    "May 01, 2025\tDeparture\tSFO",
    "2024-02-01T10:00:00Z -> 2024-02-10T18:00:00Z Tokyo",
  ].join("\n");
  const res = parseCbpTravelHistory(input);
  assert.equal(res.warnings.length, 0);
  assert.equal(res.trips.length, 2);
  assert.equal(res.trips[0].departDate, "2024-02-01");
  assert.equal(res.trips[0].returnDate, "2024-02-10");
  assert.equal(res.trips[1].departDate, "2025-05-01");
  assert.equal(res.trips[1].returnDate, "2025-05-14");
});

test("33. calculateN400Presence computes remainingAbroadBudgetDays, daysUntilEarliestFiling, and presencePercent", () => {
  const ready = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2020-01-01",
    targetFilingDate: "2026-01-01",
    trips: [{ departDate: "2024-01-01", returnDate: "2024-01-11", note: "10d" }],
  });
  assert.equal(ready.presencePercent, 100);
  assert.equal(ready.daysUntilEarliestFiling, 0);
  assert.equal(ready.remainingAbroadBudgetDays, ready.daysPresent - 913);

  const tooSoon = calculateN400Presence({
    ruleYears: 3,
    residentSince: "2023-06-15",
    targetFilingDate: "2026-03-10",
    trips: [],
  });
  assert.equal(tooSoon.daysUntilEarliestFiling, 7);
});

test("34. localized metadata fields (errorCode, errorDetail, silentTouchMode, warningItems, warning params)", () => {
  assert.equal(buildMyUscisEndpoint("").errorCode, "EMPTY_RECEIPT");
  assert.equal(buildMyUscisEndpoint("BAD123").errorCode, "INVALID_FORMAT");
  const msc = buildMyUscisEndpoint("MSC2390012345");
  assert.equal(msc.isKnownLegacyPrefix, true);

  const apiErr = parseCasePayload(JSON.stringify({ error: { message: "Forbidden" } }));
  assert.equal(apiErr.errorCode, "USCIS_API_ERROR");
  assert.equal(apiErr.errorDetail, "Forbidden");

  const after = analyzeCase(SAMPLE_CASE_AFTER);
  assert.equal(after.silentTouchMode, "ahead_of_event");
  assert.equal(after.silentTouchEventCode, "FTA0");
  assert.ok(after.silentTouchDeltaLabel.length > 0);

  const cbp = parseCbpTravelHistory("Not a date row\n2025-01-01\tArrival\tSFO");
  assert.equal(cbp.warningItems.length, 2);
  assert.equal(cbp.warningItems[0].code, "CBP_NO_DATE");
  assert.equal(cbp.warningItems[1].code, "CBP_UNMATCHED_ARRIVAL");

  const n400 = calculateN400Presence({
    ruleYears: 5,
    residentSince: "2024-01-01",
    targetFilingDate: "2026-01-01",
    trips: [{ departDate: "2024-02-01", returnDate: "2024-10-01", note: "Long" }],
  });
  const w180 = n400.warnings.find((w) => w.code === "CONTINUOUS_RESIDENCE_WARNING_180");
  assert.ok(w180 && w180.params.daysOutside === 242);
});

test("35. analyzeCase computes inter-event dwell time, stageDates, and diagnosisKey", () => {
  const before = analyzeCase(SAMPLE_CASE_BEFORE);
  assert.equal(before.events[0].deltaFromPrevDays, 0);
  assert.equal(before.events[0].deltaFromPrevLabel, "+0d");
  assert.equal(before.events[1].deltaFromPrevDays, 16);
  assert.equal(before.events[1].deltaFromPrevLabel, "+16d");
  assert.equal(before.stageDates.Intake, "2026-06-12");
  assert.equal(before.stageDates.Biometrics, "2026-06-28");
  assert.equal(before.diagnosisKey, "ROUTINE_PROGRESS");

  const after = analyzeCase(SAMPLE_CASE_AFTER);
  assert.equal(after.stageDates.Review, "2026-07-15");
  assert.equal(after.diagnosisKey, "SILENT_TOUCH_WITH_NOTICES");

  const holdCase = analyzeCase({
    ...SAMPLE_CASE_BEFORE.data,
    events: [{ eventCode: "FOB", createdAtTimestamp: "2026-07-01T10:00:00.000Z" }],
  });
  assert.equal(holdCase.diagnosisKey, "HOLD_WAIT");

  const holdLiftedCase = analyzeCase({
    ...SAMPLE_CASE_BEFORE.data,
    events: [
      { eventCode: "FOB", createdAtTimestamp: "2026-07-01T10:00:00.000Z" },
      { eventCode: "FT", createdAtTimestamp: "2026-07-05T10:00:00.000Z" },
    ],
  });
  assert.equal(holdLiftedCase.diagnosisKey, "ROUTINE_PROGRESS");

  const evidenceCase = analyzeCase({
    ...SAMPLE_CASE_BEFORE.data,
    events: [{ eventCode: "IK", createdAtTimestamp: "2026-07-01T10:00:00.000Z" }],
  });
  assert.equal(evidenceCase.diagnosisKey, "EVIDENCE");

  for (const decCode of ["H008", "EA", "DA"]) {
    const decCase = analyzeCase({
      ...SAMPLE_CASE_BEFORE.data,
      events: [{ eventCode: decCode, createdAtTimestamp: "2026-07-01T10:00:00.000Z" }],
    });
    assert.equal(decCase.diagnosisKey, "DECISION", `${decCode} should diagnose DECISION`);
  }

  const closedCase = analyzeCase({ ...SAMPLE_CASE_BEFORE.data, closed: true });
  assert.equal(closedCase.diagnosisKey, "CLOSED");
});

test("36. NIEM 5.0 & community code corrections prevent fatal inversions", () => {
  const h008 = lookupEventCode("H008");
  assert.equal(h008.stage, "Decision");
  assert.match(h008.mythNote, /July 22.?23, 2026/);
  assert.equal(lookupEventCode("EA").stage, "Decision");
  assert.match(lookupEventCode("EA").title, /Denial/i);
  assert.equal(lookupEventCode("IK").stage, "Evidence");
  assert.equal(lookupEventCode("HA").stage, "Evidence");
  assert.equal(lookupEventCode("FJ").stage, "Interview");
  assert.equal(lookupEventCode("FL").stage, "Interview");
  assert.match(lookupEventCode("FL").title, /Failed to Appear/i);
  assert.equal(lookupEventCode("IAF").stage, "Intake");
  assert.match(lookupEventCode("FTA0").summary, /DATABASE CHECKS RECEIVED/);
});

test("37. parseCbpTravelHistory pairs same-day departures/arrivals and consecutive same-date turns cleanly", () => {
  const sameDay = parseCbpTravelHistory([
    "2025-03-10\tDeparture\tDetroit",
    "2025-03-10\tArrival\tDetroit",
  ].join("\n"));
  assert.equal(sameDay.warnings.length, 0);
  assert.equal(sameDay.trips.length, 1);
  assert.equal(sameDay.trips[0].departDate, "2025-03-10");
  assert.equal(sameDay.trips[0].returnDate, "2025-03-10");

  // Previous open trip returns same day another trip departs (reverse order in CBP table)
  const backToBack = parseCbpTravelHistory([
    "2025-06-10\tArrival\tJFK",
    "2025-06-05\tDeparture\tJFK",
    "2025-06-05\tArrival\tJFK",
    "2025-06-01\tDeparture\tJFK",
  ].join("\n"));
  assert.equal(backToBack.warnings.length, 0);
  assert.equal(backToBack.trips.length, 2);
  assert.deepEqual(
    backToBack.trips.map((t) => [t.departDate, t.returnDate]),
    [["2025-06-01", "2025-06-05"], ["2025-06-05", "2025-06-10"]]
  );
});
