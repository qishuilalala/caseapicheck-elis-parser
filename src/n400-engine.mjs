/**
 * Pure zero-DOM N-400 Physical Presence & CBP I-94 Travel History Engine.
 * Re-exported by src/engine.mjs and split into assets/n400-<hash>.js for N-400 pages.
 */

const DAY_MS = 86_400_000;

export const SAMPLE_TRIPS_5YR = Object.freeze([
  {
    departDate: "2022-07-10",
    returnDate: "2022-07-24",
    note: "Canada family visit",
  },
  {
    departDate: "2023-12-18",
    returnDate: "2024-01-09",
    note: "Winter holiday abroad",
  },
  {
    departDate: "2024-08-03",
    returnDate: "2024-08-19",
    note: "UK conference",
  },
  {
    departDate: "2025-11-05",
    returnDate: "2025-11-18",
    note: "Japan vacation",
  },
]);

function isValidYmd(year, month, day) {
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const d = new Date(Date.UTC(year, month - 1, day));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day
  );
}

function formatYmd(year, month, day) {
  return `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`;
}

const MONTH_NAME_MAP = {
  jan: 1, january: 1,
  feb: 2, february: 2,
  mar: 3, march: 3,
  apr: 4, april: 4,
  may: 5,
  jun: 6, june: 6,
  jul: 7, july: 7,
  aug: 8, august: 8,
  sep: 9, sept: 9, september: 9,
  oct: 10, october: 10,
  nov: 11, november: 11,
  dec: 12, december: 12,
};

function normalizeDateToken(token) {
  const s = String(token ?? "").trim();
  const isoPrefix = /^(\d{4}-\d{2}-\d{2})T/.exec(s);
  if (isoPrefix) {
    return normalizeDateToken(isoPrefix[1]);
  }
  let m = /^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$/.exec(s);
  if (m) {
    const y = Number(m[1]);
    const mo = Number(m[2]);
    const d = Number(m[3]);
    return isValidYmd(y, mo, d) ? formatYmd(y, mo, d) : "";
  }
  m = /^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$/.exec(s);
  if (m) {
    const mo = Number(m[1]);
    const d = Number(m[2]);
    const y = Number(m[3]);
    return isValidYmd(y, mo, d) ? formatYmd(y, mo, d) : "";
  }
  m = /^([A-Za-z]{3,9})\s+(\d{1,2}),?\s+(\d{4})$/.exec(s);
  if (m) {
    const mo = MONTH_NAME_MAP[m[1].toLowerCase()];
    const d = Number(m[2]);
    const y = Number(m[3]);
    return mo && isValidYmd(y, mo, d) ? formatYmd(y, mo, d) : "";
  }
  m = /^(\d{1,2})\s+([A-Za-z]{3,9}),?\s+(\d{4})$/.exec(s);
  if (m) {
    const d = Number(m[1]);
    const mo = MONTH_NAME_MAP[m[2].toLowerCase()];
    const y = Number(m[3]);
    return mo && isValidYmd(y, mo, d) ? formatYmd(y, mo, d) : "";
  }
  return "";
}

function parseYmdUtcMs(ymd) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(ymd ?? "").trim());
  if (!m) return NaN;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (!isValidYmd(y, mo, d)) return NaN;
  return Date.UTC(y, mo - 1, d);
}

function daysBetweenYmd(startYmd, endYmd) {
  const startMs = parseYmdUtcMs(startYmd);
  const endMs = parseYmdUtcMs(endYmd);
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) return NaN;
  return Math.round((endMs - startMs) / DAY_MS);
}

function addDaysYmd(ymd, deltaDays) {
  const ms = parseYmdUtcMs(ymd);
  if (!Number.isFinite(ms)) return "";
  const d = new Date(ms + deltaDays * DAY_MS);
  return formatYmd(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate());
}

function addYearsYmd(ymd, deltaYears) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(ymd ?? "").trim());
  if (!m) return "";
  const targetYear = Number(m[1]) + deltaYears;
  const month = Number(m[2]);
  const day = Number(m[3]);
  const maxDay = new Date(Date.UTC(targetYear, month, 0)).getUTCDate();
  return formatYmd(targetYear, month, Math.min(day, maxDay));
}

export function parseCbpTravelHistory(rawText) {
  const text = String(rawText ?? "").trim();
  const trips = [];
  const warnings = [];
  const warningItems = [];
  const pushWarn = (code, params, message) => {
    warnings.push(message);
    warningItems.push({ code, params: params || {}, message });
  };

  if (!text) {
    return { trips, warnings, warningItems };
  }

  const lines = text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  const dateRegex = /\b(\d{4}[-/]\d{1,2}[-/]\d{1,2}(?:T[0-9:.Z+-]+)?|\d{1,2}[-/]\d{1,2}[-/]\d{4}|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?),?\s+\d{4})\b/gi;
  const cbpEvents = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const matches = [...line.matchAll(dateRegex)];

    if (matches.length === 0) {
      if (/^(date|row|#|depart|departure|arrival|type|location|port)/i.test(line)) {
        continue;
      }
      pushWarn("CBP_NO_DATE", { line: idx + 1, sample: line.slice(0, 60) }, `Line ${idx + 1}: no valid date found ("${line.slice(0, 60)}").`);
      continue;
    }

    if (matches.length >= 2) {
      const d1 = normalizeDateToken(matches[0][1]);
      const d2 = normalizeDateToken(matches[1][1]);
      if (!d1 || !d2) {
        pushWarn("CBP_INVALID_CALENDAR", { line: idx + 1, sample: line.slice(0, 60) }, `Line ${idx + 1}: invalid calendar date ("${line.slice(0, 60)}").`);
        continue;
      }
      if (d1 > d2) {
        pushWarn(
          "CBP_REVERSED_ROW",
          { line: idx + 1, d1, d2 },
          `Line ${idx + 1}: departure date (${d1}) is after return date (${d2}); skipped.`
        );
        continue;
      }
      const afterSecond = line
        .slice(matches[1].index + matches[1][0].length)
        .replace(/^[\s,|;\-]+/, "")
        .trim();
      trips.push({
        departDate: d1,
        returnDate: d2,
        note: afterSecond,
      });
      continue;
    }

    const d = normalizeDateToken(matches[0][1]);
    if (!d) {
      pushWarn("CBP_INVALID_CALENDAR", { line: idx + 1, sample: line.slice(0, 60) }, `Line ${idx + 1}: invalid calendar date ("${line.slice(0, 60)}").`);
      continue;
    }

    const isDeparture = /\b(depart(?:ure|ed)?|exit(?:ed)?|left)\b/i.test(line);
    const isArrival = /\b(arriv(?:al|ed|e)|entry|re-?entry|entered)\b/i.test(line);

    if (isDeparture && !isArrival) {
      const note = line
        .replace(matches[0][0], "")
        .replace(/\b(depart(?:ure|ed)?|exit(?:ed)?|left)\b/gi, "")
        .replace(/^[\s,|;\-]+|[\s,|;\-]+$/g, "")
        .replace(/[\t,|]+/g, " ")
        .trim();
      cbpEvents.push({ date: d, type: "departure", note, lineNo: idx + 1 });
    } else if (isArrival && !isDeparture) {
      const note = line
        .replace(matches[0][0], "")
        .replace(/\b(arriv(?:al|ed|e)|entry|re-?entry|entered)\b/gi, "")
        .replace(/^[\s,|;\-]+|[\s,|;\-]+$/g, "")
        .replace(/[\t,|]+/g, " ")
        .trim();
      cbpEvents.push({ date: d, type: "arrival", note, lineNo: idx + 1 });
    } else {
      pushWarn(
        "CBP_SINGLE_DATE_UNMARKED",
        { line: idx + 1, date: d },
        `Line ${idx + 1}: found single date ${d} without Departure/Arrival marker or return date.`
      );
    }
  }

  if (cbpEvents.length > 0) {
    const byDate = new Map();
    for (const ev of cbpEvents) {
      if (!byDate.has(ev.date)) byDate.set(ev.date, []);
      byDate.get(ev.date).push(ev);
    }
    const sortedDates = [...byDate.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    let openDeparture = null;

    const buildNote = (depNote, arrNote) => {
      const parts = [depNote, arrNote].filter(Boolean);
      return parts.length === 2 && parts[0] === parts[1] ? parts[0] : parts.join(" -> ");
    };

    for (const d of sortedDates) {
      const dayEvents = byDate.get(d).sort((a, b) => a.lineNo - b.lineNo);
      const dayDeps = dayEvents.filter((e) => e.type === "departure");
      const dayArrs = dayEvents.filter((e) => e.type === "arrival");

      while (openDeparture && dayArrs.length > 0) {
        const arr = dayArrs.shift();
        trips.push({
          departDate: openDeparture.date,
          returnDate: arr.date,
          note: buildNote(openDeparture.note, arr.note),
        });
        openDeparture = null;
      }

      while (dayDeps.length > 0 && dayArrs.length > 0) {
        const dep = dayDeps.shift();
        const arr = dayArrs.shift();
        trips.push({
          departDate: dep.date,
          returnDate: arr.date,
          note: buildNote(dep.note, arr.note),
        });
      }

      for (const arr of dayArrs) {
        pushWarn(
          "CBP_UNMATCHED_ARRIVAL",
          { date: arr.date },
          `Arrival on ${arr.date} has no preceding departure in the pasted CBP log (may represent initial entry or pre-history travel).`
        );
      }

      for (const dep of dayDeps) {
        if (openDeparture) {
          pushWarn(
            "CBP_DOUBLE_DEPARTURE",
            { d1: openDeparture.date, d2: dep.date },
            `Unmatched departure on ${openDeparture.date} before another departure on ${dep.date}.`
          );
        }
        openDeparture = dep;
      }
    }
    if (openDeparture) {
      pushWarn(
        "CBP_OPEN_DEPARTURE",
        { date: openDeparture.date },
        `Departure on ${openDeparture.date} has no matching arrival yet (still abroad or missing row).`
      );
    }
  }

  trips.sort((a, b) =>
    a.departDate !== b.departDate
      ? a.departDate < b.departDate
        ? -1
        : 1
      : a.returnDate < b.returnDate
        ? -1
        : 1
  );

  return { trips, warnings, warningItems };
}

function csvEscape(value) {
  const s = String(value ?? "");
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function calculateN400Presence({
  ruleYears = 5,
  residentSince,
  targetFilingDate,
  trips = [],
} = {}) {
  const years = Number(ruleYears) === 3 ? 3 : 5;
  const requiredPresenceDays = years === 3 ? 548 : 913;
  const statutoryWindowDays = years === 3 ? 1095 : 1825;

  if (!Number.isFinite(parseYmdUtcMs(residentSince))) {
    throw new TypeError("residentSince must be a valid YYYY-MM-DD date.");
  }
  if (!Number.isFinite(parseYmdUtcMs(targetFilingDate))) {
    throw new TypeError("targetFilingDate must be a valid YYYY-MM-DD date.");
  }

  const anniversaryDate = addYearsYmd(residentSince, years);
  const earliestFilingDate = addDaysYmd(anniversaryDate, -90);
  const canFileEarlyOnTarget =
    targetFilingDate >= earliestFilingDate && targetFilingDate >= residentSince;

  const windowStart = addYearsYmd(targetFilingDate, -years);
  const effectiveStart = residentSince > windowStart ? residentSince : windowStart;
  const lprDaysInWindow = Math.max(0, daysBetweenYmd(effectiveStart, targetFilingDate));
  const windowAbroadCutoffEnd = addDaysYmd(targetFilingDate, -1);

  const warnings = [];
  if (targetFilingDate < earliestFilingDate) {
    warnings.push({
      severity: "critical",
      code: "EARLY_FILING_TOO_SOON",
      params: { targetFilingDate, earliestFilingDate },
      message: `Target filing date (${targetFilingDate}) is earlier than the 90-day early filing date (${earliestFilingDate}). Filing early risks denial under INA § 334(a).`,
    });
  }

  const normalizedTrips = [];
  const abroadIntervals = [];

  for (let i = 0; i < (trips || []).length; i += 1) {
    const t = trips[i];
    const departDate = normalizeDateToken(t?.departDate);
    const returnDate = normalizeDateToken(t?.returnDate);
    const note = String(t?.note ?? "").trim();

    if (!departDate || !returnDate) {
      warnings.push({
        severity: "warning",
        code: "INVALID_TRIP_DATE",
        params: { index: i + 1 },
        message: `Trip #${i + 1} has an invalid date and was skipped.`,
      });
      continue;
    }
    if (departDate > returnDate) {
      warnings.push({
        severity: "warning",
        code: "REVERSED_TRIP_DATES",
        params: { index: i + 1, departDate, returnDate },
        message: `Trip #${i + 1} (${departDate} -> ${returnDate}) has departure after return and was skipped.`,
      });
      continue;
    }

    const totalSpan = daysBetweenYmd(departDate, returnDate);
    const daysOutside = Math.max(0, totalSpan - 1);

    const fullAbroadStart = addDaysYmd(departDate, 1);
    const fullAbroadEnd = addDaysYmd(returnDate, -1);
    let daysOutsideInWindow = 0;
    let clippedToWindow = false;

    if (daysOutside > 0 && lprDaysInWindow > 0) {
      const clippedStart =
        fullAbroadStart > effectiveStart ? fullAbroadStart : effectiveStart;
      const clippedEnd =
        fullAbroadEnd < windowAbroadCutoffEnd ? fullAbroadEnd : windowAbroadCutoffEnd;
      if (clippedStart <= clippedEnd) {
        daysOutsideInWindow = daysBetweenYmd(clippedStart, clippedEnd) + 1;
        clippedToWindow =
          clippedStart !== fullAbroadStart || clippedEnd !== fullAbroadEnd;
        abroadIntervals.push({ start: clippedStart, end: clippedEnd });
      }
    }

    const overlapsWindow =
      daysOutsideInWindow > 0 ||
      (returnDate >= effectiveStart && departDate <= targetFilingDate);

    let continuousResidenceFlag = "OK";
    if (daysOutside >= 365) {
      continuousResidenceFlag = "BREAK_365_PLUS";
      if (overlapsWindow) {
        warnings.push({
          severity: "critical",
          code: "CONTINUOUS_RESIDENCE_BREAK_365",
          params: { departDate, returnDate, daysOutside },
          message: `Trip ${departDate} -> ${returnDate} (${daysOutside} days outside) is >= 365 days and triggers an automatic break of continuous residence under INA § 316(b).`,
        });
      }
    } else if (daysOutside >= 180) {
      continuousResidenceFlag = "PRESUMPTION_180_PLUS";
      if (overlapsWindow) {
        warnings.push({
          severity: "warning",
          code: "CONTINUOUS_RESIDENCE_WARNING_180",
          params: { departDate, returnDate, daysOutside },
          message: `Trip ${departDate} -> ${returnDate} (${daysOutside} days outside) is >= 180 days and creates a rebuttable presumption of breaking continuous residence.`,
        });
      }
    }

    normalizedTrips.push({
      departDate,
      returnDate,
      daysOutside,
      daysOutsideInWindow,
      overlapsWindow,
      clippedToWindow,
      continuousResidenceFlag,
      note,
    });
  }

  let totalDaysOutside = 0;
  if (abroadIntervals.length > 0) {
    abroadIntervals.sort((a, b) =>
      a.start !== b.start ? (a.start < b.start ? -1 : 1) : a.end < b.end ? -1 : 1
    );
    const merged = [abroadIntervals[0]];
    let overlapWarned = false;
    for (let i = 1; i < abroadIntervals.length; i += 1) {
      const curr = abroadIntervals[i];
      const prev = merged[merged.length - 1];
      if (curr.start <= prev.end) {
        if (!overlapWarned) {
          overlapWarned = true;
          warnings.push({
            severity: "warning",
            code: "OVERLAPPING_TRIPS",
            params: {},
            message:
              "Two or more trips have overlapping abroad dates; overlapping days were deduplicated in the total physical presence count.",
          });
        }
        if (curr.end > prev.end) {
          prev.end = curr.end;
        }
      } else {
        merged.push(curr);
      }
    }
    for (const seg of merged) {
      totalDaysOutside += daysBetweenYmd(seg.start, seg.end) + 1;
    }
  }

  const daysPresent = Math.max(0, lprDaysInWindow - totalDaysOutside);
  const surplusOrDeficitDays = daysPresent - requiredPresenceDays;
  const remainingAbroadBudgetDays = Math.max(0, surplusOrDeficitDays);
  const daysUntilEarliestFiling =
    targetFilingDate < earliestFilingDate
      ? Math.max(0, daysBetweenYmd(targetFilingDate, earliestFilingDate))
      : 0;
  const presencePercent = Math.min(
    100,
    Math.round((daysPresent / requiredPresenceDays) * 1000) / 10
  );
  const maxSingleTripDaysOutside = normalizedTrips.reduce(
    (max, row) => Math.max(max, row.overlapsWindow ? row.daysOutside : 0),
    0
  );
  const meetsPhysicalPresenceOnly = daysPresent >= requiredPresenceDays;
  const has365DayBreak = warnings.some(
    (w) => w.code === "CONTINUOUS_RESIDENCE_BREAK_365"
  );
  const has180DayWarning = warnings.some(
    (w) => w.code === "CONTINUOUS_RESIDENCE_WARNING_180"
  );

  if (!meetsPhysicalPresenceOnly) {
    warnings.push({
      severity: "critical",
      code: "INSUFFICIENT_PHYSICAL_PRESENCE",
      params: { daysPresent, requiredPresenceDays, shortDays: requiredPresenceDays - daysPresent },
      message: `Estimated physical presence (${daysPresent} days) is ${requiredPresenceDays - daysPresent} day(s) below the ${requiredPresenceDays}-day statutory requirement.`,
    });
  }

  const part8Rows = normalizedTrips.map((row, idx) => ({
    index: idx + 1,
    ...row,
  }));

  const csvHeader = [
    "Trip",
    "Departure Date",
    "Return Date",
    "Days Outside (Total)",
    "Days Outside (Window)",
    "Continuous Residence Flag",
    "Notes",
  ].join(",");

  const csvLines = part8Rows.map((r) =>
    [
      r.index,
      r.departDate,
      r.returnDate,
      r.daysOutside,
      r.daysOutsideInWindow,
      r.continuousResidenceFlag,
      csvEscape(r.note),
    ].join(",")
  );

  const csvText = [csvHeader, ...csvLines].join("\n");

  return {
    ruleYears: years,
    statutoryLabel:
      years === 3 ? "INA § 319(a) (3-Year Rule)" : "INA § 316(a) (5-Year Rule)",
    requiredPresenceDays,
    statutoryWindowDays,
    residentSince,
    targetFilingDate,
    windowStart,
    effectiveStart,
    anniversaryDate,
    earliestFilingDate,
    canFileEarlyOnTarget,
    lprDaysInWindow,
    totalDaysOutside,
    daysPresent,
    surplusOrDeficitDays,
    remainingAbroadBudgetDays,
    daysUntilEarliestFiling,
    presencePercent,
    maxSingleTripDaysOutside,
    meetsPhysicalPresenceOnly,
    meetsPresenceRequirement:
      meetsPhysicalPresenceOnly && canFileEarlyOnTarget && !has365DayBreak,
    has180DayWarning,
    has365DayBreak,
    warnings,
    part8Rows,
    csvText,
  };
}
