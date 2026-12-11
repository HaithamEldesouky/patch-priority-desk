// Patch Priority Desk - pure logic (no DOM, no network). Tested with node --test.
// Scoring is deterministic and explained, so the agent only reads and explains it.

export const TIERS = {
  P1: { label: "Patch now", days: 3, changeType: "Emergency change" },
  P2: { label: "This week", days: 7, changeType: "Expedited change" },
  P3: { label: "This month", days: 30, changeType: "Normal change" },
  P4: { label: "Normal cycle", days: 90, changeType: "Standard monthly patching" },
};

export const RULES_TEXT = [
  "Points: in CISA KEV (exploited in the wild) +50; KEV says known ransomware use +10;",
  "EPSS probability x 30 (0-30); CVSS 9+ = +20, 7+ = +10, 4+ = +5;",
  "internet-facing +15; affected machines 100+ = +10, 10+ = +6, 1+ = +3.",
  "Tier: 70+ = P1 Patch now (3 days), 50+ = P2 This week (7 days), 25+ = P3 This month (30 days), else P4 Normal cycle (90 days).",
  "Overrides: KEV and internet-facing, or KEV with known ransomware use, is always P1.",
].join(" ");

const CVE_RE = /CVE-\d{4}-\d{4,7}/gi;
const EXPOSED_RE = /\b(internet|external|public|exposed|dmz|internet-facing)\b/i;

/** Normalise one CVE id, or return null when it is not a CVE id. */
export function normCve(text) {
  const m = String(text || "").trim().match(/^CVE-(\d{4})-(\d{4,7})$/i);
  return m ? `CVE-${m[1]}-${m[2]}` : null;
}

/**
 * Pull CVE ids out of any pasted text (scanner export, advisory, list).
 * A number or the word "internet" on the same line as one CVE is read as its
 * machine count and exposure. Returns unique entries in first-seen order, max 100.
 */
export function parseCveText(text, max = 100) {
  const seen = new Map();
  for (const line of String(text || "").split(/\r?\n/)) {
    const ids = [...line.matchAll(CVE_RE)].map((m) => normCve(m[0]));
    if (!ids.length) continue;
    const rest = line.replace(CVE_RE, " ");
    const num = ids.length === 1 ? rest.match(/(?:^|[\s,;|:\t])(\d{1,6})(?=$|[\s,;|\t])/) : null;
    const exposed = ids.length === 1 && EXPOSED_RE.test(rest);
    for (const id of ids) {
      if (seen.has(id)) continue;
      if (seen.size >= max) return [...seen.values()];
      seen.set(id, { cve: id, assets: num ? Number(num[1]) : 0, internetFacing: exposed });
    }
  }
  return [...seen.values()];
}

/** Check entries given by the agent or a form. Returns {ok, entries} or {ok:false, reason, field}. */
export function validateEntries(entries, max = 100) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { ok: false, reason: "Give at least one CVE id, like CVE-2024-21412.", field: "cves" };
  }
  if (entries.length > max) return { ok: false, reason: `At most ${max} CVEs at a time.`, field: "cves" };
  const out = [];
  const seen = new Set();
  for (const e of entries) {
    const cve = normCve(typeof e === "string" ? e : e && e.cve);
    if (!cve) return { ok: false, reason: `"${typeof e === "string" ? e : e && e.cve}" is not a CVE id (format CVE-YYYY-NNNN).`, field: "cves" };
    if (seen.has(cve)) continue;
    seen.add(cve);
    const assets = Number((e && e.assets) || 0);
    if (!Number.isInteger(assets) || assets < 0 || assets > 1000000) {
      return { ok: false, reason: `Machine count for ${cve} must be a whole number from 0 to 1000000.`, field: "assets" };
    }
    out.push({ cve, assets, internetFacing: Boolean(e && e.internetFacing) });
  }
  return { ok: true, entries: out };
}

function cvssPoints(cvss) {
  if (typeof cvss !== "number") return 0;
  if (cvss >= 9) return 20;
  if (cvss >= 7) return 10;
  if (cvss >= 4) return 5;
  return 0;
}

function assetPoints(n) {
  if (n >= 100) return 10;
  if (n >= 10) return 6;
  if (n >= 1) return 3;
  return 0;
}

/** Add days to an ISO date (YYYY-MM-DD), in UTC. */
export function addDays(iso, days) {
  const d = new Date(`${iso}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "2026-12-10" -> "Thu, Dec 10, 2026" */
export function longDate(iso) {
  const d = new Date(`${iso}T00:00:00Z`);
  return `${WEEKDAYS[d.getUTCDay()]}, ${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}, ${d.getUTCFullYear()}`;
}

/**
 * Score one CVE.
 * facts: {cve, kev (KEV record or null), epss (0..1 or null), epssPercentile, cvss (number or null),
 *         assets, internetFacing, title}
 */
export function scoreCve(facts, today) {
  const reasons = [];
  let points = 0;
  const kev = facts.kev || null;
  if (kev) {
    points += 50;
    reasons.push(`Exploited in the wild: on CISA KEV since ${kev.dateAdded} (US federal due date ${kev.dueDate}).`);
    if (kev.knownRansomwareCampaignUse === "Known") {
      points += 10;
      reasons.push("Used in ransomware campaigns (KEV).");
    }
  } else {
    reasons.push("Not on CISA KEV (no known exploitation listed).");
  }
  if (typeof facts.epss === "number") {
    const p = Math.round(facts.epss * 30);
    points += p;
    const pct = (facts.epss * 100).toFixed(facts.epss < 0.1 ? 2 : 1);
    reasons.push(`EPSS: ${pct}% chance of exploitation in the next 30 days${typeof facts.epssPercentile === "number" ? ` (higher than ${(facts.epssPercentile * 100).toFixed(0)}% of CVEs)` : ""}.`);
  } else {
    reasons.push("No EPSS score found.");
  }
  if (typeof facts.cvss === "number") {
    points += cvssPoints(facts.cvss);
    reasons.push(`CVSS base score ${facts.cvss.toFixed(1)}.`);
  } else {
    reasons.push("No CVSS score found.");
  }
  if (facts.internetFacing) {
    points += 15;
    reasons.push("Affected systems are internet-facing.");
  }
  const ap = assetPoints(facts.assets || 0);
  if (ap) {
    points += ap;
    reasons.push(`${facts.assets} affected machine(s).`);
  }
  let tier = points >= 70 ? "P1" : points >= 50 ? "P2" : points >= 25 ? "P3" : "P4";
  if (kev && (facts.internetFacing || kev.knownRansomwareCampaignUse === "Known") && tier !== "P1") {
    tier = "P1";
    reasons.push("Override: exploited and exposed (or ransomware) is always P1.");
  }
  const t = TIERS[tier];
  const deadline = addDays(today, t.days);
  return {
    cve: facts.cve,
    title: facts.title || (kev ? kev.vulnerabilityName : ""),
    vendor: kev ? kev.vendorProject : "",
    product: kev ? kev.product : "",
    points,
    tier,
    tierLabel: t.label,
    deadline,
    deadlineLong: longDate(deadline),
    kev: Boolean(kev),
    ransomware: Boolean(kev && kev.knownRansomwareCampaignUse === "Known"),
    epss: typeof facts.epss === "number" ? facts.epss : null,
    cvss: typeof facts.cvss === "number" ? facts.cvss : null,
    assets: facts.assets || 0,
    internetFacing: Boolean(facts.internetFacing),
    reasons,
  };
}

/** Rank scored results: tier, then points, then CVE id. */
export function rankResults(results) {
  const order = { P1: 0, P2: 1, P3: 2, P4: 3 };
  return [...results].sort((a, b) => order[a.tier] - order[b.tier] || b.points - a.points || a.cve.localeCompare(b.cve));
}

/** Search the KEV list. query: {vendor, product, text, sinceDays, ransomwareOnly, limit} */
export function searchKev(kevList, query, today) {
  const q = query || {};
  const has = (v, s) => !s || String(v || "").toLowerCase().includes(String(s).toLowerCase().trim());
  const since = q.sinceDays ? addDays(today, -Number(q.sinceDays)) : null;
  const rows = kevList.filter((v) =>
    has(v.vendorProject, q.vendor) &&
    has(v.product, q.product) &&
    (!q.text || has(`${v.vulnerabilityName} ${v.shortDescription} ${v.cveID}`, q.text)) &&
    (!since || v.dateAdded >= since) &&
    (!q.ransomwareOnly || v.knownRansomwareCampaignUse === "Known"));
  rows.sort((a, b) => b.dateAdded.localeCompare(a.dateAdded) || a.cveID.localeCompare(b.cveID));
  const limit = Math.min(Math.max(Number(q.limit) || 25, 1), 50);
  return {
    total: rows.length,
    shown: Math.min(rows.length, limit),
    results: rows.slice(0, limit).map((v) => ({
      cve: v.cveID,
      vendor: v.vendorProject,
      product: v.product,
      name: v.vulnerabilityName,
      dateAdded: v.dateAdded,
      dueDate: v.dueDate,
      ransomware: v.knownRansomwareCampaignUse === "Known",
    })),
  };
}

const DAY_INDEX = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };

/** Next date (on or after `from`) that falls on weekday `day` ("Sat"). */
export function nextWeekday(from, day) {
  const d = new Date(`${from}T00:00:00Z`);
  const want = DAY_INDEX[day];
  const diff = (want - d.getUTCDay() + 7) % 7;
  return addDays(from, diff);
}

/** Second Tuesday of the month after `iso` (Microsoft Patch Tuesday). */
export function nextPatchTuesday(iso) {
  const d = new Date(`${iso}T00:00:00Z`);
  const first = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1));
  const thisMonth = addDays(nextWeekday(first.toISOString().slice(0, 10), "Tue"), 7);
  if (thisMonth > iso) return thisMonth;
  const nm = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1)).toISOString().slice(0, 10);
  return addDays(nextWeekday(nm, "Tue"), 7);
}

/** Check plan options. Returns {ok, options} or {ok:false, reason, field}. */
export function validatePlanOptions(opts) {
  const o = { windowDay: "Sat", windowStart: "22:00", pilotDays: 2, ...(opts || {}) };
  if (!(o.windowDay in DAY_INDEX)) return { ok: false, reason: "Window day must be Sun, Mon, Tue, Wed, Thu, Fri or Sat.", field: "windowDay" };
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(o.windowStart)) return { ok: false, reason: "Window start must be HH:MM, 24-hour, like 22:00.", field: "windowStart" };
  if (!Number.isInteger(o.pilotDays) || o.pilotDays < 1 || o.pilotDays > 14) return { ok: false, reason: "Pilot days must be a whole number from 1 to 14.", field: "pilotDays" };
  return { ok: true, options: o };
}

/**
 * Build a ring plan (pilot -> broad -> rest) per tier from ranked results.
 * P1 ignores the window (emergency); others use the weekly window, P4 waits for Patch Tuesday.
 */
export function buildPlan(results, options, today) {
  const v = validatePlanOptions(options);
  if (!v.ok) return v;
  const o = v.options;
  const groups = {};
  for (const r of results) (groups[r.tier] ||= []).push(r.cve);
  const tiers = [];
  for (const tier of ["P1", "P2", "P3", "P4"]) {
    const cves = groups[tier];
    if (!cves) continue;
    const t = TIERS[tier];
    const deadline = addDays(today, t.days);
    let pilot, broad, rest, note = "";
    if (tier === "P1") {
      pilot = today;
      broad = addDays(today, 1);
      rest = addDays(today, 2);
      note = "Emergency: do not wait for the window. Pilot on IT machines today, then all.";
    } else if (tier === "P4") {
      pilot = nextPatchTuesday(today);
      broad = nextWeekday(addDays(pilot, o.pilotDays), o.windowDay);
      rest = addDays(broad, 7);
      note = "Ship with the normal monthly patch cycle.";
    } else {
      pilot = addDays(today, 1);
      broad = nextWeekday(addDays(pilot, o.pilotDays), o.windowDay);
      rest = addDays(broad, 7);
      if (rest > deadline) {
        rest = broad;
        note = "Broad and rest in the same window to meet the deadline.";
      }
      if (broad > deadline) {
        broad = deadline;
        rest = deadline;
        note = "The next window is after the deadline: plan an extra window.";
      }
    }
    tiers.push({
      tier,
      label: t.label,
      changeType: t.changeType,
      cves,
      deadline,
      steps: [
        { ring: "Ring 0 - pilot (IT team machines, about 5%)", date: pilot, dateLong: longDate(pilot) },
        { ring: tier === "P1" ? "Ring 1 - broad (about 50%), out of window" : `Ring 1 - broad (about 50%), window ${o.windowDay} ${o.windowStart}`, date: broad, dateLong: longDate(broad) },
        { ring: "Ring 2 - rest, incl. servers", date: rest, dateLong: longDate(rest) },
      ],
      note,
    });
  }
  return { ok: true, options: o, tiers, changeRequest: changeRequestText(tiers, results, today) };
}

/** Plain-text change request a sysadmin can paste into a ticket. */
export function changeRequestText(tiers, results, today) {
  const byCve = new Map(results.map((r) => [r.cve, r]));
  const lines = [`Change request draft - security patching (${longDate(today)})`, ""];
  for (const t of tiers) {
    lines.push(`${t.tier} ${t.label} - ${t.changeType} - finish by ${longDate(t.deadline)}`);
    for (const c of t.cves) {
      const r = byCve.get(c);
      const bits = [r && r.kev ? "KEV" : null, r && r.epss !== null ? `EPSS ${(r.epss * 100).toFixed(1)}%` : null, r && r.cvss !== null ? `CVSS ${r.cvss}` : null].filter(Boolean).join(", ");
      lines.push(`  - ${c}${r && r.title ? ` ${r.title}` : ""}${bits ? ` (${bits})` : ""}`);
    }
    for (const s of t.steps) lines.push(`  * ${s.dateLong}: ${s.ring}`);
    if (t.note) lines.push(`  Note: ${t.note}`);
    lines.push("");
  }
  lines.push("Rollback: uninstall the update on the affected ring and pause the next ring.");
  lines.push("Source data: CISA KEV, FIRST EPSS, CVE.org (public).");
  return lines.join("\n");
}
