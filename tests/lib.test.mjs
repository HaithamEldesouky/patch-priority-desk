import test from "node:test";
import assert from "node:assert/strict";
import {
  parseCveText, validateEntries, scoreCve, rankResults, searchKev, buildPlan,
  nextPatchTuesday, nextWeekday, addDays, longDate, validatePlanOptions,
} from "../lib/score.js";
import { DataSources, extractCvss } from "../lib/sources.js";
import { PatchDesk } from "../app.js";

const TODAY = "2026-12-10"; // a Thursday

const KEV = {
  catalogVersion: "2026.12.09", dateReleased: "2026-12-09T20:16:27Z",
  vulnerabilities: [
    { cveID: "CVE-2024-21412", vendorProject: "Microsoft", product: "Windows", vulnerabilityName: "Microsoft Windows Internet Shortcut Files Security Feature Bypass", dateAdded: "2024-02-13", dueDate: "2024-03-05", knownRansomwareCampaignUse: "Unknown", shortDescription: "bypass" },
    { cveID: "CVE-2023-4966", vendorProject: "Citrix", product: "NetScaler ADC", vulnerabilityName: "Citrix Bleed", dateAdded: "2023-10-18", dueDate: "2023-11-08", knownRansomwareCampaignUse: "Known", shortDescription: "info leak" },
    { cveID: "CVE-2026-11111", vendorProject: "Microsoft", product: "Exchange Server", vulnerabilityName: "Exchange RCE", dateAdded: "2026-12-01", dueDate: "2026-12-22", knownRansomwareCampaignUse: "Unknown", shortDescription: "rce" },
  ],
};

function fakeFetch(calls) {
  return async (url) => {
    calls.push(url);
    if (url.includes("kev-data")) return { ok: true, json: async () => KEV };
    if (url.includes("api.first.org")) {
      const cves = decodeURIComponent(url.split("cve=")[1]).split(",");
      const table = { "CVE-2024-21412": 0.99, "CVE-2023-4966": 0.9999, "CVE-2024-38063": 0.05, "CVE-2020-0001": 0.001 };
      return { ok: true, json: async () => ({ data: cves.filter((c) => c in table).map((c) => ({ cve: c, epss: String(table[c]), percentile: "0.9", date: TODAY })) }) };
    }
    if (url.includes("cveawg")) {
      const id = decodeURIComponent(url.split("/").pop());
      const score = { "CVE-2024-21412": 8.1, "CVE-2023-4966": 9.4, "CVE-2024-38063": 9.8 }[id];
      if (!score) return { ok: false, status: 404, json: async () => ({}) };
      return { ok: true, json: async () => ({ containers: { cna: { title: `Title ${id}`, metrics: [{ cvssV3_1: { baseScore: score } }] }, adp: [{ metrics: [{ cvssV3_1: { baseScore: score - 1 } }] }] } }) };
    }
    throw new Error(`unexpected url ${url}`);
  };
}

test("parseCveText reads ids, machine counts and exposure", () => {
  const r = parseCveText("CVE-2024-21412, 40, internet\ncve-2023-4966 6\nfoo\nCVE-2024-21412 99\nCVE-2020-0001 CVE-2020-0002 5");
  assert.deepEqual(r, [
    { cve: "CVE-2024-21412", assets: 40, internetFacing: true },
    { cve: "CVE-2023-4966", assets: 6, internetFacing: false },
    { cve: "CVE-2020-0001", assets: 0, internetFacing: false },
    { cve: "CVE-2020-0002", assets: 0, internetFacing: false },
  ]);
  assert.equal(parseCveText("CVE-2020-1234567").length, 1);
  assert.equal(parseCveText(Array.from({ length: 150 }, (_, i) => `CVE-2020-${1000 + i}`).join("\n")).length, 100);
});

test("validateEntries refuses bad input without throwing", () => {
  assert.equal(validateEntries([]).ok, false);
  assert.match(validateEntries(["CVE-20-1"]).reason, /not a CVE id/);
  assert.equal(validateEntries([{ cve: "CVE-2020-1234", assets: -1 }]).field, "assets");
  assert.equal(validateEntries([{ cve: "CVE-2020-1234", assets: 1.5 }]).ok, false);
  const ok = validateEntries(["cve-2020-1234", { cve: "CVE-2020-1234" }, { cve: "CVE-2021-1111", assets: 3, internetFacing: 1 }]);
  assert.deepEqual(ok.entries, [{ cve: "CVE-2020-1234", assets: 0, internetFacing: false }, { cve: "CVE-2021-1111", assets: 3, internetFacing: true }]);
});

test("scoreCve points and tiers on each boundary", () => {
  const kev = KEV.vulnerabilities[0];
  // KEV 50 + EPSS 0.99*30=30 (round 29.7) + CVSS 8.1 -> 10 = 90 -> P1
  const a = scoreCve({ cve: "CVE-2024-21412", kev, epss: 0.99, cvss: 8.1 }, TODAY);
  assert.equal(a.points, 90); assert.equal(a.tier, "P1"); assert.equal(a.deadline, "2026-12-13");
  // KEV alone with low EPSS: 50 + 0 + 0 = 50 -> P2
  assert.equal(scoreCve({ cve: "X", kev, epss: 0.01, cvss: null }, TODAY).tier, "P2");
  // KEV + internet-facing -> override P1 (50+15=65)
  const o = scoreCve({ cve: "X", kev, epss: 0.0, cvss: null, internetFacing: true }, TODAY);
  assert.equal(o.points, 65); assert.equal(o.tier, "P1"); assert.ok(o.reasons.some((r) => r.startsWith("Override")));
  // KEV ransomware -> P1
  assert.equal(scoreCve({ cve: "X", kev: KEV.vulnerabilities[1], epss: 0, cvss: null }, TODAY).tier, "P1");
  // Not KEV: CVSS 9.8 (20) + 10 machines (6) = 26 -> P3 ; 24 -> P4
  assert.equal(scoreCve({ cve: "X", kev: null, epss: null, cvss: 9.8, assets: 10 }, TODAY).tier, "P3");
  assert.equal(scoreCve({ cve: "X", kev: null, epss: null, cvss: 9.8, assets: 9 }, TODAY).points, 23);
  assert.equal(scoreCve({ cve: "X", kev: null, epss: null, cvss: 9.8, assets: 9 }, TODAY).tier, "P4");
  // 70 boundary: KEV 50 + epss 0.67*30=20.1 -> 20 = 70 -> P1 ; 0.63*30=18.9 -> 19 = 69 -> P2
  assert.equal(scoreCve({ cve: "X", kev, epss: 0.67, cvss: null }, TODAY).tier, "P1");
  assert.equal(scoreCve({ cve: "X", kev, epss: 0.63, cvss: null }, TODAY).points, 69);
  assert.equal(scoreCve({ cve: "X", kev, epss: 0.63, cvss: null }, TODAY).tier, "P2");
  // 50 boundary (P2) without KEV: EPSS 0.84 -> 25 + CVSS 9.8 -> 20 + 12 machines -> 6 = 51 ; 4 machines -> 48 P3
  assert.equal(scoreCve({ cve: "X", kev: null, epss: 0.84, cvss: 9.8, assets: 12 }, TODAY).tier, "P2");
  assert.equal(scoreCve({ cve: "X", kev: null, epss: 0.84, cvss: 9.8, assets: 4 }, TODAY).tier, "P3");
  // assets tiers
  assert.equal(scoreCve({ cve: "X", kev: null, assets: 100 }, TODAY).points, 10);
  assert.equal(scoreCve({ cve: "X", kev: null, assets: 1 }, TODAY).points, 3);
});

test("rankResults orders by tier then points", () => {
  const r = rankResults([
    { cve: "B", tier: "P3", points: 30 }, { cve: "A", tier: "P1", points: 70 },
    { cve: "C", tier: "P1", points: 90 }, { cve: "D", tier: "P3", points: 30 },
  ]);
  assert.deepEqual(r.map((x) => x.cve), ["C", "A", "B", "D"]);
});

test("searchKev filters vendor, product, days and ransomware", () => {
  assert.equal(searchKev(KEV.vulnerabilities, { vendor: "microsoft" }, TODAY).total, 2);
  assert.equal(searchKev(KEV.vulnerabilities, { vendor: "Microsoft", sinceDays: 30 }, TODAY).total, 1);
  assert.equal(searchKev(KEV.vulnerabilities, { product: "netscaler", ransomwareOnly: true }, TODAY).results[0].cve, "CVE-2023-4966");
  assert.equal(searchKev(KEV.vulnerabilities, { text: "bleed" }, TODAY).total, 1);
  assert.equal(searchKev(KEV.vulnerabilities, { vendor: "Microsoft", limit: 1 }, TODAY).shown, 1);
});

test("dates: weekday, Patch Tuesday, long format", () => {
  assert.equal(longDate(TODAY), "Thu, Dec 10, 2026");
  assert.equal(nextWeekday(TODAY, "Sat"), "2026-12-12");
  assert.equal(nextWeekday(TODAY, "Thu"), TODAY);
  assert.equal(nextPatchTuesday("2026-12-01"), "2026-12-08");
  assert.equal(nextPatchTuesday("2026-12-08"), "2027-01-12");
  assert.equal(nextPatchTuesday(TODAY), "2027-01-12");
  assert.equal(addDays("2026-12-30", 3), "2027-01-02");
});

test("buildPlan rings per tier and refuses bad options", () => {
  assert.equal(validatePlanOptions({ windowDay: "Sunday" }).field, "windowDay");
  assert.equal(validatePlanOptions({ windowStart: "25:00" }).field, "windowStart");
  assert.equal(validatePlanOptions({ pilotDays: 0 }).field, "pilotDays");
  const results = [
    { cve: "A", tier: "P1", kev: true, epss: 0.9, cvss: 9, title: "t" },
    { cve: "B", tier: "P2", kev: false, epss: null, cvss: null },
    { cve: "C", tier: "P3", kev: false, epss: 0.01, cvss: 7 },
    { cve: "D", tier: "P4", kev: false, epss: null, cvss: null },
  ];
  const p = buildPlan(results, { windowDay: "Sat", windowStart: "22:00", pilotDays: 2 }, TODAY);
  assert.equal(p.ok, true);
  const by = Object.fromEntries(p.tiers.map((t) => [t.tier, t]));
  assert.deepEqual(by.P1.steps.map((s) => s.date), ["2026-12-10", "2026-12-11", "2026-12-12"]);
  assert.match(by.P1.steps[1].ring, /out of window/);
  assert.match(by.P3.steps[1].ring, /window Sat 22:00/);
  // P2: pilot 12-11, broad = first Sat on/after 12-13 = 12-19, rest 12-26 > deadline 12-17 -> broad 12-19 > deadline -> both deadline
  assert.deepEqual(by.P2.steps.map((s) => s.date), ["2026-12-11", "2026-12-17", "2026-12-17"]);
  assert.match(by.P2.note, /extra window/);
  // P3: pilot 12-11, broad 12-19, rest 12-26 (deadline 2027-01-09)
  assert.deepEqual(by.P3.steps.map((s) => s.date), ["2026-12-11", "2026-12-19", "2026-12-26"]);
  // P4: Patch Tuesday 2027-01-12, broad first Sat on/after 01-14 = 01-16, rest 01-23
  assert.deepEqual(by.P4.steps.map((s) => s.date), ["2027-01-12", "2027-01-16", "2027-01-23"]);
  assert.match(p.changeRequest, /P1 Patch now - Emergency change/);
  assert.match(p.changeRequest, /A t \(KEV, EPSS 90.0%, CVSS 9\)/);
});

test("extractCvss takes the highest score across CNA and ADP", () => {
  assert.deepEqual(extractCvss({ containers: { cna: { title: "T", metrics: [{ cvssV3_1: { baseScore: 7.5 } }] }, adp: [{ metrics: [{ cvssV4_0: { baseScore: 8.7 } }] }] } }), { cvss: 8.7, title: "T" });
  assert.deepEqual(extractCvss({}), { cvss: null, title: "" });
});

test("PatchDesk: rankCves is read-only, setPatchList and plan change state", async () => {
  const calls = [];
  const desk = new PatchDesk(new DataSources(fakeFetch(calls)), () => TODAY);
  const before = JSON.stringify(desk.getState());
  const r = await desk.rankCves([{ cve: "CVE-2023-4966", assets: 6, internetFacing: true }, "CVE-2024-38063", "CVE-2020-0001"]);
  assert.equal(r.ok, true);
  assert.equal(JSON.stringify(desk.getState()), before.replace('"kev":"not loaded yet"', JSON.stringify({ kev: desk.sources.kevInfo }).slice(1, -1)));
  assert.deepEqual(r.results.map((x) => [x.cve, x.tier]), [["CVE-2023-4966", "P1"], ["CVE-2024-38063", "P4"], ["CVE-2020-0001", "P4"]]);
  assert.equal(r.results[0].cvss, 9.4);
  assert.equal(r.results[2].cvss, null);
  assert.equal(calls.filter((u) => u.includes("kev-data")).length, 1);

  assert.equal((await desk.buildPatchPlan({})).ok, false); // nothing ranked yet
  const s = await desk.setPatchList(["CVE-2024-21412"]);
  assert.equal(s.version, 1);
  assert.equal(desk.getState().results[0].tier, "P1");
  assert.equal(desk.getState().patchList[0].cve, "CVE-2024-21412");
  const plan = desk.buildPatchPlan({ windowDay: "Fri", windowStart: "20:00", pilotDays: 1 });
  assert.equal(plan.ok, true); assert.equal(plan.version, 2);
  assert.equal(desk.getState().plan.options.windowDay, "Fri");
  // refusal changes nothing
  const bad = await desk.setPatchList(["nope"]);
  assert.equal(bad.ok, false); assert.equal(desk.getState().version, 2);
  // KEV loaded once across calls
  await desk.searchExploited({ vendor: "Microsoft" });
  assert.equal(calls.filter((u) => u.includes("kev-data")).length, 1);
  assert.equal((await desk.searchExploited({})).ok, false);
});
