// Patch Priority Desk - the reads, without any page. Used by app.js (the page) and by
// bridge/bridge-actions.js (other agent sites calling this one), so both give the same answer.
import { validateEntries, scoreCve, rankResults, searchKev } from "./score.js";

/** Score and rank CVEs with live public data. Returns {ok, today, results, data} or a refusal. */
export async function rankCves(sources, entries, today) {
  const v = validateEntries(entries);
  if (!v.ok) return v;
  const cves = v.entries.map((e) => e.cve);
  const [kev, epss, cvss] = await Promise.all([sources.kev(), sources.epss(cves), sources.cvssMany(cves)]);
  const results = rankResults(v.entries.map((e) => {
    const ep = epss.get(e.cve);
    const cv = cvss.get(e.cve) || {};
    return scoreCve({
      cve: e.cve,
      kev: kev.byCve.get(e.cve) || null,
      epss: ep ? ep.epss : null,
      epssPercentile: ep ? ep.percentile : null,
      cvss: cv.cvss,
      title: cv.title,
      assets: e.assets,
      internetFacing: e.internetFacing,
    }, today);
  }));
  const epssDate = [...epss.values()][0]?.date || null;
  return { ok: true, today, results, entries: v.entries, data: { kev: kev.info, epssDate } };
}

/** Search the CISA KEV catalog. Returns {ok, today, query, total, shown, results, data} or a refusal. */
export async function searchExploited(sources, query, today) {
  const q = query || {};
  if (!q.vendor && !q.product && !q.text && !q.sinceDays) {
    return { ok: false, reason: "Give a vendor, product, text or a number of days (like 30).", field: "vendor" };
  }
  const kev = await sources.kev();
  return { ok: true, today, query: { ...q }, ...searchKev(kev.list, q, today), data: { kev: kev.info } };
}

/** Today's date in the visitor's time zone, as YYYY-MM-DD. */
export function localToday() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}
