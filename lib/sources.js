// Patch Priority Desk - public data sources. All three send CORS headers (checked 10 Dec 2026),
// so the browser calls them directly. No keys, no server. fetch is injectable for tests.

export const SOURCES = {
  kev: "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
  epss: "https://api.first.org/data/v1/epss",
  cve: "https://cveawg.mitre.org/api/cve/",
};

export class DataSources {
  constructor(fetchFn) {
    this.fetch = fetchFn || ((...a) => globalThis.fetch(...a));
    this.kevPromise = null;
    this.kevInfo = null;
    this.cvssCache = new Map();
  }

  /** Load the CISA KEV catalog once. Returns {list, byCve, info}. */
  async kev() {
    if (!this.kevPromise) {
      this.kevPromise = (async () => {
        const res = await this.fetch(SOURCES.kev);
        if (!res.ok) throw new Error(`CISA KEV download failed (HTTP ${res.status})`);
        const j = await res.json();
        const list = Array.isArray(j.vulnerabilities) ? j.vulnerabilities : [];
        const byCve = new Map(list.map((v) => [v.cveID, v]));
        this.kevInfo = { catalogVersion: j.catalogVersion, dateReleased: String(j.dateReleased || "").slice(0, 10), count: list.length };
        return { list, byCve, info: this.kevInfo };
      })();
      this.kevPromise.catch(() => { this.kevPromise = null; });
    }
    return this.kevPromise;
  }

  /** EPSS for many CVEs (batches of 50). Returns Map cve -> {epss, percentile, date}. */
  async epss(cves) {
    const out = new Map();
    for (let i = 0; i < cves.length; i += 50) {
      const batch = cves.slice(i, i + 50);
      const res = await this.fetch(`${SOURCES.epss}?cve=${batch.join(",")}`);
      if (!res.ok) throw new Error(`FIRST EPSS request failed (HTTP ${res.status})`);
      const j = await res.json();
      for (const row of j.data || []) {
        out.set(row.cve, { epss: Number(row.epss), percentile: Number(row.percentile), date: row.date });
      }
    }
    return out;
  }

  /** Highest CVSS base score and title in the CVE.org record (CNA + CISA ADP). null fields when missing. */
  async cvss(cve) {
    if (this.cvssCache.has(cve)) return this.cvssCache.get(cve);
    let result = { cvss: null, title: "" };
    try {
      const res = await this.fetch(SOURCES.cve + encodeURIComponent(cve));
      if (res.ok) result = extractCvss(await res.json());
    } catch {
      // Missing CVSS lowers nothing: the score just says "No CVSS score found".
    }
    this.cvssCache.set(cve, result);
    return result;
  }

  /** CVSS for many CVEs, 4 at a time. */
  async cvssMany(cves) {
    const out = new Map();
    let i = 0;
    const worker = async () => {
      while (i < cves.length) {
        const c = cves[i++];
        out.set(c, await this.cvss(c));
      }
    };
    await Promise.all([worker(), worker(), worker(), worker()]);
    return out;
  }
}

/** Read the best CVSS score and the title from a CVE JSON 5.x record. */
export function extractCvss(record) {
  const containers = (record && record.containers) || {};
  const all = [containers.cna, ...(containers.adp || [])].filter(Boolean);
  let best = null;
  for (const c of all) {
    for (const m of c.metrics || []) {
      for (const k of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"]) {
        const s = m[k] && Number(m[k].baseScore);
        if (Number.isFinite(s) && (best === null || s > best)) best = s;
      }
    }
  }
  const cna = containers.cna || {};
  const title = cna.title || ((cna.descriptions || [])[0] || {}).value || "";
  return { cvss: best, title: String(title).slice(0, 140) };
}
