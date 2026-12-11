// Fixed answers for the three public APIs the page reads, so the kit's tests run offline.
export class FakeData {
  static KEV = {
    catalogVersion: "2026.12.09", dateReleased: "2026-12-09T20:16:27Z",
    vulnerabilities: [
      { cveID: "CVE-2024-21412", vendorProject: "Microsoft", product: "Windows", vulnerabilityName: "Internet Shortcut Files Security Feature Bypass", dateAdded: "2024-02-13", dueDate: "2024-03-05", knownRansomwareCampaignUse: "Known", shortDescription: "bypass" },
      { cveID: "CVE-2026-11111", vendorProject: "Microsoft", product: "Exchange Server", vulnerabilityName: "Exchange RCE", dateAdded: "2026-12-01", dueDate: "2026-12-22", knownRansomwareCampaignUse: "Unknown", shortDescription: "rce" },
    ],
  };

  static EPSS = { "CVE-2024-21412": 0.99 };
  static CVSS = { "CVE-2024-21412": 8.1 };

  /** A fetch stand-in: KEV, EPSS and CVE.org answers; anything else is an error. */
  static async fetch(input) {
    const url = String(input);
    if (url.includes("kev-data")) return { ok: true, json: async () => FakeData.KEV };
    if (url.includes("api.first.org")) {
      const cves = decodeURIComponent(url.split("cve=")[1]).split(",");
      return { ok: true, json: async () => ({ data: cves.filter((c) => c in FakeData.EPSS).map((c) => ({ cve: c, epss: String(FakeData.EPSS[c]), percentile: "0.9", date: "2026-12-10" })) }) };
    }
    if (url.includes("cveawg")) {
      const id = decodeURIComponent(url.split("/").pop());
      const score = FakeData.CVSS[id];
      if (!score) return { ok: false, status: 404, json: async () => ({}) };
      return { ok: true, json: async () => ({ containers: { cna: { title: `Title ${id}`, metrics: [{ cvssV3_1: { baseScore: score } }] } } }) };
    }
    throw new Error(`Unexpected request in a test: ${url}`);
  }
}
