// The shared definitions of the two public reads: the page (site-actions.js) and the
// bridge (bridge/bridge-actions.js) use the same name, words and input, so the network's
// instructions fit both. No page code here.
export const ENTRY = {
  type: "object",
  additionalProperties: false,
  required: ["cve"],
  properties: {
    cve: { type: "string", minLength: 9, maxLength: 20, description: "CVE id, format CVE-YYYY-NNNN, as the visitor gave it." },
    assets: { type: "integer", minimum: 0, maximum: 1000000, description: "How many machines have it, if the visitor said. Else leave out." },
    internetFacing: { type: "boolean", description: "True only if the visitor said these machines are reachable from the internet." },
  },
};

export class SiteActions {
  static rankCvesDefinition() {
    return {
      name: "rank_cves",
      description: "Score and rank CVEs with live public data (CISA KEV, FIRST EPSS, CVE.org CVSS) without changing the page. Returns per CVE: tier P1-P4, points, patch-by date and the reasons. Use it to answer 'how urgent is CVE-X' or 'which first'. Max 50 CVEs.",
      effect: "read",
      inputSchema: {
        type: "object", additionalProperties: false, required: ["cves"],
        properties: { cves: { type: "array", minItems: 1, maxItems: 50, items: ENTRY, description: "The CVEs to rank." } },
      },
    };
  }

  static searchExploitedDefinition() {
    return {
      name: "search_exploited",
      description: "Search the CISA Known Exploited Vulnerabilities catalog without changing the page: which CVEs of a vendor or product are exploited in the wild, optionally only those added in the last N days or with known ransomware use. Returns the total and the newest matches.",
      effect: "read",
      inputSchema: {
        type: "object", additionalProperties: false,
        properties: {
          vendor: { type: "string", maxLength: 60, description: "Vendor name part, like Microsoft or Fortinet." },
          product: { type: "string", maxLength: 60, description: "Product name part, like Exchange or FortiOS." },
          text: { type: "string", maxLength: 60, description: "Words to find in the name or description." },
          sinceDays: { type: "integer", minimum: 1, maximum: 3650, description: "Only CVEs added in the last N days." },
          ransomwareOnly: { type: "boolean", description: "Only CVEs with known ransomware use." },
          limit: { type: "integer", minimum: 1, maximum: 50, description: "How many to return, default 25." },
        },
      },
    };
  }
}
