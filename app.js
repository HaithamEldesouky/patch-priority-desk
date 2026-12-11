// Patch Priority Desk - page script. One page object (App.page) that the page's own buttons
// and the agent's site actions both call, so both follow the same rules.
import {
  RULES_TEXT, TIERS, parseCveText, validateEntries, buildPlan, validatePlanOptions, longDate,
} from "./lib/score.js";
import * as core from "./lib/desk-core.js";
import { DataSources } from "./lib/sources.js";

const SAMPLE = [
  "CVE-2024-21412, 40, internet",
  "CVE-2025-21418 30",
  "CVE-2024-38077 12",
  "CVE-2024-49112 4",
  "CVE-2025-21311 250",
  "CVE-2024-20666 250",
].join("\n");

const localToday = core.localToday;

const doc = typeof document !== "undefined" ? document : null;
const $ = (id) => (doc ? doc.getElementById(id) : null);

function el(tag, attrs, ...kids) {
  const e = doc.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined) e.append(k); // append() turns a string into a text node
  return e;
}

export class PatchDesk {
  constructor(sources, clock) {
    this.sources = sources || new DataSources();
    this.today = clock || localToday;
    this.items = [];
    this.results = [];
    this.plan = null;
    this.lastSearch = null;
    this.version = 0;
    this.busy = false;
  }

  /** Plain JSON copy of what the page shows. */
  getState() {
    const today = this.today();
    return {
      today,
      todayLong: longDate(today),
      scoringRules: RULES_TEXT,
      tiers: Object.fromEntries(Object.entries(TIERS).map(([k, t]) => [k, `${t.label} (within ${t.days} days)`])),
      patchList: this.items.map((i) => ({ ...i })),
      results: this.results.map((r) => ({ ...r, reasons: [...r.reasons] })),
      plan: this.plan ? JSON.parse(JSON.stringify(this.plan)) : null,
      lastSearch: this.lastSearch ? JSON.parse(JSON.stringify(this.lastSearch)) : null,
      data: this.sources.kevInfo ? { kev: { ...this.sources.kevInfo } } : { kev: "not loaded yet" },
      version: this.version,
    };
  }

  /** Read: score CVEs with live public data. Changes nothing on the page. */
  async rankCves(entries) {
    const r = await core.rankCves(this.sources, entries, this.today());
    if (!r.ok) return r;
    return { ok: true, today: r.today, results: r.results, data: r.data };
  }

  /** Write: replace the page's patch list and show its ranking. */
  async setPatchList(entries) {
    const r = await this.rankCves(entries);
    if (!r.ok) return r;
    this.items = validateEntries(entries).entries;
    this.results = r.results;
    this.plan = null;
    this.version += 1;
    this.render();
    return { ok: true, version: this.version, today: r.today, results: r.results, data: r.data };
  }

  /** Read: what is exploited now, from the CISA KEV catalog. */
  async searchExploited(query) {
    return core.searchExploited(this.sources, query, this.today());
  }

  /** Write: show a KEV search on the page. */
  async showExploited(query) {
    const r = await this.searchExploited(query);
    if (!r.ok) return r;
    this.lastSearch = r;
    this.version += 1;
    this.render();
    return r;
  }

  /** Write: build the ring plan and change request for the current ranking. */
  buildPatchPlan(options) {
    if (!this.results.length) return { ok: false, reason: "Rank a patch list first: the plan uses the ranking.", field: "cves" };
    const v = validatePlanOptions(options);
    if (!v.ok) return v;
    const plan = buildPlan(this.results, v.options, this.today());
    this.plan = plan;
    this.version += 1;
    this.render();
    return { ...plan, version: this.version };
  }

  // ---------- page rendering (no-op without a DOM) ----------
  render() {
    if (!doc) return;
    this.renderResults();
    this.renderSearch();
    this.renderPlan();
    const info = $("data-info");
    if (info && this.sources.kevInfo) {
      info.textContent = `CISA KEV catalog ${this.sources.kevInfo.catalogVersion} (${this.sources.kevInfo.count} exploited CVEs, released ${this.sources.kevInfo.dateReleased}). EPSS and CVSS fetched live.`;
    }
  }

  renderResults() {
    const box = $("results");
    if (!box) return;
    box.replaceChildren();
    if (!this.results.length) {
      box.append(el("p", { class: "muted" }, "No patch list ranked yet."));
      return;
    }
    const counts = {};
    for (const r of this.results) counts[r.tier] = (counts[r.tier] || 0) + 1;
    box.append(el("div", { class: "tier-summary" }, ...["P1", "P2", "P3", "P4"].filter((t) => counts[t]).map((t) =>
      el("span", { class: `pill ${t}` }, `${t} ${TIERS[t].label}: ${counts[t]}`))));
    const rows = this.results.map((r) => el("tr", {},
      el("td", {}, el("span", { class: `pill ${r.tier}` }, r.tier)),
      el("td", {}, el("a", { href: `https://www.cve.org/CVERecord?id=${r.cve}`, target: "_blank", rel: "noopener" }, r.cve),
        r.title ? el("div", { class: "muted small" }, r.title) : null),
      el("td", {}, r.kev ? (r.ransomware ? "Yes + ransomware" : "Yes") : "No"),
      el("td", {}, r.epss === null ? "-" : `${(r.epss * 100).toFixed(1)}%`),
      el("td", {}, r.cvss === null ? "-" : r.cvss.toFixed(1)),
      el("td", {}, `${r.assets || "-"}${r.internetFacing ? " / internet" : ""}`),
      el("td", {}, `${r.points}`),
      el("td", {}, r.deadlineLong),
      el("td", {}, el("details", {}, el("summary", {}, "Why"), el("ul", {}, r.reasons.map((x) => el("li", {}, x)))))));
    box.append(el("table", { class: "grid" },
      el("thead", {}, el("tr", {}, ["Tier", "CVE", "Exploited (KEV)", "EPSS", "CVSS", "Machines", "Points", "Patch by", ""].map((h) => el("th", {}, h)))),
      el("tbody", {}, rows)));
  }

  renderSearch() {
    const box = $("search-results");
    if (!box) return;
    box.replaceChildren();
    const s = this.lastSearch;
    if (!s) return;
    box.append(el("p", {}, `${s.total} exploited CVE(s) found${s.total > s.shown ? `, newest ${s.shown} shown` : ""}.`));
    if (!s.results.length) return;
    box.append(el("table", { class: "grid" },
      el("thead", {}, el("tr", {}, ["CVE", "Vendor / product", "Name", "Added to KEV", "Ransomware"].map((h) => el("th", {}, h)))),
      el("tbody", {}, s.results.map((r) => el("tr", {},
        el("td", {}, r.cve), el("td", {}, `${r.vendor} ${r.product}`), el("td", {}, r.name),
        el("td", {}, r.dateAdded), el("td", {}, r.ransomware ? "Known" : "-"))))));
  }

  renderPlan() {
    const box = $("plan");
    if (!box) return;
    box.replaceChildren();
    if (!this.plan) return;
    for (const t of this.plan.tiers) {
      box.append(el("div", { class: "plan-tier" },
        el("h4", {}, el("span", { class: `pill ${t.tier}` }, t.tier), ` ${t.label} - ${t.changeType} - finish by ${longDate(t.deadline)}`),
        el("p", { class: "small" }, t.cves.join(", ")),
        el("ol", {}, t.steps.map((s) => el("li", {}, `${s.dateLong}: ${s.ring}`))),
        t.note ? el("p", { class: "muted small" }, t.note) : null));
    }
    const out = $("change-request");
    if (out) out.value = this.plan.changeRequest;
  }

  setStatus(text, isError) {
    const s = $("status");
    if (!s) return;
    s.textContent = text;
    s.className = isError ? "status error" : "status";
  }
}

export class App {
  static page = new PatchDesk();

  static wire() {
    if (!doc) return;
    const page = App.page;
    const run = async (label, fn) => {
      page.setStatus(`${label}...`);
      try {
        const r = await fn();
        if (r && r.ok === false) page.setStatus(r.reason, true);
        else page.setStatus("Done.");
      } catch (e) {
        page.setStatus(`Could not load public data: ${e.message}. Try again.`, true);
      }
    };
    $("sample-btn")?.addEventListener("click", () => { $("cve-input").value = SAMPLE; });
    $("rank-form")?.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const entries = parseCveText($("cve-input").value);
      if (!entries.length) { page.setStatus("No CVE ids found in the text.", true); return; }
      run("Ranking", () => page.setPatchList(entries));
    });
    $("search-form")?.addEventListener("submit", (ev) => {
      ev.preventDefault();
      run("Searching CISA KEV", () => page.showExploited({
        vendor: $("q-vendor").value.trim(), product: $("q-product").value.trim(),
        sinceDays: Number($("q-since").value) || 0, ransomwareOnly: $("q-ransom").checked,
      }));
    });
    $("plan-form")?.addEventListener("submit", (ev) => {
      ev.preventDefault();
      run("Planning", async () => page.buildPatchPlan({
        windowDay: $("p-day").value, windowStart: $("p-start").value, pilotDays: Number($("p-pilot").value),
      }));
    });
    $("copy-btn")?.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText($("change-request").value); page.setStatus("Copied."); } catch { page.setStatus("Select the text and copy it.", true); }
    });
    page.render();
  }
}

App.wire();
