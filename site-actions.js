// Registers Patch Priority Desk's operations with the agent runtime.
// Each action wraps a method of App.page, the same object the page's buttons use.
// No action here is irreversible: everything only reads public data or changes what this page shows.
import { App } from "./app.js";
import { ENTRY, SiteActions as Shared } from "./site-actions-schema.js";


class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.readState());
    actions.register(SiteActions.rankCves());
    actions.register(SiteActions.searchExploited());
    actions.register(SiteActions.setPatchList());
    actions.register(SiteActions.buildPlan());
  }

  static readState() {
    return {
      name: "get_desk_state",
      description: "Read today's date, the scoring rules, the patch list and ranking shown on this page, the last exploited-CVE search and the patch plan. Call it before answering about what the page shows or how the score works, and again in each turn that needs it: the visitor can also use the page.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.getState(),
    };
  }

  static rankCves() {
    return { ...Shared.rankCvesDefinition(), execute: (args) => App.page.rankCves(args.cves) };
  }

  static searchExploited() {
    return { ...Shared.searchExploitedDefinition(), execute: (args) => App.page.searchExploited(args) };
  }

  static setPatchList() {
    return {
      name: "set_patch_list",
      description: "Call it only when the visitor asks to put CVEs on the page. Replaces the page's patch list with these CVEs, ranks them and shows the table; clears the old plan. Returns the ranking and the new version. The visitor can paste their old list back.",
      effect: "write",
      inputSchema: {
        type: "object", additionalProperties: false, required: ["cves"],
        properties: { cves: { type: "array", minItems: 1, maxItems: 100, items: ENTRY, description: "The full new patch list." } },
      },
      execute: (args) => App.page.setPatchList(args.cves),
    };
  }

  static buildPlan() {
    return {
      name: "build_patch_plan",
      description: "Call it only when the visitor asks for a plan. Builds the ring plan (pilot, broad, rest) and a change request draft for the ranking shown on the page, and shows them. Needs a ranked list on the page first. Ask for the weekly maintenance window if the visitor did not give it; default Sat 22:00, pilot 2 days.",
      effect: "write",
      inputSchema: {
        type: "object", additionalProperties: false,
        properties: {
          windowDay: { type: "string", enum: ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"], description: "Weekly maintenance window day." },
          windowStart: { type: "string", minLength: 5, maxLength: 5, description: "Window start, 24-hour HH:MM, like 22:00." },
          pilotDays: { type: "integer", minimum: 1, maximum: 14, description: "Days the pilot ring runs before the broad ring." },
        },
      },
      execute: (args) => App.page.buildPatchPlan(args),
    };
  }
}

export const registerActions = SiteActions.registerActions;
