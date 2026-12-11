// The actions Patch Priority Desk shares with other agent sites, through its action bridge.
// The build names this file in bridge/agent-manifest.json. When another site's assistant
// calls this site, the bridge loads it in a hidden frame on this site's origin, which has
// no page. It imports only the page-free modules: no app.js, which wires the page.
import { DataSources } from "../lib/sources.js";
import * as core from "../lib/desk-core.js";
import { SiteActions } from "../site-actions-schema.js";

/**
 * Shares this site's two reads. Both return only public data (CISA KEV, FIRST EPSS,
 * CVE.org) scored with the public rules the page shows, and know nothing about a visitor,
 * so every site may call them.
 */
class BridgeActions {
  /** Every site on the web: both reads return only public data and public rules. */
  static EVERY_SITE = ["*"];

  /** One data loader per frame, so the KEV catalog is fetched once. */
  static sources = new DataSources();

  /**
   * Register the shared reads.
   *
   * :param actions: The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register({
      ...SiteActions.rankCvesDefinition(),
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      execute: (args) => core.rankCves(BridgeActions.sources, args.cves, core.localToday()),
    });
    actions.register({
      ...SiteActions.searchExploitedDefinition(),
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      execute: (args) => core.searchExploited(BridgeActions.sources, args, core.localToday()),
    });
  }
}

// The bridge calls the module's registerActions export.
export const registerActions = BridgeActions.registerActions;
