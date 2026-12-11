# Patch Priority Desk

**Too many patches, one maintenance window.** Paste your CVE list and see what to patch
first, ranked by real exploitation data, with a ring rollout plan and a change request
draft. Free, no sign-up, runs in your browser. Built for the Open Agentic Web challenge.

- Live site: https://haithameldesouky.github.io/patch-priority-desk/
- Demo video: https://youtu.be/vydq8rU2w9A

## What it does

1. **Rank your patch list.** Paste CVE ids (from a scanner export, a vendor advisory or a
   plain list). Each CVE gets a tier and a patch-by date:
   P1 within 3 days, P2 within 7, P3 within 30, P4 within 90 (normal cycle).
   Every point has a reason you can read.
2. **What is exploited now.** Search the CISA Known Exploited Vulnerabilities catalog by
   vendor, product, words, days since added, or known ransomware use.
3. **Patch plan.** Pick your weekly maintenance window. The desk builds pilot, broad and
   rest rings that meet each tier's deadline, plus a change request draft to copy.
4. **Ask the assistant.** The same four tools, in plain words, through the Open Agentic
   Web runtime. It uses your own LLM key (BYOK); the page works fully without one.

## How the score works

| Signal | Points |
|---|---|
| In CISA KEV (exploited in the wild) | +50 |
| KEV says known ransomware use | +10 |
| FIRST EPSS probability (0-1) | x 30 |
| CVSS base score >= 9 / >= 7 / >= 4 | +20 / +10 / +5 |
| Internet-facing machines | +15 |
| Machines affected >= 100 / >= 10 / >= 1 | +10 / +6 / +3 |

70+ = P1, 50+ = P2, 25+ = P3, else P4. A KEV CVE on internet-facing machines, or one
with known ransomware use, is always P1.

Data is fetched live in the browser from three public sources:
CISA KEV (cisagov/kev-data mirror on GitHub), FIRST EPSS (api.first.org) and CVE.org
records (cveawg.mitre.org). Your CVE list is never sent anywhere else.

## Agentic web parts

| File | What it is |
|---|---|
| `patch_priority_desk.hocon` | The agent network source: one front agent, grounding rules, what the site cannot do |
| `patch_priority_desk.network.json` | The built network the runtime loads |
| `agent-manifest.json` | Brand, model router, sample queries, the 5 tools the agent may call |
| `site-actions.js` | The 5 page actions: `get_desk_state`, `rank_cves`, `search_exploited` (reads), `set_patch_list`, `build_patch_plan` (writes that only change what this page shows) |
| `bridge/bridge-actions.js` | Shares the two public reads (`rank_cves`, `search_exploited`) with other agent sites |
| `.well-known/nsdeploy.json`, `agent-mcp.json`, `links.json` | Discovery files |
| `site.js` | Mounts the chat in the page |
| `runtime/` | The agentic-web browser runtime (Apache-2.0, unchanged) |

The page's buttons and the agent's actions call the same page object (`app.js`), so both
follow the same rules. The scoring and plan logic is plain code in `lib/score.js`, not
the LLM: the agent only calls tools and reports their results.

There are no irreversible actions: the desk never installs, scans or opens real tickets,
and the agent says so when asked.

## Run it locally

```
node tools/serve.mjs 8091
```

Then open `http://127.0.0.1:8091/`.

## Tests

```
node --test "tests/*.test.mjs"
```

- `tests/lib.test.mjs`: parsing, scoring boundaries, ranking, KEV search, plan dates, CVSS extraction.
- `tests/agentified.test.mjs`: the agentify-website kit's checks (network rules, tools match
  the manifest, read and write tools through the runtime with a scripted model, assistant
  mount). Both run offline with fixed data.

## Hosting

GitHub Pages: `.nojekyll` keeps the `.well-known/` folder served. Pages already sends
`Access-Control-Allow-Origin: *`. `_headers` is for Netlify-style hosts.

## License

MIT (see `LICENSE`). `runtime/` is Apache-2.0 from cognizant-ai-labs/agentic-web (see `NOTICE`).
Guidance only: test patches before you deploy them.
