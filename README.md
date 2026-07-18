# Hawk Triage Tool

A single-file GUI for **Microsoft 365 / Entra ID Business Email Compromise (BEC) triage** over a [Hawk](https://github.com/T0pCyber/hawk) output folder. It turns the CSV/JSON that Hawk already exported into an interactive, suspicion-scored investigation across three engines: **section-10 persistence checks**, **user-activity reconstruction** (AiTM session-replay, impossible travel, indicator pivots), and a **generic IOC sweep**. One `.hta` (`Hawk-Triage-Tool.hta`), no install.

It is **pure-ingest**: there is no external engine to download. It reads the CSVs Hawk (classic T0pCyber or the Microsoft MT fork) produced and does all parsing in-app with an RFC-4180 CSV state machine that survives Hawk's JSON-in-cell `AuditData` columns.

📖 **[Field Manual](docs/HawkTriage-Manual.html)**: a self-contained HTML walkthrough with a feature reference, the row-tag legend, and a four-phase BEC hunting methodology, all illustrated with synthetic demo data. Download it and open in any browser.

## Screenshots

> All screenshots use **synthetic demo data**: a fictional `contoso.com` tenant with TEST-NET (RFC 5737) IPs and fabricated geolocation. No real case data.

**Sessions (AiTM cookie-replay detector).** An OWA session token seen from more than one OS *and* browser is flagged `AITM` and sorted to the top. Click it to pivot the Timeline to that cookie's whole walk.

![Sessions view: AiTM session S-AITM-9X at rank #1](images/sessions.png)

**Travel (impossible travel).** Per-user consecutive IP hops faster than 900 km/h. The accounting line shows every suppression (Microsoft infra, same-ASN, allowed-IP), so nothing is silently dropped.

![Travel view: flagged impossible-travel pairs with geo](images/travel.png)

**Compromise Checks (section-10 persistence).** Flagged rows shade by severity (IOC, suspicious, in-window) with the reason inline. Here: an attacker inbox rule (IOC hit) and an external-webmail auto-forward (suspicious).

![Inbox Rules check: flagged rows with severity shading](images/check.png)

## Quick start

1. Put `Hawk-Triage-Tool.hta` anywhere and double-click it.
2. **Browse** to the Hawk output folder, the one containing a `Tenant\` subfolder and (usually) per-user `user@domain` folders. The **case label** and **tenant domain** are auto-guessed from the first user folder or `Tenant\EntraIDUsers.csv`; overwrite if wrong.
3. Set the **incident window** (UTC) and paste/import any **IOCs**, then **Run All Checks**. Read the Summary matrix and work the flagged check tabs.
4. Open **User Activity → Load user activity** and walk **Sessions → Timeline → Travel → Indicators**.
5. **Export** the flagged CSVs, the section-10 markdown, and the indicators (CSV / JSONL / STIX 2.1).

## The three engines

- **Compromise Checks**: eight section-10 persistence vectors (**Inbox Rules, Mailbox Forwarding, Mailbox Permissions, OAuth Consent Grants, MFA / User Changes, Password Changes, RBAC / Role Changes, eDiscovery**). Each auto-locates its Hawk CSVs (full / `Simple_` / `_Investigate_` views deduplicated by record Id), applies the IOC list plus window heuristics, and renders flagged-first. Row shading: **IOC** (red), **suspicious** (orange), **in window** (yellow). Exports one `flagged_<check>_<stamp>.csv` per check plus a `persistence_check_matrix.md` report skeleton.
- **User Activity**: parses every auth / mailbox / rules / admin log across the export into ten sub-tabs (Overview, Auth, Mailbox, Rules, Admin, Timeline, Sessions, Travel, Indicators, Attachments, Watchlists). Highlights:
  - **Sessions**: the AiTM cookie-replay detector. An OWA `SessionId` seen across >1 IP/OS/browser is a *replay* candidate; >1 OS **and** >1 browser is flagged **AITM** and sorted to the top. **Click a session row to pivot** the Timeline to that cookie's full walk.
  - **Travel**: impossible-travel detection (≥500 km AND >900 km/h, or ≥500 km within 5 min). Operator-initiated (**Compute travel**, never in `/auto`); Microsoft-infra and same-ASN pairs suppressed by default (counted, never silent); mobile carriers annotated. It complements Sessions: replay catches one cookie on many devices, travel catches one account in two places.
  - **Indicators**: pivots IP / session / correlation / user-agent / client-app; selectors seen under more than one user are flagged **cross-user**; optional geo (country/city/ASN). **Add pivot IPs → IOCs** promotes discovered IPs into the shared list in one click.
  - Extra auth tags: **spray** (successful auth from a failed→success "landing" IP) and **scripted/legacy** (BAV2ROPC, python, axios, POP/IMAP, PowerShell, and similar).
  - **Watchlists**: the shared IOC list plus **Allowed IPs** (known-good; tags green and suppresses IOC/replay/travel), persisted to `%USERPROFILE%\.hawk_triage_allowed_ips.txt`. Also holds an optional **ip-api.com Pro API key** (see Notes).
- **IOC Sweep**: a generic recursive substring sweep over CSV / JSON / JSONL / TXT for anything the structured views don't model. **Export filtered** (matching rows only) or **Export flagged** (all rows, matches tagged) into a mirrored `ioc_sweep_<stamp>` tree with a consolidated `all_hits.csv`.

## Command line

```
mshta "Hawk-Triage-Tool.hta" "<hawkFolder>" ["<outDir>"] [/auto] [/from:yyyy-MM-dd] [/to:yyyy-MM-dd] [/user:<upn>]
```

- `<hawkFolder>`: the Hawk export root (prefilled; auto-guesses label/domain).
- `<outDir>`: output directory (optional; defaults to `_Processed\<label>\HawkTriage` next to the app).
- `/auto`: headless. Runs all 8 checks and writes the flagged CSVs plus `persistence_check_matrix.md`, `indicators.csv`, `indicators.stix.json`, and `runinfo.json`. **Never performs geo lookups.**
- `/from: /to:`: incident window (UTC, inclusive). See the note below.
- `/user:<upn>`: scope to one mailbox (optionally also filter tenant-wide logs by that user).

## Conventions

- **The incident window PARTICIPATES in scoring.** Rows inside `/from:` to `/to:` escalate to *in window* or *suspicious*, because BEC persistence is defined **relative to the intrusion window**. This is deliberate, and worth calling out because the author's other DFIR wrappers use their case window only as a filter, never for scoring. (With no window set, window heuristics flag broadly and the app warns you.)
- **Tenant / case label** is required. It names `_Processed\<label>\HawkTriage` next to the app, so processed evidence is grouped per case per tool. Guessed from the tenant domain of the first `user@` folder, else the first UPN in `EntraIDUsers.csv`, else the Hawk folder name.
- **Shared IOC list.** An `IOC.txt` next to the app (one term per line, `#` comments) is auto-merged into the IOC box at launch; a legacy `%USERPROFILE%\.hawk_triage_iocs.txt` is merged too. One list can cover a whole engagement, and terms you paste locally are kept.
- **Run provenance.** Every run appends a `runinfo.json` entry: app version, case label, input, window, files, and a triage summary (rows reviewed, flagged, max severity, top checks, top IOCs).
- **Self-update.** Checks this repo's latest release on launch; an **Update** button downloads the new `.hta` over itself.
- Resizable columns (drag a header edge; double-click resets; remembered per tab), A−/A+ zoom, and saved presets.

## Notes

- **Geo lookups use [ip-api.com](https://ip-api.com).** The **free tier** (plain HTTP, ~45/min, cached permanently in a sidecar) is **not licensed for commercial use**. For a licensed, HTTPS, uncapped and faster lookup, paste an **ip-api.com Pro API key** in the **Watchlists** sub-tab; once set, both Enrich IPs and Compute travel use the Pro endpoint (`pro.ip-api.com`). The key is stored locally in the settings sidecar. Either way, lookups are operator-initiated and `/auto` never contacts the network.
- **Suspicious is a triage hint, not a finding.** An external forwarder may be a real migration; a password change may be the IR reset; a session/travel/indicator row is a candidate. Confirm every flagged row out-of-band before it enters a report. The evidence is the raw Hawk CSV row, not the tool's tint.
- M365 audit logs record **Microsoft backend/proxy IPs** as actors, and **cloud SWG / VPN** egress hops cities constantly. Travel suppresses both by default (toggle to include), and you should expect Microsoft IPs in Indicators without chasing them.
- Hawk's PowerShell exporter stores `Tenant\EntraIDAuditLogs.csv` `InitiatedBy`/`TargetResources` as serialized .NET type names, so per-user filtering can't match them. Re-pull from the Graph audit API if you need per-user Entra audit fidelity.
- Excel (`.xlsx`) is intentionally not scanned (Hawk output is CSV/JSON). Grids render the first 6,000 rows and show an amber "Warning: Maximum Rows Exceeded" chip when a view is capped; exports always use the full set.
- Requires Windows (mshta / IE-JScript host).

MIT © 2026 Ben Morris
