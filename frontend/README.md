# Dashboard

Static page, no build step and no dependencies. It signs in with the Cognito hosted page and reads the HTTP API.

```
cp config.example.js config.js     # fill it with `terraform output` of backend/infra
python3 -m http.server 5173
```

Open http://localhost:5173. That origin is the default of `dashboard_origins` in Terraform; if you serve
the page from another origin, add it to that variable before applying.

`config.js` is ignored by git. Nothing in it is a secret (API URL, public client id, login URL), but it is
different for every deployment.

## Demo mode (no AWS needed)

Open `http://localhost:5173/?mock=1` to see the whole dashboard with generated data. The calls go through the
same paths as the real API, so loading, filters, pagination and the incident page all work.
The demo incidents follow the real rules (actions, weights, techniques and automatic responses from `js/mitre.js`, a copy of the backend tables). They are generated from a moment kept per tab, so reloading keeps the same incidents.

| URL | Shows |
|---|---|
| `?mock=1` | Realistic data for the last 90 days. A new incident arrives about every 20 seconds, so the live refresh can be seen |
| `?mock=empty` | No incidents (empty states) |
| `?mock=error` | The MITRE report fails (per-card error and Retry) |

The demo session is an admin, so the status buttons on the incident page work; the change is kept in memory only and is lost on reload. Some demo incidents start acknowledged or closed.

## Sections

| Route | Data | State |
|---|---|---|
| `#/overview` | `/analytics/severity-trend`, `/analytics/mitre-techniques`, `/incidents`, `/health` | live |
| `#/incidents` | `/incidents` with filters and keyset pagination (also `#/incidents?technique=T1485`) | live |
| `#/incidents/<severity>/<timestamp>` | `/incidents/{severity}/{timestamp}`: one incident as a page, with the risk-score ring, score breakdown, SOAR response and timeline | live |
| `#/analytics` | the four `/analytics/*` reports plus statistics computed from `/incidents` (see below), the ATT&CK coverage matrix, and a region map | live |
| `#/entities` | every IP address and IAM user found in the incidents of the range, with the users behind each address (or the addresses of each user), incidents, highest score, mitigated share and last seen; filter and a switch between addresses and users, region map on top. A row opens the page of that entity | live; the map is a preview (see above) |
| `#/entity/ip/<ip>`, `#/entity/user/<name>` | `/incidents` filtered to one address or IAM user (exact match checked in the browser): score over time, techniques, who or what it is tied to, regions, incidents. Reached from Entities or from any IP or user in a table or chart; it is a page of Entities in the menu | live; regions are a preview (see above) |
| `#/response` | what the response Lambda does on its own (from `js/mitre.js`), mitigation rate by severity and by technique (computed from `/incidents`), what is only alerted, and two previews: ideas for more responses and the recovery-tag ("Protected resources") design | live for the figures; the last two cards are previews |
| `#/reports`, `#/reports/<date>` | `/reports` (list: week, totals, severity, PDF ready or rendering) and `/reports/{date}` (the report: KPIs, Bedrock summary, top IPs and techniques). The list and each report are separate pages. "Download PDF" asks `/reports/{date}` for a fresh presigned link when pressed (it expires after 5 minutes) and navigates to it; that is a navigation, so `connect-src` does not apply. The demo has no PDF behind the button | live |
| `#/settings` | `/system/health`: alarms, dead-letter queue, pipeline errors in 24 hours and Parquet compaction lag; each card shows "Unavailable" on its own if the API could not read that part | live |

## MITRE ATT&CK

`js/mitre.js` is the dictionary: the four techniques the detection emits (T1562.008, T1562.007, T1485 and the generic T1110),
the actions that map to each, their weights, and what SOAR does. Select any technique id, on any page, to open its card
(what it is, how it shows up in CloudTrail, how SIEM Lite detects and answers it, how to reduce the risk, and a
"View incidents" link that opens the list filtered by it). If a rule is added in `backend/shared/mitre.py` or `scoring.py`,
add it to this file too.

## Focus mode and the Total range

Selecting a chart (or its expand icon) grows the card to the middle of the screen over a blurred page, with the chart
drawing itself again. It closes only with the X button or Esc, never by clicking outside. The card is moved, not copied
(`js/focus.js`), so live refresh keeps updating it.

The range selector has a **Total** option. Totals by severity are exact (`/stats`, all time). The four Athena reports accept
at most 90 days today, so those cards show the last 90 days and say so (`API_MAX_DAYS` in `js/data.js`; raise it if the
API's `ALLOWED_DAYS` grows). The statistics computed in the browser use the latest 600 incidents.

## Expanded cards explain themselves

Expanding a card also shows, under the chart, **how to read it**, **what stands out** and **the exact numbers** as a table
(`js/explain.js`). The "what stands out" sentences are plain rules over the data on screen (a maximum, a share, the second
half of the range against the first); there is no model behind them, so each one can be checked against the table beside it.
Each card sets its own with `card.explain(...)`; the box stays hidden until the card is expanded. IPs, users and techniques in
those tables are links.

## Search, entities and keyboard

`Ctrl+K` (`Cmd+K` on a Mac), `/`, or the Search button in the top bar opens a palette (`js/search.js`) to jump to a page, an IP address,
an IAM user or a technique, or to send what you typed to the filters of the Incidents page. Addresses and users come from the
latest 600 incidents, the same sample the Analytics cards use, so it needs no endpoint. Arrow keys move, Enter opens, Esc closes.
Every IP and IAM user shown in a table is a link to its page; the list of all of them is `js/views/entities.js` and the page of one is `js/views/entity.js`.

## Session

The account menu (top right) shows who is signed in, since when and the inactivity limit, and has Sign out (`js/session.js`).
After `idleMinutes` without activity (30 by default; set it in `config.js`, `0` turns it off) a dialog warns for 60 seconds, and
then the session ends. Only the person's own input counts as activity, not the automatic refresh. When a session ends the login screen
says why (signed out, expired, inactivity). The reason survives the Cognito logout redirect through a guarded `localStorage` key.
In the demo, Sign out returns to the login screen and "Start the demo again" restarts it; the inactivity limit is off unless the
address has `?idle=<minutes>`.

## Live refresh

Every `pollSeconds` (10 by default, set it in `config.js`) the page calls `/stats`, which is cheap, and compares
`lastIncidentAt`. Only when it changes do the views reload, in place and without skeletons: the totals count up,
new rows are highlighted and a toast says what arrived. The top bar shows the state ("Live · updated 8s ago",
or "Offline" if the call fails), the refresh icon turns while a check runs, and a hidden tab does not poll.
On the Incidents page, if you already loaded more than the first page the list is not replaced; a link offers to reload it.

## Statistics on the Analytics page

The four Athena reports come from the API. The rest (activity by weekday and hour, MITRE tactics, mitigation rate,
top IAM users, duration, techniques by severity and the key figures) is computed in the browser by `js/stats.js` from
up to 600 recent incidents of the selected range (6 pages of 100, memoized like everything else). When there are more,
the card says the figures are an estimate. Moving this to Athena is a future option if the numbers need to be exact.

The 90-day trend is fetched once and sliced for 7, 30 and 90 days, and everything is memoized by the
API's `lastIncidentAt`, so switching tabs or ranges does not call the API again until a new incident arrives.

## Structure

```
index.html            shell (sidebar, top bar, parameters bar, technique card, palette, session dialog), no inline scripts or styles
styles.css            design tokens first (light and dark), then components
js/main.js            sign-in, routing, theme, polling
js/auth.js            Cognito PKCE
js/api.js, data.js    fetch wrapper and the data layer (endpoints, memo)
js/charts.js          charts (area, donut, bars, histogram, heatmap, technique matrix)
js/stats.js           statistics computed from incidents (pure functions, no DOM)
js/mitre.js           ATT&CK dictionary, action weights, SOAR answers
js/mitrecard.js       the technique card
js/focus.js           focus mode for chart cards
js/explain.js         "how to read it / what stands out / the numbers" for every expanded card
js/search.js          Ctrl+K search palette
js/session.js         account menu, inactivity sign-out, login-screen messages
js/links.js           links to the page of an IP or user, parsing of entity routes
js/techchip.js        technique id button that opens the ATT&CK card
js/worldmap.js        static world outline and AWS region positions (generated once from Natural Earth)
fonts/                IBM Plex Sans and JetBrains Mono (self-hosted, SIL OFL licenses included)
js/mock.js            demo data, loaded only with ?mock
js/views/             overview, incidents, incident (page), entities, entity (page), analytics, matrix, regionmap, response, reports, settings, shared UI
```

## Restyling

Colors, type and radii are CSS variables at the top of `styles.css`. Text is IBM Plex Sans; identifiers, IPs, ARNs and
numbers in tables use JetBrains Mono (`--font` and `--mono`). Severity colors are used only for severity; technique charts use the separate `--cat-*` ramp.

## Motion

Entrances, chart drawing, count-ups and the highlight of new rows are CSS animations and a small `countUp`.
All of it is off for people who set `prefers-reduced-motion`. Keyframes are in the Motion block of `styles.css`.

## Security notes

- Tokens live in `sessionStorage`, not `localStorage`; only the theme, the sidebar state and the reason the last session ended use `localStorage`.
- Sessions end after `idleMinutes` without activity (30 by default). The authorizer on the API remains the real access control.
- Every value that comes from the API is written with `textContent`; there is no `innerHTML` anywhere.
- No inline scripts, no inline event handlers and no external scripts or fonts (the fonts are in `fonts/`), so the page works under
  `script-src 'self'; style-src 'self'; font-src 'self'` (no `'unsafe-inline'` anywhere; checked with zero violations across every page and dialog) when it is served from CloudFront with security headers.
