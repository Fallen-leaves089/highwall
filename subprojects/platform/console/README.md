# HighWall APT Workbench console

The React front end of the HighWall APT Workbench: case queue, case detail with timeline
and entity drawer, structured hunt with a dry-run replay, detection findings and case drafts,
response plan approvals and explicit execution, and the platform health view.

## Requirements

- Node.js 20.19 or newer (validated on Node 24).
- The console API running in demo mode, see [`../console-api/README.md`](../console-api/README.md).

## Install

```powershell
cd subprojects/platform/console
npm ci
```

## Develop

```powershell
npm run dev
```

The development server listens on `http://127.0.0.1:5180` and proxies `/api` to
`http://127.0.0.1:14093`. Point it at another backend with `WORKBENCH_API_URL`.

## Build

```powershell
npm run build
```

The production bundle is written to `dist/`. The console API can serve it directly:

```powershell
cd ../console-api
$env:WORKBENCH_CONSOLE_DIST = "$PWD/../console/dist"
python -m highwall_console_api
```

## Scripts

| Script | Purpose |
|---|---|
| `npm run dev` | development server with the API proxy |
| `npm run build` | type check and production build |
| `npm run preview` | serve the production build locally |
| `npm run lint` | ESLint over the sources and the tests |
| `npm run typecheck` | `tsc --noEmit` |
| `npm run test` | Vitest and React Testing Library unit tests |
| `npm run test:e2e` | Playwright end-to-end suite with screenshots |

## End-to-end tests

`npm run test:e2e` rebuilds the bundle, starts a dedicated console API and a
dedicated preview server, then runs the acceptance scenarios at 1440x900,
1280x800 and 390x844:

The end-to-end run owns its environment. The API listens on `14094` and the
preview server on `5181`, both different from the demo instance (`14093` /
`5180`), and `reuseExistingServer` is disabled. A running demo can therefore
never be reused by the suite: the result no longer depends on whatever
happened to be listening, and an outdated bundle cannot be tested.

| Scenario | Coverage |
|---|---|
| AC-01 | analyst filters the queue, opens a case, changes the owner and reloads |
| AC-02 | analyst opens an entity from the timeline and closes the drawer with Escape |
| AC-03 | analyst hunts events, opens the event detail and saves the query |
| AC-04 | a viewer can only run a dry run, the API refuses the real replay |
| AC-05 | responder rejects a plan, the decision survives a reload |
| AC-06 | system health reports the degraded, stale, broken and disabled sources |
| AC-07 | no cookie, authorization header, DSN or private key reaches the browser |
| AC-08 | no horizontal page overflow in the supported viewports |

Screenshots are written to `playwright-artifacts/screenshots/`. The directory is ignored by
Git and is never committed.

Install the browser once before the first run:

```powershell
npx playwright install chromium
```

## Languages

The console ships with an English and a Chinese language pack. The language is selected in the
header next to the role and the time zone, and the choice is remembered in `localStorage`.

- `src/i18n/translations.ts` holds the dictionaries. The English dictionary is the contract:
  the Chinese pack has to provide every key, otherwise the build fails.
- `src/i18n/LanguageProvider.tsx` resolves a key and interpolates `{name}` placeholders.
- Every user facing string of the interface is translated: navigation, filters, tables,
  badges, dialogs, empty states, error states and the accessibility labels.
- The demo case records stay in the language they were written in. They are analyst content,
  not interface chrome, and they are served by the API.

## Response workbench (M4)

The `Approvals` page carries the typed response workbench:

- **Action catalog** — a read-only drawer with the action type, title, description, minimum
  risk, target type, maximum targets, maximum TTL, reversibility with the rollback action and
  the allowed approval and execution roles. The panel never states that the deployment
  executor supports an action, because the API does not report that yet.
- **Approval policy** — every plan is validated against the catalog. The panel shows
  `Policy valid`, `Policy violation` with the stable violation codes or `Policy unavailable`
  when the request fails. A failed policy request never renders a valid state.
- **Constrained actions** — `Approve` stays disabled while the policy is invalid or unknown
  and lists every violation. `Reject` always stays available so an operator can still
  refuse an illegal plan.
- **Pre-execution checks** — the execute area shows the policy state, the executor state,
  the plan hash, the expiry and the R3 acknowledgement requirement. `Execute` is disabled
  while the policy is invalid.
- **New response plan** — available to an analyst or higher. The draft picks an action from
  the catalog, keeps the targets in a structured list, and is submitted with the plan hash
  the server computed.

### Request id lifecycle

The request id is the idempotency key of the plan, so it is handled explicitly:

| Situation | Behaviour |
|---|---|
| New draft | a new request id |
| Preview | the current draft is only previewed, nothing is persisted |
| Submit | the body is frozen and sent with the request id |
| Network retry | the frozen body is sent again with the same id |
| Timeout or 5xx | the outcome is unknown: the draft is locked, `Submit` is disabled, and the operator may retry the frozen snapshot with the same id or explicitly abandon the draft |
| 409 conflict | the server reason is shown, `Submit` stays disabled and a new draft is required |
| 422 policy violation | the policy is re-read and the concrete violations are listed |

Closing the drawer or starting a new draft follows the same protection, so an unconfirmed
submission can never be replaced by a second plan with the same action.

## Product behaviour

- The landing route is `/cases`. The primary navigation is Cases, Hunt, Approvals and
  Detections, Approvals and System Health.
- Every asynchronous view has a loading, an empty and an error state. The error state
  offers a retry and never shows a stack trace or an internal path.
- Filters, search and page size live in the URL, so a reload restores the view.
- Timestamps are shown in the local time zone and can be switched to UTC. The API always
  uses UTC.
- Colour never carries a meaning on its own. Every severity, status, risk and health state
  has a text label and an icon.
- The theme keeps a deep indigo blue for interaction and reserves red, orange, amber and
  grey for severity and state.

## Security boundaries

- No credential is stored in `localStorage`, `sessionStorage` or a URL. Only the demo role
  name and the timestamp preference are persisted, and only in `sessionStorage`.
- Saved filter views are stored in `localStorage`. They contain no sensitive data.
- The hunt form is structured. There is no free text SQL, shell or script input anywhere.
- The exported JSONL is produced by the API, not by the browser, and it is audited.
- A real replay is refused by the API because this release has no replay executor. The
  interface shows the reason from the API and never reports a replay that did not happen.
- Approved plans expose execution only when the API reports a configured adapter. The
  browser sends the exact plan hash and deterministic confirmation string, shows the durable
  execution result, and never treats approval as execution success.
- Detection findings are read-only evidence. An analyst can promote a case draft into a
  triage case; this is idempotent and audited, and it does not execute a response.
