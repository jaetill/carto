# Carto — Claude Context

## What this app is

A penetration testing engagement management platform. Imports and parses output
from security tools (Nmap, Metasploit, Nessus, SharpHound, Nuclei, Ghostwriter),
maps hosts/connections/users/credentials into a Neo4j graph database, and
visualizes network topology and attack paths. Built for personal offensive security
use — not a multi-tenant SaaS.

Runs entirely locally — single user, no cloud, no auth (see [ADR-0002](docs/adr/0002-local-only-remove-aws-cognito.md)).

## Tech stack

- **Frontend**: Vite + Tailwind SPA. Two build modes:
  - `default` — server-backed: the HTTP adapter talks to the local API server
  - `standalone` — localStorage only, single bundled HTML file (`dist-local/`); no server, no graph DB
  - Switches storage via `@carto/api` alias → `adapters/http.js` or `adapters/local.js`
  - Graph visualization via **Cytoscape.js**; ZIP import via **JSZip**
- **Backend**: A single request handler (`lambda/index.mjs`) routes all paths by path detection,
  served over HTTP by `lambda/local/server.mjs`. ES modules (`.mjs`) — `require()` does not work.
- **Graph DB**: **Neo4j** in a local Docker container; all topology/relationship
  queries go through `graph.mjs`. Connects via env vars incl. `NEO4J_PASSWORD`.
- **Storage**: local JSON files under `CARTO_DATA_DIR` (see `store.mjs`).
- **Auth**: none. Single-user local tool — all routes are open.

## Retired cloud deployment (ADR-0002)

Carto used to deploy to AWS. **These resources were torn down on 2026-09-07** via
`tofu destroy` (61 resources; remote state now empty). The shared Cognito pool was
never carto-managed and is untouched. The two Secrets Manager secrets are in
scheduled deletion (recovery window). A full backup of the S3 bucket (139 objects,
including the `181f53f8` engagement) is at `_backups/carto-s3-2026-09-07/`. IDs kept
below as a historical record.

| Resource                  | Value                                                                |
| ------------------------- | -------------------------------------------------------------------- |
| S3 bucket                 | `jaetill-carto`                                                      |
| CloudFront distribution   | `E36OPEPVLCLUYJ` → `carto.jaetill.com`                               |
| API Gateway               | `9o7c3668a4` (prod stage)                                            |
| Cognito user pool         | `us-east-2_xneeJzaDJ` (shared with portal, meal-planner, game-night) |
| Cognito web client        | `3r633l045s8fse9v1ebubk8re6`                                         |
| Cognito branding          | `ffc6f1fe-5324-4e48-aee3-3788635546f8`                               |
| API GW Cognito authorizer | `b7mlmb`                                                             |
| Lambda function           | `cartoApi`                                                           |
| Lambda execution role     | `cartoApi-role`                                                      |
| GitHub deploy role        | `carto-github-deploy` (OIDC)                                         |
| Region                    | `us-east-2`                                                          |

## Local server config

Run with `npm run local:api` (reads `lambda/local/.env.local`).

**Env vars:**
| Var | Purpose |
|---|---|
| `CARTO_DATA_DIR` | Directory for the JSON store |
| `NEO4J_URI` | Bolt URI (e.g. `bolt://localhost:7687`) |
| `NEO4J_USERNAME` | Neo4j username |
| `NEO4J_PASSWORD` | Neo4j password (from the environment) |
| `NEO4J_DATABASE` | Neo4j database name |

## API routes

No auth. All handled by `lambda/index.mjs` via path detection.

| Method | Path                                  | Purpose                                            |
| ------ | ------------------------------------- | -------------------------------------------------- |
| GET    | `/engagements`                        | List all engagements                               |
| POST   | `/engagements`                        | Save full engagements list                         |
| GET    | `/engagement/{id}/data`               | Load hosts, notes, credentials                     |
| POST   | `/engagement/{id}/data`               | Save hosts/notes/credentials (triggers Neo4j sync) |
| GET    | `/engagement/{id}/snapshots`          | Load command snapshots                             |
| POST   | `/engagement/{id}/snapshots`          | Save snapshots (triggers Neo4j sync)               |
| GET    | `/engagement/{id}/imports`            | Load tool imports                                  |
| POST   | `/engagement/{id}/imports`            | Save imports (triggers Neo4j sync)                 |
| GET    | `/engagement/{id}/graph`              | Get topology graph from Neo4j                      |
| GET    | `/engagement/{id}/graph/paths`        | Get attack paths from Neo4j                        |
| POST   | `/engagement/{id}/graph/paths`        | Add custom attack path                             |
| POST   | `/engagement/{id}/graph/paths/delete` | Remove attack path                                 |
| POST   | `/engagement/{id}/graph/sync`         | Force full Neo4j resync                            |

## Backend files (`lambda/`)

All files are ES modules (`.mjs`). `lambda/package.json` has `neo4j-driver` and
`@sentry/aws-serverless`. `lambda/local/` holds the HTTP server, the MCP server,
and the feed/run CLIs.

| File               | Purpose                                                                           |
| ------------------ | --------------------------------------------------------------------------------- |
| `index.mjs`        | Entry point — routes requests by path to handlers                                 |
| `store.mjs`        | `storeGet(key)` / `storePut(key, data)` — local JSON store under `CARTO_DATA_DIR` |
| `graph.mjs`        | All Neo4j Cypher operations (sync hosts, connections, users, creds, paths)        |
| `sync.mjs`         | Parses snapshots/imports → extracts relationships → calls graph.mjs               |
| `local/server.mjs` | Serves `index.mjs` over HTTP on 127.0.0.1 (`npm run local:api`)                   |
| `local/mcp.mjs`    | MCP server exposing the graph to Claude                                           |

## Data layout (under `CARTO_DATA_DIR`)

```
engagements.json                          — array of engagement metadata
engagements/{engagementId}/data.json      — { hosts, notes, credentials }
engagements/{engagementId}/snapshots.json — array of command snapshots
engagements/{engagementId}/imports.json   — array of tool imports
```

## Frontend source (`src/js/`)

```
app.js                        — init, nav, sidebar (server-backed build)
app.local.js                  — standalone (localStorage) variant
config.js                     — API_BASE + DEBUG_MODE
nav.js                        — navigation state
data/
  index.js                    — factory functions, top-level data API
  adapters/http.js            — local API adapter (plain fetch, no auth)
  adapters/local.js           — localStorage adapter for standalone mode
  graph.js                    — graph queries and mock topology builder
  parsers.js                  — command output parsers (netstat, pslist, etc.)
  mockScenario.js             — fake engagement for dev/demo
components/
  renderEngagements.js        — sidebar engagement list
  renderEngagement.js         — main engagement view (tabbed)
  renderHost.js               — host detail view
  renderHostGraph.js          — per-host topology subgraph
  renderTopology.js           — full engagement network graph (Cytoscape)
  renderPathing.js            — attack path visualization and editing
  renderImport.js             — file import UI (Nmap, Metasploit, etc.)
  renderCredentials.js        — credential tracking
  renderUser.js               — user analysis view
ui/elements.js                — btn(), field() helpers
ui/toast.js                   — toast notifications
```

## Running locally

**One-click:** double-click **`Start Carto.cmd`** — starts Docker/Neo4j, the API,
and the UI (each in its own window) and opens the browser. **`Stop Carto.cmd`**
stops the API + UI. Idempotent — safe to run even if some services are already up.

Manual equivalent (three processes; see `lambda/local/README.md`):

- `npm run local:neo4j` — Neo4j in Docker (bolt on `localhost:7687`)
- `npm run local:api` — the API server on `http://127.0.0.1:8787`
- `npm run dev` — the frontend (Vite) against the local API

Standalone offline build: `npm run build:standalone` → `dist-local/index.local.html`.

## Key gotchas

- Backend files use **ES modules** — all `.mjs`, use `import`/`export`.
  Do not use `require()` or CommonJS patterns.
- Neo4j sync is triggered automatically on every POST to `/data`, `/snapshots`,
  and `/imports`. The graph stays in sync with the JSON store without manual intervention.
- Two build modes — if working on frontend, `@carto/api` resolves differently in
  default (HTTP adapter) vs standalone (localStorage) mode.
- The standalone build (`npm run build:standalone`) produces a single self-contained
  HTML file for offline use — localStorage only, no graph DB.

---

## Platform inheritance

This project adopts the [Agentic Dev Environment](https://github.com/jaetill/agentic-dev-environment) platform per [ADR-0001](docs/adr/0001-platform-adoption.md).

### AI configuration

The platform's subagents, slash commands, and hooks are delivered via the `ai-team` plugin subscription (per workspace ADR-0015). `.claude/settings.json` retains only the plugin subscription, permissions block, and marketplace pointer.

### Reviews (per workspace ADR-0055)

One reviewer comments on each PR and must show proof for every finding. Scripts decide whether tests pass. Findings stay on the PR; agents never file issues.
