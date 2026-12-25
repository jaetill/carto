# carto — local backend

Runs the **real** `cartoApi` Lambda handler on your machine, so you can feed
scans in from a terminal and query the topology/attack-path graph without AWS.
Nothing here is a reimplementation — `server.mjs` imports `../index.mjs` and the
same `graph.mjs` / `sync.mjs` / `parsers.js` that run in production. Cloud
behavior is unchanged; local mode is selected entirely by environment variables.

## What's swapped for local use

| Concern        | Cloud                           | Local (this dir)                              |
| -------------- | ------------------------------- | --------------------------------------------- |
| Storage        | S3 `jaetill-carto`              | JSON files under `CARTO_DATA_DIR`             |
| Neo4j password | Secrets Manager `carto/secrets` | `NEO4J_PASSWORD` env var                      |
| Auth           | Cognito JWT at API Gateway      | injected `carto-users` claim (127.0.0.1 only) |
| Neo4j server   | `neo4j+s://` (Aura)             | Docker container on `localhost:7687`          |

`s3.mjs`, `graph.mjs`, and `feedback.mjs` each branch on an env var and fall
back to the exact cloud path when it is absent — no fork, no build flag.

`src/js/sentry.js` was changed to import `@sentry/browser` lazily (only when a
DSN is set), so local dev does not require that package. The production build
(CI, with `VITE_SENTRY_DSN` set) resolves and inits Sentry exactly as before.

## Run it

From the repo root, three terminals:

```sh
# 1. local Neo4j (first run pulls the image)
npm run local:neo4j          # -> bolt://localhost:7687, browser at http://localhost:7474
#    stop/remove later with:  npm run local:neo4j:stop

# 2. local API (reads lambda/local/.env.local)
npm run local:api            # -> http://127.0.0.1:8787

# 3. frontend against the local API, no Cognito
npm run dev:local            # -> http://localhost:5173  (loads .env.localapi)
```

`npm run dev:local` runs Vite in `localapi` mode, which loads `.env.localapi`
(sets `VITE_LOCAL_API`). That points the frontend's API at the local server and
disables the Cognito sign-in / group gates in `app.js`. Plain `npm run dev` is
unchanged and still uses the cloud backend.

Config lives in `lambda/local/.env.local` (gitignored). The Neo4j password there
must match the one in the `local:neo4j` script (`carto-local-dev`).

## Run a command and get the next step (the wrapper)

```sh
node lambda/local/run.mjs -e home -- nmap -oX - 192.168.1.0/24
node lambda/local/run.mjs -e home -- nmap -oX scan.xml -sV 10.0.0.0/24
```

Runs the command normally (live output), captures it, feeds the graph, and prints
a next step in the terminal. Prefer `-oX <file>` if you want readable nmap output
on screen while carto ingests the XML file; `-oX -` puts XML on stdout.

### Architecture — why the wrapper is disposable

Pentesters keep their own terminals; wrapping them doesn't scale. So capture is a
swappable front-end over one seam:

```
run.mjs   (wrapper)  ─┐
feed.mjs  (pipe/file) ─┤→  lib/ingest.mjs  →  detect tool → parse → push to graph
mcp.mjs   (MCP server)─┤        (the seam)         ↑ lib/detect.mjs (tool registry)
<future: tail/watch> ─┘                           ↑ lib/nmap.mjs (parser)
                                   lib/advisor.mjs → next step (Claude or rules)
```

A front-end's only job: build `{command, text, engagement}` and call `ingest()`.
Adding a tool = one entry in `lib/detect.mjs`. Replacing how capture happens
(transcript tail, watch folder, PTY) = a new front-end; `lib/` never changes.

### AI next-step advice

`lib/advisor.mjs` returns the next step. With `ANTHROPIC_API_KEY` set (add it to
`lambda/local/.env.local`) it asks Claude, sending the new hosts/ports + a graph
summary. Without a key it uses a built-in rule set (service → command) so it works
offline today.

**With the key set, a console command that fails, or a scan carto can't read, also
sends the command line and the last 2,000 characters of its output to Anthropic.**
That can include passwords typed on the command line. Output of a command that
worked is not sent. Leave the key unset for client work.

Override the model with `CARTO_ADVISOR_MODEL` (default
`claude-sonnet-5` — verify the current model string for your account).

The graph DB is treated as one consumer: if Neo4j is down, capture and advice
still work (data is saved), and the run is flagged `graph not updated`. Re-sync
once Neo4j is back: `curl -X POST http://127.0.0.1:8787/engagement/<id>/graph/sync`

## Call carto from a chat (MCP server)

`mcp.mjs` exposes carto over the Model Context Protocol — a zero-dependency stdio
JSON-RPC server, same shape as the Windows PowerShell MCP. Once registered, an AI
client can call carto as tools:

| Tool                     | What it does                                 |
| ------------------------ | -------------------------------------------- |
| `carto_list_engagements` | List engagements                             |
| `carto_hosts`            | Hosts + open ports/services in an engagement |
| `carto_graph`            | Topology graph (JSON)                        |
| `carto_feed_nmap`        | Ingest Nmap XML → hosts/ports/graph          |
| `carto_advise`           | Suggested next steps from current state      |
| `carto_resync`           | Force a Neo4j resync                         |

**Register it:** paste the `carto` block from `mcp-config-snippet.json` into the
`mcpServers` object of `%APPDATA%\Claude\claude_desktop_config.json`, then restart
the Claude app. The local API (`npm run local:api`) must be running — the MCP
server is a thin client over it.

**Test it without a client** (drive the protocol by hand):

```sh
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"carto_hosts","arguments":{"engagement":"home"}}}' \
  | node lambda/local/mcp.mjs
```

## Feed a scan from the terminal

```sh
# pipe nmap straight in (XML on stdout via -oX -)
nmap -oX - 192.168.1.0/24 | node lambda/local/feed.mjs -e home

# or from a saved scan file
node lambda/local/feed.mjs -e home -f scan.xml
#   -e <id>   engagement id (default: home)
#   -n <name> create the engagement with this name if missing
#   --api     override API base (default http://127.0.0.1:8787)
```

The feed parses the Nmap XML, upserts hosts (keyed by IP, so re-scans merge),
attaches ports, and forces a graph resync. Then reload the topology at
`http://localhost:5173`.

## Smoke test (PowerShell)

```powershell
$b = 'http://127.0.0.1:8787'
Invoke-RestMethod "$b/engagements" -Method Post -ContentType application/json `
  -Body (@(@{id='home';name='Home Network'}) | ConvertTo-Json -Depth 6)
Invoke-RestMethod "$b/engagements"                     # -> Home Network
Invoke-RestMethod "$b/engagement/home/graph"           # -> topology (needs Neo4j up)
```

> Note: don't name a PowerShell variable `$home` — it's a built-in (your profile
> path) and won't hold your test object.

## Data

Local engagement data is written under `lambda/local/data/` in the same key
layout as S3 (`engagements.json`, `engagements/<id>/data.json`, etc.). Delete the
folder to reset. Neo4j data persists in the `carto-neo4j-data` Docker volume.
