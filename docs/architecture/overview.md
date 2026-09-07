# Architecture

Carto is a single-user, local pen-test engagement manager (see [ADR-0002](../adr/0002-local-only-remove-aws-cognito.md)). Browser → local HTTP API → Neo4j + local JSON store. No cloud, no auth.

## Components

```mermaid
graph LR
  Browser[Browser] -->|HTTP| API[Local API server - lambda/local/server.mjs]
  API --> Handler[Request handler - lambda/index.mjs, ES modules]
  Handler --> Neo4j[(Neo4j graph DB - Docker)]
  Handler --> Store[Local JSON store - CARTO_DATA_DIR]
```

## Build modes

- **default**: server-backed app — the HTTP adapter talks to the local API server
- **standalone**: localStorage only, single bundled HTML at `dist-local/index.local.html` (no server, no graph DB)

Adapter swap via `@carto/api` alias → `adapters/http.js` (default) or `adapters/local.js` (standalone).

## Request handler particulars

`lambda/index.mjs` uses **ES modules** — `.mjs` files. `require()` will not work in `lambda/`. Imports use `import` syntax. It keeps an `(event, context)` handler contract; `lambda/local/server.mjs` serves it over HTTP.

## Data flow

1. Engagement data saved via `POST /engagement/{id}/data` (and `/snapshots`, `/imports`) → the handler writes the local JSON store and syncs relationships into Neo4j.
2. Tool output imported → parsed (Nmap/Metasploit/Nessus/SharpHound/Nuclei/Ghostwriter) and ingested into Neo4j.
3. Cytoscape renders the graph in-browser via API queries.
