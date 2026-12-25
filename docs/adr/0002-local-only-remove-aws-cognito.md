# ADR-0002: Convert carto to a single-user, local-only tool (remove AWS and Cognito)

- **Status:** Accepted
- **Date:** 2026-09-07
- **Deciders:** Jason Tilley
- **Tags:** aws, cognito, auth, hosting, local-only, code-hygiene

## Context and Problem Statement

carto was built as a cloud application: a static frontend on S3 + CloudFront, a Lambda (`cartoApi`) behind API Gateway, storage in the `jaetill-carto` S3 bucket and Neo4j Aura, and Cognito SSO integration with the `jaetill.com` portal (the `carto-users` group gates access). A local-run mode was later added, but it was implemented as an *env-var-switched* layer over the unchanged cloud code — the production Lambda handler still runs locally, and `server.mjs` injects a fake `carto-users` claim so the handler's `requireGroup()` check passes. The cloud and auth code therefore remain fully present in the request path.

Given how carto is actually used, is the dual-mode (cloud + local) architecture still the right target, or should carto become a single-purpose local tool?

## Decision Drivers

- **Single operator.** Only one person uses carto. There is no team, no multi-tenancy, no second user to authorize.
- **Trust/access modeling targets the *network under test*, not app users.** carto's product value (BloodHound/Ghostwriter/RedSeal-style engagement documentation and attack-path analysis) is entirely about the scanned target. The app's own login carries no security or product meaning — it is pure plumbing.
- **No public release.** Any sharing is demo-only, on a standalone/isolated network, to show other developers a proof of concept. It will never be exposed on the public internet.
- **Browser delivery is wanted, but browser delivery is not cloud hosting.** A browser UI at a URL is fully achievable locally (Vite serves it; it can be bound to a LAN address). Wanting a browser app does not require AWS.
- **Sensitive data.** A pentest tool holds target vulnerabilities and access chains. Minimizing network exposure is a security good, not a limitation.
- **Code hygiene.** Dormant-but-present cloud/auth code reads as live code. It invites false assumptions about the stack and accidental rebuilding of paths that are no longer used.

## Considered Options

- Option A: Keep dual-mode — retain both the cloud path and the local path, selected by environment variables (status quo).
- Option B: Go local-only and **delete** the AWS/Cognito code outright.
- Option C: Go local-only but **quarantine** the cloud/auth code — leave it present but dormant and clearly labelled.

## Decision Outcome

Chosen option: **Option B — local-only, delete AWS/Cognito.** With a single operator and target-focused analysis, authentication is plumbing with no product value; public release is off the table, so the cloud path buys nothing; and dormant code actively harms by masquerading as part of the live stack. Deletion (not quarantine) is what the stated goal of code hygiene demands — the explicit reason to remove it is precisely that "if code still exists even if unused, you assume it is part of the stack and rebuild it."

## Consequences

### Positive

- One runtime path instead of two — the frontend and Lambda handler stop branching on cloud-vs-local, which shrinks the surface and removes a whole class of "which mode am I in" bugs.
- No AWS dependency at runtime: no S3, no Secrets Manager, no Aura, no Cognito, no credentials to hold, no cloud cost.
- Clearer mental model for the work that actually matters — extending the graph analysis and the AI advisor — with no cloud scaffolding in the way.
- Browser UX is retained: Vite serves the UI locally at a URL, bindable to the LAN for standalone-network demos.

### Negative

- The cloud deploy is retired: `terraform/envs/prod/*`, `.github/workflows/deploy.yml`, and the CloudFront/S3/API-Gateway/Secrets-Manager resources are removed. Returning carto to the cloud later means rebuilding that IaC from history.
- carto exits the Cognito SSO family. The portal's launcher tile, the `carto-users` group, and the `<- Apps` back-link become dead references in *other* repos (`jaetill-portal`, workspace `CLAUDE.md`). Cleaning those is a separate, deferred cross-project task.
- "SSO integration across my apps" is no longer a carto-specific portfolio talking point (still demonstrated by the portal and its other siblings).

### Neutral

- Storage moves from S3 + Neo4j Aura to a local JSON store (`CARTO_DATA_DIR`) + Neo4j in a local Docker container. Same data model, different backing.
- Sentry remains optional and lazily imported (already the case) — unaffected.
- Single-user means there is no RBAC or multi-tenant model to design, now or later, unless the "share on a standalone network" use case grows into multi-user (which would reintroduce a *local* gate, never Cognito).

## Pros and Cons of the Options

### Option A: Keep dual-mode

- Pro: Cloud and local stay in lockstep; no divergence; zero migration effort.
- Pro: carto could still deploy to AWS for anyone who wanted it.
- Con: Keeps AWS/Cognito code in the live request path forever, for capability no one uses.
- Con: The persistent references keep reading as leftovers and cost review cycles (this ADR exists because one such reference caused exactly that confusion).

### Option B: Local-only, delete (chosen)

- Pro: Smallest surface, one runtime path, best possible code hygiene.
- Pro: Matches every decision driver — single user, target-focused, never public.
- Con: Retires the cloud deploy and severs SSO integration; reversing means rebuilding IaC.

### Option C: Local-only, quarantine

- Pro: Cheap; keeps the cloud path recoverable without git archaeology.
- Con: Directly contradicts the stated goal — dormant code is exactly what causes the false-liveness problem this change is meant to eliminate.

## Implementation notes

- Restore-point checkpoint of the local-mode WIP committed before the strip: `422c9f1` on branch `feat/local-backend-mode`.
- The strip is performed on its own branch off that checkpoint so it lands as a single reviewable diff.
- **Deleted (cloud-only):** `terraform/envs/prod/*`, `terraform/README.md`, `.github/workflows/deploy.yml`, `docs/runbooks/deploy.md`, `docs/iam-audit.md`, `src/js/auth.js`, `src/js/data/adapters/cloud.js`.
- **Rewired to local-only:** `lambda/index.mjs` (drop `requireGroup`/Cognito), `lambda/s3.mjs` (local JSON store only), `lambda/graph.mjs` (drop Secrets Manager), `lambda/feedback.mjs`, `lambda/lib/logger.mjs`, `src/js/app.js` + `src/js/config.js` + `vite.config.js` (single local mode), `lambda/package.json` (drop `@aws-sdk/*`), the feedback route test; `lambda/local/` is promoted from shim to the primary server.
- **Deferred (separate cross-project decision, NOT in this change):** removing carto's portal launcher tile, the `carto-users` Cognito group, and the `<- Apps` link from `jaetill-portal` and the workspace `CLAUDE.md`.

## Links

- ADR-0001 — Adopt the Agentic Dev Environment platform (the platform carto still inherits for its dev tooling).
- Product north-star references: BloodHound (trust/access-chain analysis), Ghostwriter (engagement documentation), RedSeal (network topology/exposure analysis).
