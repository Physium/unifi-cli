# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`unifi` is a small, dependency-free Go CLI (single `package main`) for the UniFi Network app on a UniFi OS console. It reads most settings and changes only local DNS records, firewall policies, VPN clients and policy-based routes. README.md is the user-facing documentation; keep it and the `usage` string in sync when behavior changes.

**Keep this repo generic.** It's meant for anyone's UniFi setup, so code, tests, examples and docs use neutral names and documentation addresses (`nas.home.arpa`, `192.168.1.10`, `10.8.0.0/24`, "Office VPN"). Nothing about one particular network goes here: no real names, addresses or settings, in code or in docs. Users keep their own settings (their `policies.json`, the commands for their gateway) outside the repo.

## Commands

Go is pinned via mise (`mise.toml`), so run Go through `mise exec --`:

```bash
mise exec -- go build -o unifi .       # binary must sit in this folder: it reads ./.env at runtime
mise exec -- go test ./...
mise exec -- go test -run TestPolicySyncCreatesThenSettles .   # single test
mise exec -- go vet ./...
```

Settings come from `.env` (copy `.env.example`): `UNIFI_API_KEY`, then either `UNIFI_HOST` (+ `UNIFI_INSECURE=true` for the self-signed cert) or `UNIFI_CONSOLE_ID` for the cloud connector, and optionally `UNIFI_SITE_ID`. Real environment variables override `.env`. The key can change every setting on the gateway. Don't run commands with `-apply` against the real console unless the user asks.

## Architecture

- `main.go`: `run()` dispatches commands with a plain `switch`, plus the `client`, `.env` loader and site lookup. The `usage` string is the help text; update it (and the README's CLI table) when adding commands.
- `commands.go`: read-only commands and the helpers that fetch zones, policies, networks, hit counts and the admin log.
- `write.go`: `dns add/rm`, `policies rm`, policy ordering, and the shared `step`/`applySteps` pattern.
- `sync.go`: `policies sync`, which reconciles `policies.json` with the console.
- `vpn.go`: `vpn add/rm` and `routes add/rm`, the only change commands that use the console's own API.

### Two APIs, one key

`client` talks to two APIs with the same `X-API-KEY` header:

- **Official Network API** at `<root>/integration` via `c.get(...)` or `c.do(method, c.base, ...)`. Uses the site **UUID** (`c.siteID()`). Prefer it for changes: DNS and firewall writes use only this API.
- **Console's undocumented API** (what the web UI uses) at `<root>` via `c.console(...)` for `/v2/api/...` paths, and `c.classic(...)` / `c.classicDo(...)` for `/api/s/<site>/...` paths, which wrap replies in `{"meta":{"rc":"ok"},"data":...}`. Uses the site **short name** (`c.siteName()`, usually `default`). It backs `zones`, `vpn`, `routes`, `wan`, `changes`, `raw` and the policy hit counts, and can break on a UniFi update. The official API is preferred where it gives complete data; the console API is used where it doesn't (e.g. the official zone/network lists leave out WANs and VPN clients). The API key can write here too; it's used only for what the official API lacks: VPN clients (`rest/networkconf`, `purpose: vpn-client`) and policy-based routes (`v2/.../trafficroutes`, named by `description`, pointing at the VPN client through `network_id`).

Console behavior found by testing (Network app, Nov 2026): a WireGuard client created from just its config file (`wireguard_client_mode: file`, the file stored as plain text) gets its address, zone (External) and routing table filled in by the console. A PUT replaces only the fields sent. **Deleting a VPN client silently deletes the routes through it**, so `vpn rm` lists and removes them first.

`raw` passes console JSON through `redact()` to hide secrets such as WireGuard private keys. Any new command that prints console data verbatim should do the same. `vpn add` compares private keys but never prints them.

### Change commands: dry run by default

Every change command builds a `[]step` (a plain-language `say` plus a `run` func) and hands it to `applySteps(steps, apply)`. Without `-apply` it only prints the steps. Commands must be idempotent: compute steps from the current state so a second run prints "nothing to change". Use `parseArgs` instead of `fs.Parse` so flags can appear before or after positional arguments.

### `policies sync`

- Policies in `policies.json` (`filePolicy`, decoded with `DisallowUnknownFields`) are matched to console policies **by name**. `filePolicy.body()` converts zone names to IDs and validates the entry, producing the official API request body.
- Ownership: sync adds `syncMarker` (`[managed by unifi sync]`) to the description of policies it creates, and only updates or removes policies that carry it. Other user-defined policies with a matching name are "taken over". Unmatched ones are listed as "left alone". A name that matches a built-in policy is an error.
- Drift check: `differences()` compares the wanted body with the console's policy field by field (after a JSON round-trip through `normalize`). A field the console has that the body leaves out must be empty, so filters added by hand in the UniFi app count as drift. `ignoredFields` lists fields the console sets itself.
- Ordering: after creating or updating, each zone pair's policies are moved to the very front of `beforeSystemDefined` with `putFirst`. On a dry run, newly created policies have no ID yet, so the ordering step is always printed for their pair.

## Tests

Tests run against `httptest.NewTLSServer` fakes, never a real console:

- `testClient(t, handler)` in `commands_test.go` sets the env vars and serves `/v1/sites` (site `site-1`, short name `default`). The handler covers any other path.
- `fakeConsole` in `write_test.go` is a stateful in-memory console (DNS records, policies, per-zone-pair ordering) that records every non-GET request. Use `takeWrites()` to check that a dry run writes nothing and a second `-apply` run writes nothing more.
- `fakeNetworks` in `vpn_test.go` does the same for the console API's network list and routes, including the cascade delete. `vpn add -f -` reads the package variable `stdin`, which tests replace.
