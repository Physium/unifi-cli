# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`unifi` is a small, dependency-free Go CLI for the UniFi Network app on a UniFi OS console. It reads most settings and changes only local DNS records, firewall policies, VPN clients and policy-based routes. README.md is the user-facing documentation; keep it and the `usage` string in `cmd/unifi/main.go` in sync when behavior changes.

**Keep this repo generic.** It's meant for anyone's UniFi setup, so code, tests, examples and docs use neutral names and documentation addresses (`nas.home.arpa`, `192.168.1.10`, `10.8.0.0/24`, "Office VPN"). Nothing about one particular network goes here: no real names, addresses or settings, in code or in docs. Users keep their own settings (their `policies.json`, the commands for their gateway) outside the repo.

## Commands

Go is pinned via mise (`mise.toml`), so run Go through `mise exec --`:

```bash
mise exec -- go build -o unifi ./cmd/unifi   # run it from this folder: it reads ./.env at runtime
mise exec -- go test ./...
mise exec -- go test -run TestPolicySyncCreatesThenSettles ./cmd/unifi   # single test
mise exec -- go vet ./...
```

Settings come from `.env` (copy `.env.example`): `UNIFI_API_KEY`, then either `UNIFI_HOST` (+ `UNIFI_INSECURE=true` for the self-signed cert) or `UNIFI_CONSOLE_ID` for the cloud connector, and optionally `UNIFI_SITE_ID`. Real environment variables override `.env`. The key can change every setting on the gateway. Don't run commands with `-apply` against the real console unless the user asks.

## Architecture

Laid out as in the Go team's [Organizing a Go module](https://go.dev/doc/modules/layout): the command in `cmd/unifi`, the code it's built on in `internal/`.

- **`internal/unifi`**: everything that talks to UniFi, and nothing about the terminal. `Client` (from `unifi.New(Config)`) has typed methods per kind of setting (`DNSRecords`, `CreateARecord`, `Policies`, `PolicyOrder`, `Networks`, `CreateVPNClient`, `Routes`, `UpdateRoute`, …), plus pure helpers: `FilePolicy.Body` and `PolicyDifferences` for policy files, `RouteSpec.Body`, `ParseWireGuardFile`, `PutFirst`, `Redact`. It's `internal` on purpose: no public Go API to keep stable while half of it rides on an undocumented API.
- **`cmd/unifi`**: flags, `.env` (`clientFromEnv`, `loadDotEnv`), tables and plans. `main.go` dispatches with a plain `switch` and holds the help text; `read.go` has the read commands; `plan.go` the dry-run pattern; `dns.go`, `policies.go`, `vpn.go`, `routes.go` the change commands.

When adding a command: the API call and its types go in `internal/unifi`, the flags, output and plan in `cmd/unifi`.

### Two APIs, one key

`Client` talks to two APIs with the same `X-API-KEY` header:

- **Official Network API** at `<root>/integration`, via `c.get(...)` / `c.official(...)`. Uses the site **UUID** (`c.siteID()`). Prefer it for changes: DNS and firewall writes use only this API.
- **Console's undocumented API** (what the web UI uses) at `<root>`, via `c.console(...)` for `/v2/api/...` paths, and `c.classic(...)` / `c.classicDo(...)` for `/api/s/<site>/...` paths, which wrap replies in `{"meta":{"rc":"ok"},"data":...}`. Uses the site **short name** (`c.siteName()`, usually `default`). It backs `zones`, `vpn`, `routes`, `wan`, `changes`, `raw` and the policy hit counts, and can break on a UniFi update. The official API is preferred where it gives complete data; the console API is used where it doesn't (e.g. the official zone/network lists leave out WANs and VPN clients). The API key can write here too; it's used only for what the official API lacks: VPN clients (`rest/networkconf`, `purpose: vpn-client`) and policy-based routes (`v2/.../trafficroutes`, named by `description`, pointing at the VPN client through `network_id`).

Console behavior found by testing (Network app 11.0, Nov 2026): a WireGuard client created from just its config file (`wireguard_client_mode: file`, the file stored as plain text) gets its address, zone (External) and routing table filled in by the console. A PUT replaces only the fields sent. **Deleting a VPN client silently deletes the routes through it**, so `vpn rm` lists and removes them first.

`Raw` passes console JSON through `Redact` to hide secrets such as WireGuard private keys. Anything new that prints console data verbatim should do the same. `vpn add` compares private keys but never prints them.

### Change commands: dry run by default

Every change command builds a `[]step` (a plain-language `say` plus a `run` func that calls the client) and hands it to `applySteps(steps, apply)`. Without `-apply` it only prints the steps. Commands must be idempotent: compute steps from the current state so a second run prints "nothing to change". Use `parseArgs` instead of `fs.Parse` so flags can appear before or after positional arguments.

### `policies sync`

- Policies in the file (`unifi.FilePolicy`, decoded with `DisallowUnknownFields`) are matched to console policies **by name**. `FilePolicy.Body` converts zone names to IDs and validates the entry, producing the official API request body.
- Ownership: sync adds `unifi.SyncMarker` (`[managed by unifi sync]`) to the description of policies it creates, and only updates or removes policies that carry it. Other user-defined policies with a matching name are "taken over". Unmatched ones are listed as "left alone". A name that matches a built-in policy is an error.
- Drift check: `PolicyDifferences` compares the wanted body with the console's policy field by field (after a JSON round-trip). A field the console has that the body leaves out must be empty, so filters added by hand in the UniFi app count as drift. `policyFieldsSetByConsole` lists fields the console sets itself. Routes use `ChangedFields`, which ignores fields only the console has.
- Ordering: after creating or updating, each zone pair's policies are moved to the very front of `beforeSystemDefined` with `PutFirst`. On a dry run, newly created policies have no ID yet, so the ordering step is always printed for their pair.

## Tests

Tests run against `httptest.NewTLSServer` fakes, never a real console. Each package has its own `testClient(t, handler)`, which serves `/v1/sites` (site `site-1`, short name `default`) and passes every other path to the handler.

- `internal/unifi`: the client's plumbing and the pure helpers.
- `cmd/unifi`: the commands end to end. `fakeConsole` (`change_test.go`) is a stateful in-memory console for DNS records, policies and per-zone-pair ordering; `fakeNetworks` (`vpn_test.go`) does the same for the console API's network list and routes, including the cascade delete. Both record every non-GET request: use `takeWrites()` to check that a dry run writes nothing and a second `-apply` run writes nothing more. `vpn add -f -` reads the package variable `stdin`, which tests replace.
