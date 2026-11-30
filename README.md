# unifi

A small command-line tool for the UniFi Network app on a UniFi OS console (Cloud Gateway, Dream Machine and the like). It reads most settings, and changes four kinds: local DNS records, firewall policies, VPN clients and policy-based routes.

Every change command first prints what it would do. Nothing changes until you run it again with `-apply`. Running a change again once it's in place changes nothing, so the commands are safe to keep in scripts and docs.

Tested with Network app 11.0.

## Setup

Install it with Go 1.27 or later:

```bash
go install github.com/physium/unifi-cli/cmd/unifi@latest
```

Or build it from a clone (the Go version is pinned in `mise.toml`; with mise, prefix the commands with `mise exec --`):

```bash
go build -o unifi ./cmd/unifi
./unifi help
```

The code is laid out as in Go's [Organizing a Go module](https://go.dev/doc/modules/layout): the command in `cmd/unifi`, and the UniFi client it's built on in `internal/unifi`.

Create an API key in the Network app: Settings → Control Plane → Integrations. Copy `.env.example` to `.env` and fill it in:

| Variable | |
|---|---|
| `UNIFI_API_KEY` | The key. It can change every setting, so keep it out of repos and CI. |
| `UNIFI_HOST` | The console's LAN address, e.g. `192.168.1.1`. |
| `UNIFI_INSECURE` | `true` for a console with its own self-signed certificate (the default). |
| `UNIFI_CONSOLE_ID` | Instead of `UNIFI_HOST`: reach the console through unifi.ui.com. |
| `UNIFI_SITE_ID` | Optional. Defaults to the console's first site. |

`unifi` reads `.env` from the folder it runs in. Variables already set in the environment win, so you can also skip the file and export them.

## Commands

| Reads | Changes (print first; `-apply` to make the change) |
|---|---|
| `info`, `sites`, `devices`, `clients` | `dns add <name> <ipv4> [-ttl <seconds>]` / `dns rm <name>` |
| `dns`, `zones`, `vpn`, `routes`, `wan` | `policies sync [-f <file>]` / `policies rm <name or id>` |
| `policies [-from <zone>] [-to <zone>] [-mine]`, with hit counts | `vpn add <name> -f <file\|-> [-filename <name.conf>]` / `vpn rm <name>` |
| `changes [-since 24h\|3d\|2026-11-29] [-v] [-logins]` | `routes add <name> <ip or subnet>… -via <vpn client> [-from <network>] [-kill-switch]` / `routes rm <name>` |
| `get <path>` (official API), `raw <path>` (console API, secrets redacted) | |

`changes` reads the admin log, so it shows what was changed and by whom, from the CLI or the web app.

### DNS records

```bash
./unifi dns add nas.home.arpa 192.168.1.10 -apply   # adds it, or points an existing A record there
./unifi dns rm nas.home.arpa -apply
```

### Firewall policies

List the policies you want in a JSON file (`policies.json` by default, gitignored; start from [`policies.example.json`](policies.example.json)), then:

```bash
./unifi policies sync            # shows what would change
./unifi policies sync -apply
```

| Field | |
|---|---|
| `name` | How the policy is found again. Must not be a built-in policy's name. |
| `why` | Free text, kept in the policy's description. |
| `from`, `to` | Zone names, e.g. `Internal`, `External`, `Gateway`. `unifi zones` lists them. |
| `action` | `ALLOW`, `BLOCK` or `REJECT`. |
| `src`, `dst` | IPs, subnets or ranges like `10.0.0.1-10.0.0.9`. Empty means any. |
| `protocol`, `ports` | `tcp`, `udp` or `tcp_udp`; destination ports like `443` or `8000-8100`. Ports need a protocol. |
| `states` | `NEW`, `ESTABLISHED`, `RELATED`, `INVALID`. Empty means any. |
| `ipVersion`, `enabled`, `logging` | Optional: `IPV4` (default), `IPV6` or `IPV4_AND_IPV6`; on by default; off by default. |

Sync makes the console match the file:
- The file's policies go first in their zone pair, in file order, ahead of everything else.
- It marks the policies it creates with `[managed by unifi sync]` in their description, and only updates or removes those.
- A policy you made in the web app with the same name is taken over. Other policies you made are listed but left alone.
- A filter added in the web app to a policy from the file counts as a difference, and the next sync removes it.

### VPN clients (WireGuard)

```bash
./unifi vpn add "Office VPN" -f office.conf -apply
some-script-that-prints-a-config | ./unifi vpn add "Office VPN" -f - -apply
```

`vpn add` creates a WireGuard VPN client from its config file, as uploading the file in the web app would. If a client with that name already exists, it replaces the file, e.g. to change the key. The private key is compared but never printed, and reading the file from stdin (`-f -`) means it never has to be saved to disk. UniFi requires a `DNS =` line in the file's `[Interface]`.

The file's name, which UniFi also shows, is set with `-filename`. Without it, it's the `-f` file's own name. From stdin, a new client's file is named after the client, and an existing client keeps its file's name.

`vpn rm` also removes the routes through the client. The console does that by itself anyway, so they're listed in the plan.

### Policy-based routes

```bash
./unifi routes add "to the office" 10.8.0.0/24 -via "Office VPN" -apply
```

This sends traffic for those addresses through the VPN client. It's traffic from the `Default` network unless `-from` names another. The kill switch (block the traffic while the VPN is down, instead of sending it to the internet) is off unless `-kill-switch` is given. The route's name is how it's found again, so running it with other settings updates the route.

## The two APIs

The same key works for both:

- **The official Network API** (`/proxy/network/integration/v1`), documented at developer.ui.com. DNS and firewall changes go through it.
- **The console's own API**, which the web app uses (`/proxy/network/api/s/<site>/…` and `/proxy/network/v2/api/site/<site>/…`). The official API has no VPN clients or routes, so `vpn add/rm` and `routes add/rm` use this one. It isn't documented, so a UniFi update can break those, and `zones`, `vpn`, `routes`, `wan`, `changes`, `raw` and the hit counts.
