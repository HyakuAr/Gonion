# Gonion

Parallel multi-circuit downloads over Tor, written in Go with **zero
third-party dependencies**. Only the Go standard library is used; the SOCKS5
client, range validation, resume format, config parser and progress meter are
all written here.

## How it works

Tor puts streams that use different SOCKS credentials on different circuits
(`IsolateSOCKSAuth`). Gonion splits a file into units. A pool of workers, each
holding its own random 128-bit identity (so its own circuit), pulls units from
a shared queue. Fast circuits take more units. A worker switches to a fresh
identity, and so a fresh circuit, only after a failure.

```
unit 0 ─┐                    ┌─► worker A (identity 3f9c…) ─► circuit A
unit 1 ─┤   shared queue ────┼─► worker B (identity a71e…) ─► circuit B
  ...   ─┤                    └─► worker N (identity 0d42…) ─► circuit N
unit M ─┘
```

## Requirements

- Go 1.27+ to build
- Tor running locally: the Tor service (port 9050) or Tor Browser kept open
  (port 9150, pass `--socks 127.0.0.1:9150`). Gonion checks the port really
  is Tor before using it. `IsolateSOCKSAuth` is on by default in Tor; to be
  explicit: `SocksPort 9050 IsolateSOCKSAuth`

## Build

```
go build -trimpath -ldflags="-s -w -buildid=" -o bin/gonion.exe ./cmd/gonion
```

## Usage

```
gonion download [flags] <URL>
gonion download [flags] --input-list urls.txt --output-dir downloads
```

| Flag | Meaning | Default |
|---|---|---|
| `-o, --output` | output file | name from URL |
| `--output-dir` | directory for downloads | current dir |
| `--input-list` | one URL per line, `#` comments | |
| `-n, --circuits` | parallel circuits (1–128) | 8 |
| `--chunk-size-mb` | unit size | auto (~4 units per circuit, 1–256 MiB) |
| `-r, --retries` | attempts per unit | 5 |
| `-t, --timeout` | connect + response-header timeout, seconds | 120 |
| `--stall-timeout` | abort a transfer idle this long, seconds | 60 |
| `--max-size-gb` | refuse anything larger | 100 |
| `--sha256` | expected hash of the whole file | |
| `-H, --header` | extra header `'Name: value'` (repeatable) | |
| `--cookie` | cookie `'a=b'` (repeatable) | |
| `--user-agent` | override User-Agent | Tor Browser's |
| `--socks` | Tor SOCKS address (loopback IP or `localhost`) | 127.0.0.1:9050 |
| `--allow-remote-socks` | permit a non-loopback SOCKS address | off |
| `--follow-redirects` | follow **same-host** redirects only | off |
| `--onion-only` | refuse every non-`.onion` address | off |
| `--allow-insecure-http` | allow plain `http://` to normal websites | off (allowed anyway with `--sha256`) |
| `--skip-tor-check` | don't check the SOCKS port is Tor (e.g. Arti) | off |
| `--verify-isolation` | confirm Tor + isolation via check.torproject.org | off |
| `--no-resume` | no resume file; delete partial data on failure | off |
| `--force` | replace an existing output file | off |
| `--config` | defaults file | `~/.gonion.conf` if present |
| `-q` / `-v` | quiet / verbose | |

Ctrl+C is safe: re-run the same command to resume.

### Config file

`~/.gonion.conf`. Only these keys are accepted; command-line flags always win:

```
socks = 127.0.0.1:9150
circuits = 16
retries = 6
timeout = 180
stall-timeout = 90
chunk-size-mb = 32
max-size-gb = 200
user-agent = "Mozilla/5.0 (Windows NT 10.0; rv:140.0) Gecko/20100101 Firefox/140.0"
onion-only = true
```

Headers, cookies and output paths are deliberately not configurable from the
file. On Unix a config file that other users can write is refused.

## Security design

**Network**
- Before anything else, the SOCKS port must prove it is Tor: a plain HTTP
  request to a Tor SOCKS port gets "Tor is not an HTTP Proxy" back. This is a
  local check; no traffic leaves the machine.
- Onion addresses are checked against the v3 format and its built-in
  SHA3 checksum, so typos and dead v2 addresses fail before any request.
- Plain `http://` to a normal website is refused, because the exit relay can
  read and alter it, unless `--sha256` proves the result or
  `--allow-insecure-http` is given. `--onion-only` refuses normal websites
  altogether, so no exit relay is ever involved.
- `Proxy` is nil, so `HTTP_PROXY` and similar environment variables can never
  route traffic around Tor.
- Hostnames go to Tor unresolved (SOCKS5 ATYP domain). There are no local DNS
  lookups for targets, and the SOCKS address itself must be an IP literal or
  `localhost`.
- Only username/password SOCKS auth is offered. A proxy that won't do it is
  rejected, because "no auth" would silently break circuit isolation.
- Identities come from `crypto/rand` (128 bits each for user and password).
- Redirects are refused by default. With `--follow-redirects`, only same-host
  redirects are followed and https never downgrades to http.
- HTTP/1.1 only, no transparent decompression, 64 KiB response-header cap,
  timeouts on connect, SOCKS handshake, TLS, headers and idle transfers.

**Untrusted server responses**
- `Content-Range` is parsed strictly (fuzz-tested). It must match the exact
  range requested and the size first reported.
- A body longer than requested is detected, and that unit's data is discarded.
  Bytes are never written outside the requested range.
- If the file changes mid-download (ETag via `If-Range`, size, or a 200 where
  206 was expected), the download stops instead of splicing two versions.
- The size cap is enforced both on the announced size and while streaming
  bodies of unknown length.
- Server-supplied text (such as `Location`) is only printed quoted, so it
  cannot inject terminal escape sequences.

**Local files**
- Data goes to `<name>.gonion-part` and is only renamed to `<name>` after the
  size check and the optional SHA-256 check (constant-time compare).
- Existing outputs are never replaced without `--force`. Symlinks, devices and
  directories are refused wherever Gonion writes.
- Names derived from URLs are sanitised: separators, `..`, control and
  bidi-override characters, leading dots and dashes, and Windows device names
  (`CON`, `NUL`, `COM1`, ...) are all neutralised, with a 200-byte limit.
- The resume file stores no plaintext URL or ETag, only SHA-256
  fingerprints. It is written atomically and owner-only (0600), and is
  validated strictly on load. Finished units are re-hashed before being
  trusted.

**Supply chain**
- `go.mod` has no `require` lines. The binary is built with `-trimpath` and
  carries no build paths.

## Limitations

- The User-Agent matches Tor Browser, but Go's TLS fingerprint and header
  order do not. A server can tell this is not Tor Browser.
- Anyone holding a resume file can check whether it matches a URL they guess.
  Use `--no-resume` if that matters.
- Servers without range support get a single circuit and no resume.
- Upload is not implemented yet.

## Testing

```
go vet ./...
go test ./...
go test -race ./...                       # needs cgo (gcc)
go test ./internal/httprange -fuzz FuzzParse -fuzztime 60s
```

The end-to-end tests run a real HTTP server behind an in-process fake SOCKS5
proxy. They include hostile servers that send over-long bodies, wrong ranges,
ignore ranges, change size, redirect off-host, or stall.
