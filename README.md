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

Units are not a regular grid: each one's size is drawn at random between half
and one and a half times the target size, they are fetched in random order,
and each circuit starts at a random moment within the first few seconds. The
plan is saved in the resume file, so a resumed download keeps its units.

## Privacy: many circuits or stealth

Parallel circuits are what make Gonion fast, and also what makes it stand
out. Every circuit leaves Tor through a different exit relay, but they all
fetch pieces of the same file at the same moment. The server cannot see who
you are, but it can see that these exits belong together: one client is
using many circuits at once, which Tor Browser never does. The randomised
units, order and start times above hide the mechanical pattern; they cannot
hide the grouping.

`--stealth` trades speed for a quieter footprint:

| | default | `--stealth` |
|---|---|---|
| circuits | 8 (up to 128) | 2 (up to 4) |
| unit size | ~4 units per circuit, 1–256 MiB | ~2 units per circuit, 8 MiB–1 GiB |
| circuit start | random, within 3 s | random, within 20 s |
| between units | none | random 5–30 s pause |
| order and sizes | randomised | randomised |
| speed | several circuits' worth | one or two circuits' worth |

`-n 1 --stealth` uses a single circuit and the fewest requests. It is the
closest Gonion gets to one person downloading one file. Even then each
request is a byte range, which a browser sends when resuming a download, not
when starting one.

## What the server sees

Requests carry the headers Tor Browser sends when you open a link to a file:
its User-Agent, `Accept`, `Accept-Language: en-US,en;q=0.5`,
`Accept-Encoding`, `Upgrade-Insecure-Requests`, and for HTTPS and onion
services `Sec-Fetch-*`, plus `Priority`.

- **Plain `http://` (most onion services).** Gonion writes the request itself,
  in Firefox's header order. net/http would sort the headers alphabetically.
  With no TLS involved, these request lines are the whole fingerprint.
- **`https://`.** HTTP/2 is used when the server offers it, as in Firefox.
  The TLS handshake and HTTP/2 framing are Go's own, so a server that
  fingerprints those (JA3/JA4, HTTP/2 settings, pseudo-header order) can tell
  Gonion from Tor Browser. Matching them needs a third-party TLS library such
  as uTLS, and Gonion uses none.
- **Compression.** Like Firefox, Gonion accepts compressed responses. If a
  server does compress the file, Gonion notices on the first request and
  asks again for it uncompressed. Ranges of a compressed stream are not
  ranges of the file.
- **Size probe.** The size is learned from an open-ended `Range: bytes=0-`
  request, the form browsers use for audio and video, and the transfer is
  cut after a few KiB.

## Censored networks: bridges

Where Tor itself is blocked, the Tor that Gonion starts can connect through
bridges and pluggable transports. It uses the transport program that Tor
Browser and the Tor Expert Bundle ship next to tor (`lyrebird`, which speaks
obfs4, snowflake, meek and webtunnel).

```
gonion download --builtin-bridges snowflake https://example.com/file.iso
gonion download --builtin-bridges obfs4 http://<address>.onion/file.zip
gonion download --bridge "obfs4 192.0.2.1:443 <FINGERPRINT> cert=... iat-mode=0" <URL>
gonion download --bridges-file my-bridges.txt <URL>
```

- `--builtin-bridges` reads the bridges built into Tor Browser from its
  `pt_config.json` (sets such as `obfs4`, `snowflake`, `meek`). Unlisted
  bridges from https://bridges.torproject.org (or the Tor Project's
  Telegram bot and email address) are harder to block; pass them with
  `--bridge` or `--bridges-file`.
- The transport program is found in `pluggable_transports/` or
  `PluggableTransports/` next to tor, then on `PATH` (`lyrebird`,
  `obfs4proxy`, `snowflake-client`). `--pt-path` names one explicitly.
- With bridges Gonion always starts its own Tor, because a Tor that is
  already running would ignore them. When several Tor installs are found it
  takes the newest one whose folder has the transport programs. Bridge lines
  are checked (IP:port address, fingerprint, `key=value` arguments,
  printable ASCII only) and written into Gonion's own private torrc. They
  are not put on the command line, where other local users could see them.
- Connecting through a transport can be slow (snowflake especially), so the
  start-up limit is raised to 10 minutes.

## Requirements

- Go 1.27+ to build
- Tor 0.4.8 or newer installed. You don't have to start it yourself; see
  below.

## Finding and starting Tor

Gonion picks Tor in this order:

1. `--socks ADDR` if you gave it (checked to really be Tor).
2. A Tor that is already running on 127.0.0.1:9050 (Tor service), then
   127.0.0.1:9150 (Tor Browser). Each port must answer like Tor does, so an
   unrelated program on that port is never used. This step is skipped when
   bridges are given, because a running Tor would not use them.
3. Otherwise Gonion starts its own Tor, and stops it when it exits:
   - It collects every `tor` / `tor.exe` it can find: the Tor it used last
     time, every `tor` on `PATH`, the usual install folders (Tor Browser, Tor
     Expert Bundle, Homebrew, MacPorts, `/usr/sbin`, Snap...), and a search
     of the local disks. The search covers your home folder, Program Files
     and every other fixed drive on Windows (network and USB drives are
     left out), or your home, `/opt`, `/usr/local` and `/Applications` on
     Unix. It goes 8 folders deep, skips caches and package folders
     (`node_modules`, `.git`, `site-packages`, `Temp`...), never follows
     links, and gives up after 20 seconds. It normally takes a few seconds,
     and runs every time, so a Tor installed or updated since the last run
     is always considered. `--tor-path FILE` skips all this and uses only
     FILE.
   - It does not trust a file just because it is called `tor`, and it does
     not run every one it finds. Each binary's version is read from the
     file itself (Tor embeds its version string many times), and only the
     newest one is run, as `tor --version` with a clean environment (no
     `LD_PRELOAD`/`DYLD_*`). It must answer like Tor and report the same
     version that was read from the file; if not, it is dropped and the
     next one is tried. Anything older than 0.4.8 is dropped without ever
     being run. On Unix it also drops a binary that other users could
     replace (group/world-writable file or folder, or owned by someone
     other than you or root).
   - The newest version is used, every run. The Tor used last time is only
     one candidate among the others, so installing a newer Tor later is
     picked up automatically, with a note saying it switched. `-v` lists
     every Tor found and why the others were not used.
   - The chosen path is saved as `tor-last-used` in the settings file.
   - Tor runs with its own data folder (`%AppData%\gonion\tor` on Windows,
     `~/.config/gonion/tor` on Linux, `~/Library/Application
     Support/gonion/tor` on macOS), so later starts take seconds instead of
     downloading the whole directory again. Its SOCKS and control ports are
     picked by Tor on 127.0.0.1, the control port needs a cookie in that
     folder, and Tor is told to exit if Gonion dies.
   - Progress is shown while it connects:
     `connecting to Tor: 45% Asking for relay descriptors`.
   - If the Tor network says that version is obsolete or not recommended,
     Gonion warns you to update it (even with `-q`).

The quick search can miss a Tor buried deeper than 8 folders or inside a
skipped folder. For that, run once:

```
gonion --find-tor
```

It scans every local disk completely (every fixed drive on Windows, `/` on
Linux and macOS minus `/proc`, `/sys`, `/dev` and `/run`), with no depth
limit and only the recycle bin skipped. It shows a live count, can take
several minutes, and Ctrl+C stops it without saving anything. It accepts no
other options. The newest usable Tor it finds is checked exactly like above
and saved as `tor-found` in the settings file. Like `tor-last-used`, that
is only one more candidate on every run: a newer Tor found later
still wins.

`--no-tor-autostart` turns step 3 off. `--tor-path PATH` forces one binary
(it is still checked). With a Tor of your own, `IsolateSOCKSAuth` is on by
default; to be explicit: `SocksPort 9050 IsolateSOCKSAuth`.

## Build

```
go build -trimpath -ldflags="-s -w -buildid=" -o bin/gonion.exe ./cmd/gonion
```

## Usage

```
gonion download [flags] <URL>
gonion download [flags] --input-list urls.txt --output-dir downloads
```

Put values that contain spaces (headers, bridge lines) in double quotes. They
work in cmd, PowerShell and Unix shells alike; single quotes do not work in
cmd, which splits the value at every space.

| Flag | Meaning | Default |
|---|---|---|
| `-o, --output` | output file | name from URL |
| `--output-dir` | directory for downloads | current dir |
| `--input-list` | one URL per line, `#` comments, optional `name=` / `sha256=` (see below) | |
| `-n, --circuits` | parallel circuits (1–128) | 8 |
| `--stealth` | few circuits, large units, random pauses (see above) | off |
| `--chunk-size-mb` | average unit size (each varies ±50%) | auto (~4 units per circuit, 1–256 MiB) |
| `-r, --retries` | attempts per unit | 5 |
| `-t, --timeout` | connect + response-header timeout, seconds | 120 |
| `--stall-timeout` | abort a transfer idle this long, seconds | 60 |
| `--max-size-gb` | refuse anything larger | 100 |
| `--sha256` | expected hash of the whole file | |
| `--sha256-file` | checksum file (`SHA256SUMS` style) for a list, matched by file name | |
| `-H, --header` | extra header `"Name: value"` (repeatable) | |
| `--cookie` | cookie `"a=b"` (repeatable) | |
| `--user-agent` | override User-Agent | Tor Browser's |
| `--socks` | Tor SOCKS address (loopback IP or `localhost`) | 9050, then 9150, then start Tor |
| `--tor-path` | use this Tor binary when starting Tor | newest one found |
| `--no-tor-autostart` | never start Tor; fail if none is running | off |
| `--allow-remote-socks` | permit a non-loopback SOCKS address | off |
| `--follow-redirects` | follow **same-host** redirects only | off |
| `--onion-only` | refuse every non-`.onion` address | off |
| `--allow-insecure-http` | allow plain `http://` to normal websites | off (allowed anyway when a SHA-256 is given) |
| `--skip-tor-check` | don't check the SOCKS port is Tor (e.g. Arti) | off |
| `--verify-isolation` | confirm Tor + isolation via check.torproject.org | off |
| `--bridge` | bridge line (repeatable) | |
| `--bridges-file` | file of bridge lines, `#` comments | |
| `--builtin-bridges` | Tor Browser's built-in set: `obfs4`, `snowflake`, `meek` | |
| `--pt-path` | transport program for the bridges | `lyrebird` next to tor |
| `--no-resume` | no resume file; delete partial data on failure | off |
| `--force` | replace an existing output file | off |
| `--config` | defaults file | `~/.gonion.conf` if present |
| `-q` / `-v` | quiet / verbose | |

Ctrl+C is safe: re-run the same command to resume.

### Download lists

`--input-list FILE` downloads every URL in the file, one per line. Blank
lines and lines starting with `#` are skipped. After the URL a line may
carry two optional fields:

```text
# URL  [name=FILE]  [sha256=HEX]
http://<address>.onion/a.zip  name="Tool v2.zip"  sha256=<64 hex>
https://example.com/b.tar.gz  sha256=<64 hex>
http://<address>.onion/c.iso
```

- `name=` saves the file under that name in `--output-dir` (put names with
  spaces in double quotes; no folders allowed).
- `sha256=` checks that file; a mismatch fails it.
- Two lines that would write the same file are refused before anything
  starts.

For a project that publishes a `SHA256SUMS` file, pass it with
`--sha256-file SHA256SUMS`. Each download is matched to a line of that file
by its file name (GNU `HASH  NAME` and BSD `SHA256 (NAME) = HASH` forms are
read). A `sha256=` on a list line wins over the checksum file.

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
stealth = false
tor-path = "C:\path\to\tor.exe"
no-tor-autostart = false
bridges-file = "C:\path\to\bridges.txt"
builtin-bridges = snowflake
pt-path = "C:\path\to\lyrebird.exe"
```

With `stealth = true`, a `circuits` value from the file is ignored and
stealth's 2 circuits are used; `-n` on the command line still applies.

Gonion writes two keys itself: `tor-last-used`, the Tor it started last
time, and `tor-found`, the result of `gonion --find-tor`. They are hints for
the next search, not settings; to force a binary use `tor-path`. Your comments and other lines are kept when it is updated.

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
  read and alter it, unless a SHA-256 (`--sha256`, `sha256=` on a list line
  or `--sha256-file`) proves the result or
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
- No transparent decompression, and a response with a content coding is
  never written to the file. 64 KiB response-header cap. Timeouts on
  connect, SOCKS handshake, TLS, headers and idle transfers.
- The plain-HTTP request writer sends GET only, refuses control characters
  in every header name and value (no header injection), and reuses a
  connection only after a response body was read exactly to its end.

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

- Over HTTPS, Go's TLS and HTTP/2 fingerprints differ from Tor Browser's,
  so a server that checks them can tell (see "What the server sees").
- Many parallel circuits fetching one file are linkable to each other by the
  server; `--stealth` reduces this but does not remove it.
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
