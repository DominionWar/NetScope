<p align="center"><img src="assets/banner.svg" alt="NetScope" width="100%"></p>

[![CI](https://github.com/DominionWar/NetScope/actions/workflows/ci.yml/badge.svg)](https://github.com/DominionWar/NetScope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-4d7c0f)](LICENSE)

**NetScope** shows the state of this computer's network connection, measures latency, loss and jitter to hosts you choose, checks DNS, and writes health reports that are safe to share.

## Overview

Most connection problems are answered by a few facts: is there an adapter with an address, a default route, a name server that answers, and
how steady is the path? NetScope collects them in one program.

It is quiet by default. `status`, `connections`, `watch` and `report` only read what the operating system already knows and send nothing.
Requests are sent only when you name a host, at most five per second.

## Features

- **Status**: adapters, counters, default gateways, DNS servers and TCP connections, for IPv4 and IPv6.
- **Round trips** with ICMP or TCP: loss, minimum, median, 95th percentile, maximum and jitter. No administrator rights on Windows.
- **DNS**: one question to one or more servers, with time, TTL and status, and a repeat over TCP when the answer is cut off.
- **Live view** in the terminal with traffic and round-trip history.
- **Health report** as text, JSON or a single HTML page, without addresses and names unless you ask for them.
- **Exit codes** for scripts and scheduled checks.

## Architecture

```mermaid
flowchart LR
  OS[Operating system tables] --> S[system<br>snapshot, passive]
  N[Named hosts] --> P[probe<br>ICMP, TCP, statistics]
  D[Name servers] --> Q[dnsdiag<br>one question]
  S --> H[health<br>findings, redaction]
  P --> H
  Q --> H
  H --> R[text, JSON, HTML]
  S --> U[ui<br>live view]
  P --> U
```

`system` reads Windows through its IP Helper functions and Linux through `/proc`. Everything that sends packets is in `probe` and `dnsdiag`.

## Installation

Go 1.27 or later:

```
go install github.com/DominionWar/NetScope/cmd/netscope@latest
```

## Quick start

```
netscope status
netscope watch
netscope watch example.com
```

`netscope watch --demo` shows invented data.

## CLI commands

| Command | Sends | Purpose |
| --- | --- | --- |
| `netscope status` | nothing | Adapters, gateways, DNS servers and findings |
| `netscope connections` | nothing | TCP connections by state; `--list` for each one |
| `netscope watch [HOST...]` | only to named hosts | Live view |
| `netscope ping HOST...` | ICMP or TCP | Latency, loss and jitter |
| `netscope dns NAME` | one DNS question | Answer, time and TTL |
| `netscope report` | nothing by default | Health report; `--gateway`, `--target`, `--lookup` add tests |

A host is a name or an address. `HOST:PORT` measures a TCP connection instead of ICMP.

Exit codes: `0` healthy, `1` a warning or problem was found, `2` an error.

## Usage examples

Compare the path to your router with the path to your server:

```
netscope ping --count 30 192.0.2.1 example.com example.com:443
```

Compare two name servers:

```
netscope dns example.com --type AAAA --server 192.0.2.53,2001:db8::53
```

Write a report for a support request. It contains no address, host name or adapter name:

```
netscope report --gateway --lookup example.com --format html --out report.html
```

Fail a script when more than 5% of the requests are lost:

```
netscope ping example.com --count 100 --interval 500ms --max-loss 0.05 --json
```

## Configuration

There is no configuration file. Options of the active commands:

| Option | Default | Range |
| --- | --- | --- |
| `--count` | 10 (`watch`: no limit) | up to 3600 |
| `--interval` | 1s | at least 200ms |
| `--timeout` | 2s | 10ms to 30s |
| `-4`, `-6` | whichever the name gives first | |

A run accepts at most eight targets.

## Screenshots

The live view with invented sample data. The round trips are real and go to the computer itself.

![Live view](assets/watch.png)

The HTML report, also with sample data:

![Health report](assets/report.png)

## Benchmarks

Measured on a Windows 11 desktop computer:

| Measurement | Result |
| --- | ---: |
| Reading the complete network state (`go test -bench Read ./internal/system`) | 16 ms |
| Median round trip to `127.0.0.1` and `::1`, 20 requests each | 0.2 ms |

The second row is the smallest time that NetScope can tell apart from its own overhead.

## Testing

```
go vet ./...
staticcheck ./...
govulncheck ./...
go test ./...
```

Tests parse recorded system tables, run TCP and DNS servers on the loopback address (including forged, late and cut-off answers), check the
statistics against values worked out by hand, and check that no report format reveals addresses or names. No test contacts another computer.

## Security considerations

- Measure only hosts you own or are allowed to test. NetScope refuses address ranges, multicast and broadcast, and has no scanning, flooding or
  capture function.
- It never reads the content of traffic, and it sends no usage data.
- Reports leave out addresses and names by default. `--addresses` includes them; `connections --list` always shows them.
- Hardware addresses are never printed.
- Report files must be new: an existing file is not replaced.

## Limitations

- On macOS, adapters, ICMP, TCP and DNS tests are implemented; gateways, counters and connections are reported as not
  available.
- The macOS and Linux versions are compiled and tested in continuous integration only; the program was used in practice on Windows.
- Linux allows ICMP without root only if the `net.ipv4.ping_group_range` setting includes your group. TCP measurements always work.
- Many hosts limit or ignore ICMP. Loss at such a host is not loss on the path.
- Counters start when the adapter or computer starts, so old errors remain visible.

## Roadmap

- Gateways and counters on macOS.
- Saved histories, to compare today with last week.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
