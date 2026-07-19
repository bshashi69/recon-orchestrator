# Architecture

This document describes how `recon.sh` is structured and why. It's the reference for understanding the control flow, the execution wrapper, the validation layer, and the file layout.

> **Scope reminder:** this tool is for authorized testing only. The architecture below assumes sanctioned use; the WAF handling is for avoiding false-positive blocking during legitimate testing, not for evading detection.

---

## 1. High-level pipeline

Every target flows through the same ordered stages. Modes gate *which* stages run; the target type (domain / IP / URL) selects *which path* through the active stages.

```
┌─────────────────────────────────────────────────────────────────┐
│  PER-RUN SETUP (once)                                             │
│  arg parse → authorization gate → wordlist validation → load keys │
└───────────────────────────────┬───────────────────────────────────┘
                                │  (loop over targets)
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│  PER-TARGET                                                       │
│                                                                   │
│  classify → reachability → WAF detect (sets profile)              │
│      │                                                            │
│      ▼   mode gate                                                │
│   ┌──────────────┬──────────────┬──────────────┐                  │
│   │  passive     │  active      │  combined    │                  │
│   │  (OSINT only)│  (scan only) │  (both)      │                  │
│   └──────┬───────┴──────┬───────┴──────┬───────┘                  │
│          ▼              ▼              ▼                          │
│     target-type router (domain / ip / url)                        │
│          │                                                        │
│          ├── domain → [subdomain enum] → port scan → web recon    │
│          ├── ip     → port scan → web recon (on any HTTP port)    │
│          └── url    → port-specific check → web recon OR net enum │
│                                  │                                │
│                                  ▼                                │
│            aggregate → REPORT.md + results.json                   │
└───────────────────────────────────────────────────────────────────┘
```

### Stage responsibilities

| Stage | Responsibility |
|---|---|
| **Authorization gate** | Hard stop unless the operator confirms authorization (or `-y`). With a `--scope` file, targets are validated against it. |
| **Wordlist validation** | Confirms content wordlists exist; if missing, warns loudly and marks the run as reduced-coverage rather than silently scanning shallow. |
| **Classify** | Parses the target into domain / ip / url, extracting scheme/host/port. |
| **Reachability** | ICMP fast-path, then HTTP/TCP fallback. A filtered ping never marks a host dead. |
| **WAF detect** | `wafw00f` + nmap WAF NSE. Sets the global request profile (rate, threads, concurrency). |
| **Subdomain enum** | Domains only, prompted. Multi-tool, wildcard-filtered, httpx-confirmed. |
| **Port scan** | Two-phase, full range: a fast 1–65535 sweep (naabu → masscan → nmap fallback chain) finds open ports, then targeted `nmap -sV -sC` runs only on those. Each HTTP-flavored port is then triaged into a full-recon or light-recon queue (see §6). |
| **Port-specific** | URL targets: confirms web-vs-network on that port, routes accordingly. |
| **Web recon** | Per queued URL: tech-ID, content discovery, params, crawl, JS analysis, nuclei, screenshot — full battery for content-serving apps, fingerprint+nuclei only for management/API services (WinRM, WSDAPI, etc). |
| **Aggregate** | Builds the Markdown report (manifest + root-cause + findings) and `results.json`. |

---

## 2. The `run_tool` wrapper — the heart of the design

Every external tool is invoked through **one function** in `lib/core.sh`. Nothing calls a tool directly. This is what makes the pipeline diagnosable.

```
run_tool <label> <binary> <output_file> -- <command...>
```

What it does, in order:

1. **Gate** — calls `need()`, which checks if the binary is present and, if not, offers to install it (or auto-installs with `-y`). If unavailable, records *why* (`not-installed` / `declined` / `no-recipe`) and returns.
2. **Timeout** — wraps the command in `timeout` (default 900s, overridable per call with a `TT=` prefix or globally with `--timeout`). A killed tool is recorded as `timeout` (exit 124), never left hanging.
3. **Capture** — stdout → the output file; **stderr → a `.err` sidecar** next to it. Nothing is sent to `/dev/null`.
4. **Classify outcome** — into one of:
   - `ok` — clean exit, non-empty output
   - `ok:empty` — clean exit, empty output (a *genuine* "nothing found")
   - `timeout` — exceeded its budget
   - `failed:rcN` — nonzero exit code N
5. **Diagnose** — passes the status + stderr to the diagnosis engine, which derives a plain-English cause.
6. **Record** — writes status, duration, detail, and output path into four global associative arrays that the report and `results.json` read from.

### Why this matters

```
Traditional script:   tool 2>/dev/null  →  empty file  →  "0 findings" in report
                       (broken run and clean run look identical)

This wrapper:          tool → timeout + .err capture → status + root cause
                       (you always know: did it run? did it fail? why?)
```

---

## 3. Diagnosability — the root-cause engine

`diagnose_status()` in `lib/core.sh` turns a status + captured stderr into a human-readable cause. For clean statuses it explains the meaning; for `failed:rcN` it mines stderr for known patterns:

| stderr signature | Diagnosed cause |
|---|---|
| `no such file` / `could not open ... wordlist` | input/wordlist path missing — reduced or zero coverage |
| `connection refused` | target host/port is closed or down |
| `could not resolve` / `no such host` | DNS resolution failed |
| `timeout` / `i/o timeout` | network timeout reaching target |
| `401` / `403 forbidden` / `invalid api key` | auth error — likely bad/missing API key |
| `429` / `too many requests` / `rate limit` | rate-limited — lower rate or add delay |
| `x509` / `certificate` / `tls` | TLS/certificate problem |
| `permission denied` / `requires root` | needs elevated privileges (e.g. masscan) |
| `traceback` / `panic` / `exception` | tool crashed internally — see `.err` |
| *(unmatched)* | first stderr line, verbatim |

This feeds two report sections:

- **§1 Execution manifest** — a table of *every* tool with status, runtime, and notes.
- **§2 Root-cause analysis** — *only* the failures and gaps, each with its cause and the first stderr line.

So an incomplete run is self-explaining: open the report, read §2, and you know exactly which tools didn't finish and what to fix (raise `--timeout`, install a tool, add an API key, fix a wordlist path).

---

## 4. Validation layer — why the findings are trustworthy

`lib/validate.sh` exists to keep false positives out of the report. Each mechanism targets a specific, well-known source of recon noise.

### Wildcard DNS filtering
Before subdomain enumeration, a random non-existent subdomain is resolved. If it returns IPs, the domain has wildcard DNS — so enumerated subdomains that resolve *only* to that wildcard IP set are dropped. Without this, wildcard domains produce thousands of phantom "subdomains."

### Soft-404 calibration
Before content discovery, a guaranteed-nonexistent path is requested per host. If the server returns `200` for nonsense (a soft-404), content tools are told to filter by **response size** rather than trusting status codes. Without this, every path looks like it exists.

### httpx live-confirmation
Every discovered subdomain and every discovered content path is re-probed with httpx. The report's "confirmed" lists contain only things that actually responded with a real HTTP status. Discovery output is a *candidate* list; the confirmed list is the *finding*.

### Secret classification
JS secrets from SecretFinder are split:
- **HIGH** — matches a known provider key format (AWS `AKIA…`, Google `AIza…`, Stripe `sk_live_…`, GitHub `ghp_…`, Slack `xox…`, JWTs, private-key blocks, and more).
- **LOW** — generic high-entropy strings, with UUIDs and ordinary code excluded.

Only HIGH is surfaced prominently (with a "verify manually" flag); LOW is noted as mostly-noise. This is the single biggest false-positive reducer, since raw regex secret-hunting flags hashes, UUIDs, and minified variables constantly.

---

## 5. Content discovery — differentiated, then ranked

The "multiple tools per category" design only adds value if the tools do *different* work. Running four directory brute-forcers on the **same** wordlist just produces the same findings four times at 4× the traffic. So each tool gets a distinct wordlist/technique:

| Tool | Wordlist / technique |
|---|---|
| ffuf | `raft-large-directories` — broad |
| feroxbuster | `directory-list-2.3-medium` — recursive spidering, files+dirs |
| gobuster | `common.txt` + extension permutations |
| dirsearch | its own curated list — different angle |

Then results are **merged and ranked by confidence**:

```
confidence = (number of tools that found the path)
           + (httpx confirms it live ? 2 : 0)
```

A path found by 3 tools and confirmed live floats to the top; a single-tool, unconfirmed hit sinks. The report shows the ranked list, and a clean "confirmed-live" list is passed downstream. This converts redundancy into a **confidence signal** instead of wasted traffic.

---

## 6. Service-type triage — full vs light recon

Running the full content-discovery battery (four wordlists, arjun, katana, JS analysis — the works) against every HTTP-flavored port found in the full-range sweep would waste enormous time on ports that have no content tree at all: WinRM, WSDAPI, JMX-over-HTTP, and similar management/API protocols ride on HTTP but serve no directories to discover.

`classify_and_queue_port()` (in `lib/validate.sh`) decides per port, after the targeted `nmap -sV -sC` pass:

1. **Keyword shortcut** — if nmap's service banner literally contains `wsdapi`, `winrm`, `jmx`, `rmi`, etc., the port goes straight to the light queue. No network call needed.
2. **Live-probe fallback** — otherwise, a single quick request checks for a real `<title>` and a body over ~200 bytes. Real content-serving apps almost always have both; bare management endpoints typically have neither. This fallback matters because real-world service banners don't always say what they are (`Microsoft HTTPAPI httpd 2.0` is WinRM's actual nmap banner — it doesn't say "winrm" anywhere) — so the keyword check is a fast path, not the only path.

Every HTTP-flavored port lands in exactly one of two queues:

| Queue | Recon performed |
|---|---|
| **Full** (`LIVE_WEB_URLS`) | whatweb, httpx, all four content-discovery tools + ranking, arjun, katana, JS analysis (linkfinder/secretfinder), nuclei, nikto, screenshot |
| **Light** (`LIGHT_WEB_URLS`) | whatweb, httpx, nuclei only |

Both queues run through the same concurrency-capped semaphore (§7), just dispatched to different per-host functions (`web_recon_one` vs `web_recon_light_one`).

This is a heuristic, not a guarantee — a JavaScript single-page app that serves a near-empty initial HTML shell could in principle trip the same "tiny body, no title" signal. The port-scan summary line (`Web recon queue: N full + M light`) is printed precisely so an operator can sanity-check the split before a long run commits to it.

---

## 7. Parallelism model

```
Targets:        processed sequentially (one report per target)
Within target:  stages run in order (dependencies matter)
Web recon:      hosts processed IN PARALLEL via a capped semaphore
Within a host:  tools run SEQUENTIALLY (avoid self-DoS on one host)
```

The semaphore (a FIFO-based token pool in `lib/validate.sh`) caps concurrent hosts:
- **3** when a WAF is present (gentler)
- **10** when no WAF (faster)
- override with `-c / --concurrency`

This parallelizes the slow part (many hosts) without hammering any single host with simultaneous tools.

### Adaptive WAF throttle
Per host, before heavy scanning, six sample requests are sent. If 3+ return `403`/`429`, the rate and thread count are halved for the rest of the run and the report records that throttling kicked in. This prevents a silently-blocked scan from masquerading as a clean negative.

### Cross-subshell manifest persistence
Parallelism via `sem_run` works by backgrounding each host's recon (`{ web_recon_one "$url"; } &`). Bash forks a subshell for any backgrounded command, and a subshell gets its own private copy of every variable — including the associative arrays (`MANIFEST`, `MANIFEST_DETAIL`, etc.) that `run_tool` writes to. Anything a subshell writes to those arrays is **discarded the instant the subshell exits**; the parent process never sees it.

This means every tool call made *inside* parallel web recon would otherwise vanish from the report — only tools running before the semaphore kicks in (WAF detection, port scanning, subdomain enumeration) would show up, regardless of how much work actually happened.

The fix: `run_tool` persists every result to a small file under `$RUN/.manifest_records/` (one file per call, written with `mktemp` so concurrent writes never collide), in addition to its in-memory write. Once all parallel work for a target finishes, `load_manifest_records()` reads every file back and re-hydrates the in-memory arrays before the report is generated. This is the standard pattern for getting data out of background jobs in bash — disk survives the subshell boundary; memory doesn't.

---

## 8. File layout of a run

```
recon_<timestamp>/
└── <host>_<time>/
    ├── REPORT.md              # manifest + root-cause + findings
    ├── results.json           # machine-readable summary
    ├── .manifest_records/     # one tiny file per tool call (see §6) — survives subshells
    ├── waf/
    │   ├── wafw00f.txt
    │   └── nmap_waf.txt
    ├── passive/
    │   ├── crtsh.txt
    │   ├── waybackurls.txt  gau.txt
    │   ├── shodan.txt  censys.txt        # if keys present
    │   └── google_dorks.md               # generated URLs (manual review)
    ├── subdomains/
    │   ├── subfinder.txt  assetfinder.txt  findomain.txt  amass.txt
    │   ├── wildcard_ips.txt
    │   ├── all_raw.txt  all_filtered.txt
    │   └── subdomains_confirmed.txt       # the actual finding
    ├── network/
    │   ├── naabu.txt                      # phase 1: fast full-range (1-65535) sweep
    │   ├── masscan.txt / nmap_full.txt    # phase 1 fallbacks if naabu unavailable
    │   ├── nmap_top.txt                   # phase 2: -sV -sC on discovered ports only
    │   └── port_<N>_deep.txt              # url-target non-web deep enum
    └── web/
        └── <host_port>/
            ├── whatweb.txt  httpx.txt
            ├── content/                   # full-recon hosts only (see §6 triage)
            │   ├── ffuf.json  feroxbuster.txt  gobuster.txt  dirsearch.txt
            │   ├── soft404_calibration.txt
            │   ├── content_ranked.txt      # ranked by confidence
            │   └── content_confirmed.txt   # confirmed-live only
            ├── arjun.txt                   # full-recon hosts only
            ├── katana.txt / hakrawler.txt  # full-recon hosts only
            ├── js/                         # full-recon hosts only
            │   ├── js_files.txt
            │   ├── linkfinder.txt
            │   ├── secrets_high.txt        # surfaced in report
            │   └── secrets_low.txt         # noted as noise
            ├── nuclei.txt  nikto.txt
            └── .done                       # resume checkpoint
```

Every tool's raw output and `.err` sidecar are retained, so anything summarized in the report can be traced back to source.

---

## 9. Module map

| File | Contains |
|---|---|
| `recon.sh` | Arg parsing, setup, target loop, stage orchestration, reporting. |
| `lib/core.sh` | `run_tool`, `need`/`ensure_tool`, tool registry, `diagnose_status`, manifest arrays, logging. |
| `lib/validate.sh` | Concurrency semaphore, wildcard DNS, soft-404, httpx confirmation, secret classification. |
| `lib/content_discovery.sh` | Differentiated content discovery and confidence ranking. |

The separation keeps the orchestrator readable and the reusable primitives (especially `run_tool` and the validators) independently testable.
