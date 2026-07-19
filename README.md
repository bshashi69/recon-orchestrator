# recon.sh — WAF-aware Reconnaissance Orchestrator

A structured, validation-first reconnaissance orchestrator for **authorized** security testing on Kali Linux. It chains best-of-breed recon tools into one pipeline, detects and adapts to WAFs, validates every finding before reporting, and — critically — makes failures easy to diagnose so you can always tell *"nothing found"* from *"the tool didn't actually run."*

> ## ⚠️ Authorized use only
> This tool is for testing systems **you own** or have **explicit written permission** to test (a signed engagement, an in-scope bug-bounty program, or your own lab). Unauthorized scanning of third-party systems is illegal in most jurisdictions. WAF handling here is **detection + request throttling/UA rotation to avoid false-positive blocking** during sanctioned testing — there is **no exploitation and no evasion tooling**. You are solely responsible for how you use this. See [DISCLAIMER.md](DISCLAIMER.md).

---

## Why this exists

Most recon scripts chain tools and dump output. The problem: when a tool silently fails, times out, or hits a bad wordlist path, the report looks identical to a clean run that genuinely found nothing. For recon — where you make decisions based on the *absence* of findings — that invisible failure is dangerous.

This orchestrator is built around one principle: **a finding's absence must be trustworthy.** Every tool runs through a single wrapper that enforces a timeout, captures stderr, records a status, and — on failure — produces a plain-English root cause. Every finding is re-confirmed live before it reaches the report.

## Key features

- **Three modes** — `passive` (OSINT only), `active` (scanning/brute-force only), `combined` (both).
- **Smart target routing** — handles a domain, a bare IP, or a `http://host:port/` URL, and runs the appropriate recon path for each.
- **Reachability that doesn't lie** — ICMP is a hint, not a gate; falls back to HTTP/TCP probes so a filtered ping never marks a live host dead.
- **Full-range port discovery** — a two-phase scan (fast 1–65535 sweep, then targeted service detection only on what's actually open) rather than a top-1000 shortcut.
- **Service-type triage** — every HTTP-flavored port is auto-classified as a real content-serving app (full recon battery) or a management/API protocol like WinRM/WSDAPI (lightweight fingerprint pass only) — so directory brute-forcing doesn't get wasted on endpoints that have no directory tree.
- **WAF-aware + adaptive** — detects a WAF up front and throttles; if blocking is observed *mid-scan*, it throttles further automatically and records that it did.
- **Differentiated content discovery** — four content tools each run a *different* wordlist, then results are merged and **ranked by confidence** (how many tools agree + whether httpx confirms it live).
- **Validation layer** — wildcard-DNS filtering, soft-404 calibration, httpx live-confirmation, and secret classification (high-confidence provider keys vs generic entropy noise).
- **Diagnosable by design** — per-run execution manifest + a root-cause section that explains every failure and gap in plain English, reliably captured even across the parallel/background execution used for multi-host web recon.
- **Machine-readable output** — `results.json` alongside the Markdown report, for diffing runs or feeding other tooling.
- **Multi-target + scope enforcement** — feed a target list and an in-scope allowlist; out-of-scope hosts are skipped.
- **Resumable** — completed hosts are checkpointed; re-runs skip them unless `--force`.

## Documentation

| Document | What's in it |
|---|---|
| **[docs/SETUP-KALI.md](docs/SETUP-KALI.md)** | Step-by-step Kali install: dependencies, Go tools, wordlists, API keys, PATH, troubleshooting. |
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | Full architecture: control flow, the `run_tool` wrapper, validation layer, parallelism model, file layout. |
| **[docs/USAGE.md](docs/USAGE.md)** | Every flag, all modes, target-type behaviors, reading the report, common recipes. |

## Quick start

```bash
# 1. Clone
git clone https://github.com/<you>/recon-orchestrator.git
cd recon-orchestrator
chmod +x recon.sh

# 2. Install dependencies (see docs/SETUP-KALI.md for the full list)
sudo apt-get update && sudo apt-get install -y \
  nmap seclists feroxbuster gobuster dirsearch whatweb nikto jq masscan amass findomain
# Go-based tools (subfinder, httpx, naabu, katana, ffuf, gau, etc.) — see setup guide

# 3. Add API keys (optional, for Shodan/Censys)
mkdir -p ~/.config/recon
cp keys.env.example ~/.config/recon/keys.env
$EDITOR ~/.config/recon/keys.env

# 4. Audit what you have installed
./recon.sh --check

# 5. Run — start passive against a target you're authorized to test
./recon.sh -t example.com --mode passive
```

## Repository layout

```
.
├── recon.sh                  # Orchestrator entry point
├── lib/
│   ├── core.sh               # run_tool wrapper, manifest, install gate, diagnosis engine
│   ├── validate.sh           # wildcard DNS, soft-404, httpx confirm, secret classifier, semaphore
│   └── content_discovery.sh  # differentiated multi-tool content discovery + ranking
├── docs/
│   ├── SETUP-KALI.md
│   ├── ARCHITECTURE.md
│   └── USAGE.md
├── keys.env.example          # → copy to ~/.config/recon/keys.env
├── scope.txt.example         # → optional in-scope allowlist
├── README.md
├── LICENSE
├── DISCLAIMER.md
└── .gitignore
```

## A note on output you can trust

The report's execution manifest uses an explicit status vocabulary so gaps are never silent:

| Status | Meaning |
|---|---|
| `ok` | ran, produced findings |
| `ok:empty` | ran cleanly, genuinely nothing found — a *trustworthy* negative |
| `skipped:not-installed` / `:declined` / `:no-recipe` / `:no-key` | did not run, with the reason |
| `timeout` | exceeded its time budget |
| `failed:rcN` | nonzero exit (root cause explained in the report) |

If a run is incomplete, the report tells you exactly which tools didn't finish and why — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#diagnosability) for how this works.

## License

Released under the MIT License — see [LICENSE](LICENSE). Use of this software for unauthorized access to computer systems is prohibited and is not endorsed by the authors; see [DISCLAIMER.md](DISCLAIMER.md).
