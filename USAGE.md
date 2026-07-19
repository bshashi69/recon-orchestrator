# Usage Guide

Complete reference for running `recon.sh` and interpreting its output.

> **Authorized use only.** Every example below assumes the target is something you own or are explicitly permitted to test.

---

## Command-line reference

```
./recon.sh -t <target> [options]
./recon.sh -iL <file> [options]
./recon.sh --check
```

| Flag | Argument | Description |
|---|---|---|
| `-t, --target` | target | Single target: domain, IP, or `http://host:port/` URL |
| `-iL, --list` | file | File of targets, one per line (`#` comments allowed) |
| `--scope` | file | In-scope allowlist; targets not matching are skipped |
| `--mode` | `passive`\|`active`\|`combined` | What runs (default: `combined`) |
| `-o, --output` | dir | Output directory (default: `./recon_<timestamp>`) |
| `-c, --concurrency` | N | Parallel hosts in web recon (default: auto — 3 with WAF, 10 without) |
| `-T, --threads` | N | Thread count for brute-force tools (default: 40, lowered under WAF) |
| `--timeout` | seconds | Per-tool timeout (default: 900) |
| `-y, --yes` | — | Auto-confirm authorization + tool installs (non-interactive) |
| `--force` | — | Ignore resume checkpoints; re-run completed hosts |
| `--check` | — | Preflight: list installed/missing tools and wordlists, then exit |
| `-v, --verbose` | — | Verbose/debug logging |
| `-h, --help` | — | Show help |

---

## The three modes

### `--mode passive`
OSINT only. No active traffic to the target beyond DNS/whois-level lookups.
- crt.sh certificate transparency
- waybackurls, gau (archived URLs)
- Shodan, Censys (if keys configured)
- Generated Google dork URLs (for manual review)

Use when: early-stage footprinting, or when you want zero active scanning noise.

### `--mode active`
Active scanning and brute-forcing only. No passive OSINT.
- Subdomain enumeration (domains)
- Port/service scanning
- Content discovery, parameter discovery, crawling
- JS analysis, nuclei, nikto

Use when: you've already done passive recon and want only the active phase.

### `--mode combined` (default)
Everything — passive first, then active. The normal full run.

---

## Target-type behaviors

The script auto-detects the target form and routes accordingly.

### Domain — `example.com`
1. Reachability (ping → HTTP/TCP fallback)
2. WAF detection
3. **Prompts:** enumerate subdomains? If yes → multi-tool enum → wildcard filter → httpx confirm
4. Port scan (nmap + naabu); HTTP ports queued for web recon
5. Web recon on every confirmed-live host

### Bare IP — `192.168.0.122`
1. Reachability
2. WAF detection
3. Full nmap service/version scan
4. Web recon on **any port** found running HTTP/HTTPS (including odd ports like 8080, 8443)

### URL with port — `http://192.168.0.122:8000/`
1. Reachability (HTTP-first for URLs)
2. WAF detection
3. **Port-specific check:** confirms whether that port is a web service or something else
   - Web → full web recon on that URL
   - Non-web → deep nmap service enumeration on that port instead

---

## Reading the report

Each target produces `<host>_<time>/REPORT.md` with these sections:

### Header
Target, type, mode, WAF status (and whether throttling kicked in mid-scan), duration, and a reduced-wordlist warning if applicable.

### §1 Execution manifest
A table of **every tool** that was attempted:

| Status | What it means | Action |
|---|---|---|
| `ok` | Ran, found data | — |
| `ok:empty` | Ran cleanly, found nothing | Trust the negative |
| `skipped:not-installed` | Tool absent | Install it if you want that coverage |
| `skipped:declined` | You said no to installing | — |
| `skipped:no-key` | API key missing | Add to `keys.env` |
| `timeout` | Hit its time budget | Raise `--timeout` if needed |
| `failed:rcN` | Errored | See §2 |

This is the section that tells you whether the run was complete.

### §2 Root-cause analysis
Lists **only** the failures and gaps, each with a plain-English cause and the first line of captured stderr. If everything ran clean, it says so. This is where you go when a category came back empty and you want to know if it's a true negative or a problem to fix.

### §3–6 Findings
- **Subdomains** — confirmed-live count (from raw, after wildcard filtering)
- **Network/ports** — open ports and services
- **Web findings** — per host: tech stack, ranked content paths (with confidence + confirmed-live status), JS endpoints, **HIGH-confidence secrets** (flagged for manual verification), nuclei results
- **OSINT** — Shodan/Censys data, archived URL counts, Google dork URLs

### results.json
A machine-readable companion: target metadata, the full tool manifest with statuses and timings. Useful for diffing two runs or feeding dashboards.

---

## Common recipes

**Audit your tooling before a first run:**
```bash
./recon.sh --check
```

**Low-noise footprinting of a domain:**
```bash
./recon.sh -t example.com --mode passive
```

**Full run, non-interactive (auto-confirm everything):**
```bash
./recon.sh -t example.com --mode combined -y
```

**A scope-controlled engagement across many hosts:**
```bash
# scope.txt lists in-scope domains/IPs
./recon.sh -iL targets.txt --scope scope.txt --mode combined -y
```

**A single web app on a non-standard port:**
```bash
./recon.sh -t http://10.10.10.50:8443/ --mode active
```

**Slower, gentler run (you expect heavy WAF/rate-limiting):**
```bash
./recon.sh -t example.com -c 2 -T 5 --timeout 1800
```

**Resume an interrupted run (skip already-completed hosts):**
```bash
# just re-run the same command; completed hosts are skipped automatically
./recon.sh -iL targets.txt --scope scope.txt -y
# to force everything to re-run:
./recon.sh -iL targets.txt --scope scope.txt -y --force
```

---

## Operational notes

- **Start passive, escalate deliberately.** Especially on a new target, a passive pass first tells you the lay of the land with minimal noise.
- **HIGH-confidence secrets still need manual verification.** The classifier is conservative, but a matched pattern isn't proof a key is live or valid — confirm before acting or reporting.
- **Reduced-wordlist warning is important.** If the report header warns about reduced wordlists, your content coverage is partial — install SecLists and re-run for a complete picture.
- **Respect the engagement's rate limits.** Use `-c`, `-T`, and `--timeout` to stay within whatever the rules of engagement specify. The adaptive throttle helps, but you set the ceiling.
- **The manifest is your completeness check.** Before trusting any "nothing found" conclusion, glance at §1/§2 to confirm the relevant tools actually ran.

See [ARCHITECTURE.md](ARCHITECTURE.md) for how the pipeline and validation work internally, and [SETUP-KALI.md](SETUP-KALI.md) for installation.
