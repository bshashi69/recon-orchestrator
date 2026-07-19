# Changelog

## v2.3 — Real-world bug fixes from an actual active-mode run
A 24-port active scan surfaced five distinct, confirmable bugs:
- **Fixed:** `--timeout` was silently ignored almost everywhere. Every tool call set its own hardcoded `TT=` value, which unconditionally overrode the user's global `--timeout` flag rather than coexisting with it. New `effective_tt()` helper returns whichever is larger — the user's explicit request or the tool's own sensible floor — applied consistently across all 18 call sites in `recon.sh` and `lib/content_discovery.sh`.
- **Fixed:** a manifest key collision that silently dropped almost all per-host content-discovery results. Every host's content-tool manifest key was derived via `$(basename "$d")` on the content subdirectory path — which is literally "content" for every single host. With concurrency=10, this meant e.g. all hosts' `ffuf` results shared the exact key `ffuf@content`, and the final report kept only whichever host's record happened to load last. `content_discovery()` now takes the real per-host identifier as an explicit parameter instead of deriving (incorrectly) from a path.
- **Fixed:** gobuster aborted entirely on most hosts with "the server returns a status code that matches the provided options for non existing urls" — gobuster's own built-in wildcard/soft-404 probe was tripping on response patterns we'd already calibrated for. Now passes `--exclude-length` using the same soft-404 size already computed for ffuf's `-fs` filter.
- **Fixed:** gowitness failed on 100% of hosts. The script used gowitness v2's CLI syntax (`gowitness single <url> --screenshot-path <dir>`); gowitness v3 requires the `scan` subcommand and an explicit `--url` flag (`gowitness scan single --url <url> --screenshot-path <dir>`).
- **Fixed:** a cosmetic double-zero in the content-discovery summary line, caused by `grep -c`'s own "0" output combined with an `|| echo 0` fallback that fired anyway because `grep -c` exits 1 on zero matches even while still printing a count.

## v2.2 — Manifest reliability under parallelism
- **Fixed:** tool results from parallel web recon were silently lost from the report. Bash subshells (used for concurrent host processing) can't write back to the parent process's in-memory arrays — `run_tool` now persists every result to disk and the parent re-hydrates from those records before generating the report. Verified by reproducing the data loss directly, then confirming the fix recovers it.
- **Fixed:** a race condition in soft-404 calibration where concurrent hosts shared a single fixed temp file path, corrupting each other's reads under concurrency. Now uses a unique `mktemp` file per call.
- **Added:** a heartbeat log line before every tool starts, so long-running tools (content discovery can take 15+ minutes per host) don't look indistinguishable from a hang.

## v2.1 — Full-range scanning and service-type triage
- **Changed:** port scanning is now two-phase — a fast full 1–65535 sweep (naabu → masscan → nmap fallback chain) finds open ports, then targeted `nmap -sV -sC` runs only on those, instead of a `--top-ports 1000` shortcut.
- **Added:** service-type triage. Every HTTP-flavored open port is classified as a real content-serving app (gets the full recon battery) or a management/API protocol like WinRM/WSDAPI (gets a lightweight fingerprint-only pass), via a keyword check with a live-probe fallback for services that don't self-identify clearly.
- **Fixed:** a PATH conflict between Python's `httpx` CLI and ProjectDiscovery's Go-based `httpx` (same binary name, different tools) that caused silent false negatives in live-host confirmation.
- **Fixed:** Censys's authentication model changed from API ID/Secret to Personal Access Tokens on their Platform API; the integration was rewritten to call the Platform API directly via `curl` with bearer-token auth.
- **Fixed:** a false-positive WAF detection — the original substring match on `"detected"` matched wafw00f's *negative* result text ("No WAF **detected**") as if it were positive.

## v2.0 — Validation-first rebuild
A full rework prioritizing the trustworthiness of "nothing found" over raw speed:
- Per-tool execution manifest with an explicit status vocabulary (`ok` / `ok:empty` / `skipped:*` / `timeout` / `failed:rcN`) and a plain-English root-cause section for every failure.
- Differentiated content discovery — four tools, four different wordlists, results merged and ranked by tool-agreement + live confirmation, instead of four tools hitting the same wordlist redundantly.
- Validation layer: wildcard-DNS filtering, soft-404 calibration, httpx live-confirmation, and secret classification (provider-pattern matches vs generic entropy noise).
- Concurrency-capped parallel web recon with an adaptive WAF throttle.
- Multi-target input, scope-file enforcement, `results.json`, and a `--check` preflight audit.

## v1.0 — Initial orchestrator
First version: target classification (domain / IP / URL), WAF-aware throttling, subdomain enumeration, port scanning, and a single-tool-per-category content/JS/OSINT pipeline.
