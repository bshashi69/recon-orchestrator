#!/usr/bin/env bash
###############################################################################
# lib/core.sh  —  Framework primitives for recon.sh
#   - structured logging
#   - tool registry + install gate (need / ensure_tool)
#   - run_tool: the single execution wrapper (timeout, stderr capture, manifest)
#   - diagnosis engine: stderr -> plain-English likely root cause
#
#   Sourced by recon.sh. Not run directly.
###############################################################################

# ---- Colors / logging --------------------------------------------------------
R="\033[0;31m"; G="\033[0;32m"; Y="\033[0;33m"; B="\033[0;34m"; C="\033[0;36m"; DIM="\033[2m"; N="\033[0m"
log()    { echo -e "${C}[*]${N} $*"; }
ok()     { echo -e "${G}[+]${N} $*"; }
warn()   { echo -e "${Y}[!]${N} $*"; }
err()    { echo -e "${R}[-]${N} $*" >&2; }
section(){ echo -e "\n${B}========== $* ==========${N}"; }
debug()  { [[ "${VERBOSE:-false}" == true ]] && echo -e "${DIM}[debug] $*${N}" >&2 || true; }

# ---- Global manifest (tool -> status) ---------------------------------------
# Status vocabulary:
#   ok                  ran, produced non-empty output
#   ok:empty            ran cleanly but produced no findings (a TRUE negative)
#   skipped:not-installed
#   skipped:declined
#   skipped:no-recipe
#   skipped:no-key      (passive API tools without credentials)
#   timeout             killed by timeout (exit 124)
#   failed:rcN          nonzero exit N
declare -gA MANIFEST=()
declare -gA MANIFEST_DETAIL=()   # tool -> short human cause (for diagnose section)
declare -gA MANIFEST_DURATION=() # tool -> seconds
declare -gA MANIFEST_OUTFILE=()  # tool -> output path (for report linking)

# Unique key per invocation (a tool may run many times across hosts).
# Caller passes a label like "ffuf@host_8000".
_mkey() { echo "$1"; }

# ---- Tool registry: name -> install recipe ----------------------------------
declare -gA TOOL_INSTALL=(
  # detection / probing
  [wafw00f]="pipx install wafw00f || pip install --break-system-packages wafw00f"
  [nmap]="sudo apt-get install -y nmap"
  [httpx]="sudo apt-get install -y httpx-toolkit || go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
  [dnsx]="go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
  [naabu]="go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
  [masscan]="sudo apt-get install -y masscan"
  # subdomain
  [subfinder]="go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
  [assetfinder]="go install github.com/tomnomnom/assetfinder@latest"
  [findomain]="sudo apt-get install -y findomain"
  [amass]="sudo apt-get install -y amass"
  [puredns]="go install github.com/d3mondev/puredns/v2@latest"
  # content discovery
  [ffuf]="go install github.com/ffuf/ffuf/v2@latest"
  [feroxbuster]="sudo apt-get install -y feroxbuster"
  [gobuster]="sudo apt-get install -y gobuster"
  [dirsearch]="sudo apt-get install -y dirsearch"
  # params / crawl
  [arjun]="pipx install arjun || pip install --break-system-packages arjun"
  [katana]="go install github.com/projectdiscovery/katana/cmd/katana@latest"
  [hakrawler]="go install github.com/hakluke/hakrawler@latest"
  [gau]="go install github.com/lc/gau/v2/cmd/gau@latest"
  [waybackurls]="go install github.com/tomnomnom/waybackurls@latest"
  # tech / vuln
  [whatweb]="sudo apt-get install -y whatweb"
  [nuclei]="go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  [nikto]="sudo apt-get install -y nikto"
  # osint
  [shodan]="pipx install shodan || pip install --break-system-packages shodan"
  [censys]="pipx install censys || pip install --break-system-packages censys"
  # JS analysis
  [linkfinder]="git clone https://github.com/GerbenJavado/LinkFinder /opt/LinkFinder && pip install --break-system-packages -r /opt/LinkFinder/requirements.txt"
  [secretfinder]="git clone https://github.com/m4ll0k/SecretFinder /opt/SecretFinder && pip install --break-system-packages -r /opt/SecretFinder/requirements.txt jsbeautifier"
  # triage / merge helpers
  [gf]="go install github.com/tomnomnom/gf@latest"
  [anew]="go install github.com/tomnomnom/anew@latest"
  [gowitness]="sudo apt-get install -y gowitness"
  [jq]="sudo apt-get install -y jq"
)

have() { command -v "$1" >/dev/null 2>&1; }

# Special non-binary tools (python scripts under /opt)
_tool_present() {
  local t="$1"
  case "$t" in
    linkfinder)   have linkfinder || [[ -f /opt/LinkFinder/linkfinder.py ]];;
    secretfinder) [[ -f /opt/SecretFinder/SecretFinder.py ]];;
    *)            have "$t";;
  esac
}

ensure_tool() {
  local t="$1"
  _tool_present "$t" && return 0

  local recipe="${TOOL_INSTALL[$t]:-}"
  if [[ -z "$recipe" ]]; then
    warn "No install recipe for '$t' — skipping."
    return 1
  fi

  local doit="n"
  if [[ "${ASSUME_YES:-false}" == true ]]; then doit="y"
  else read -rp "$(echo -e "${Y}[?]${N}") '$t' not installed. Install now? [y/N] " doit
  fi
  [[ "${doit,,}" == "y" ]] || return 1

  log "Installing $t ..."
  eval "$recipe" >/tmp/install_${t}.log 2>&1
  if _tool_present "$t"; then ok "$t installed."; return 0
  else warn "$t still unavailable (see /tmp/install_${t}.log)."; return 1; fi
}

# need: gate used by run_tool. Returns 0 if usable, sets manifest reason if not.
need() {
  local t="$1" label="${2:-$1}"
  if _tool_present "$t"; then return 0; fi
  if ensure_tool "$t"; then return 0; fi
  return 1
}

# effective_tt <per_tool_floor> — returns the LARGER of the user's global
# --timeout ($TOOL_TIMEOUT) and a tool's own sensible minimum. Without this,
# call sites that set TT=<floor> (or TT="${TT:-<floor>}") unconditionally
# override --timeout for every single tool, even when the user explicitly
# asked for more time. With it, --timeout always raises the ceiling; per-tool
# floors only matter when the user hasn't asked for something bigger.
effective_tt() {
  local floor="${1:-900}"
  local g="${TOOL_TIMEOUT:-900}"
  if (( g > floor )); then echo "$g"; else echo "$floor"; fi
}

# ---- Cross-subshell manifest persistence -------------------------------------
# Background jobs (sem_run, used by parallel web recon) fork a subshell.
# Anything that subshell writes to MANIFEST/MANIFEST_* dies with it — the
# parent process never sees it. So every run_tool call ALSO writes its result
# to a small file under $RUN/.manifest_records; load_manifest_records() then
# re-hydrates the in-memory arrays from disk once all parallel work is done.
# This is the standard fix for "background job can't mutate parent state" in bash.
_persist_manifest_record() {
  local key="$1" status="$2" duration="$3" detail="$4" outfile="$5"
  [[ -n "${RUN:-}" ]] || return 0
  local dir="$RUN/.manifest_records"
  mkdir -p "$dir" 2>/dev/null || return 0
  local rec; rec="$(mktemp "$dir/rec.XXXXXX" 2>/dev/null)" || return 0
  {
    printf 'KEY=%s\n' "$key"
    printf 'STATUS=%s\n' "$status"
    printf 'DURATION=%s\n' "$duration"
    printf 'DETAIL=%s\n' "$detail"
    printf 'OUTFILE=%s\n' "$outfile"
  } > "$rec" 2>/dev/null
}

# Call once, after all parallel work for a target has finished (right before
# generate_report). Reads every record any subshell wrote and merges it back
# into MANIFEST/MANIFEST_DETAIL/MANIFEST_DURATION/MANIFEST_OUTFILE.
load_manifest_records() {
  local dir="${1:-$RUN/.manifest_records}"
  [[ -d "$dir" ]] || return 0
  local f key status duration detail outfile
  for f in "$dir"/rec.*; do
    [[ -f "$f" ]] || continue
    key="$(grep    '^KEY='      "$f" 2>/dev/null | head -1 | cut -d= -f2-)"
    [[ -z "$key" ]] && continue
    status="$(grep   '^STATUS='   "$f" 2>/dev/null | head -1 | cut -d= -f2-)"
    duration="$(grep '^DURATION=' "$f" 2>/dev/null | head -1 | cut -d= -f2-)"
    detail="$(grep   '^DETAIL='   "$f" 2>/dev/null | head -1 | cut -d= -f2-)"
    outfile="$(grep  '^OUTFILE='  "$f" 2>/dev/null | head -1 | cut -d= -f2-)"
    MANIFEST["$key"]="$status"
    MANIFEST_DURATION["$key"]="$duration"
    MANIFEST_DETAIL["$key"]="$detail"
    MANIFEST_OUTFILE["$key"]="$outfile"
  done
}

###############################################################################
# run_tool — THE single execution path for every external tool.
#
#   run_tool <label> <binary_for_gate> <output_file> -- <command...>
#
#   - gates on need()
#   - enforces timeout (TOOL_TIMEOUT, overridable per call via TT=<sec> prefix)
#   - captures stdout -> output_file, stderr -> output_file.err
#   - records status, duration, detail into MANIFEST*
#   - returns 0 only on ok / ok:empty
###############################################################################
run_tool() {
  local label="$1" bin="$2" out="$3"; shift 3
  [[ "$1" == "--" ]] && shift
  local key; key="$(_mkey "$label")"
  local tmo="${TT:-${TOOL_TIMEOUT:-900}}"

  MANIFEST_OUTFILE[$key]="$out"

  if ! need "$bin" "$label"; then
    # distinguish declined vs not-installed vs no-recipe
    if [[ -z "${TOOL_INSTALL[$bin]:-}" ]]; then MANIFEST[$key]="skipped:no-recipe"
    elif [[ "${ASSUME_YES:-false}" == true ]]; then MANIFEST[$key]="skipped:not-installed"
    else MANIFEST[$key]="skipped:declined"; fi
    MANIFEST_DETAIL[$key]="$(diagnose_status "${MANIFEST[$key]}" "")"
    _persist_manifest_record "$key" "${MANIFEST[$key]}" "0" "${MANIFEST_DETAIL[$key]}" "$out"
    warn "[$label] ${MANIFEST[$key]} — ${MANIFEST_DETAIL[$key]}"
    return 1
  fi

  mkdir -p "$(dirname "$out")"
  log "[$label] starting (timeout ${tmo}s)..."
  local start end dur rc
  start=$(date +%s)
  timeout "$tmo" "$@" >"$out" 2>"${out}.err"
  rc=$?
  end=$(date +%s); dur=$((end - start))
  MANIFEST_DURATION[$key]="$dur"

  if [[ $rc -eq 0 ]]; then
    if [[ -s "$out" ]]; then MANIFEST[$key]="ok"
    else MANIFEST[$key]="ok:empty"; fi
  elif [[ $rc -eq 124 ]]; then
    MANIFEST[$key]="timeout"
  else
    MANIFEST[$key]="failed:rc${rc}"
  fi

  MANIFEST_DETAIL[$key]="$(diagnose_status "${MANIFEST[$key]}" "${out}.err")"
  _persist_manifest_record "$key" "${MANIFEST[$key]}" "$dur" "${MANIFEST_DETAIL[$key]}" "$out"
  case "${MANIFEST[$key]}" in
    ok)        ok "[$label] ok (${dur}s) -> $(basename "$out")";;
    ok:empty)  log "[$label] ran, no findings (${dur}s) — ${MANIFEST_DETAIL[$key]}";;
    timeout)   warn "[$label] TIMEOUT after ${tmo}s — ${MANIFEST_DETAIL[$key]}";;
    *)         warn "[$label] ${MANIFEST[$key]} (${dur}s) — ${MANIFEST_DETAIL[$key]}";;
  esac
  [[ "${MANIFEST[$key]}" == ok* ]]
}

###############################################################################
# diagnose_status — turn a status + stderr file into a SIMPLE root cause.
#   This is the "easy to analyse" failure layer.
###############################################################################
diagnose_status() {
  local status="$1" errfile="$2"
  local errtext=""
  [[ -n "$errfile" && -f "$errfile" ]] && errtext="$(tr '[:upper:]' '[:lower:]' < "$errfile" | tr '\n' ' ' | head -c 2000)"

  case "$status" in
    ok)           echo "ran, found data"; return;;
    ok:empty)     echo "tool ran cleanly; this is a genuine 'nothing found' result"; return;;
    skipped:not-installed) echo "tool absent and not installed (auto-yes did not install it — check /tmp/install_*.log)"; return;;
    skipped:declined)      echo "you declined installation; this category has reduced coverage"; return;;
    skipped:no-recipe)     echo "no install recipe known; add it to TOOL_INSTALL"; return;;
    skipped:no-key)        echo "API credentials missing in keys.env"; return;;
    timeout)      echo "exceeded time budget — host may be slow/unresponsive, or wordlist too large; raise TOOL_TIMEOUT or narrow scope"; return;;
  esac

  # failed:rcN — mine stderr for the usual suspects
  if [[ -n "$errtext" ]]; then
    case "$errtext" in
      *"no such file"*|*"cannot open"*|*"not found"*wordlist*|*wordlist*"not found"*|*"could not open"*)
        echo "input/wordlist path missing — verify wordlist exists (reduced or zero coverage)"; return;;
      *"connection refused"*|*"connect: connection refused"*)
        echo "connection refused — target host/port is closed or down"; return;;
      *"could not resolve"*|*"name or service not known"*|*"no such host"*)
        echo "DNS resolution failed — domain invalid or resolver unreachable"; return;;
      *"timeout"*|*"timed out"*|*"i/o timeout"*)
        echo "network timeout reaching target — slow path or filtering"; return;;
      *"401"*|*"403 forbidden"*|*"unauthorized"*|*"invalid api"*|*"api key"*|*"authentication"*)
        echo "auth/authorization error — likely bad or missing API key"; return;;
      *"429"*|*"too many requests"*|*"rate limit"*)
        echo "rate-limited by target/service — lower rate or add delay"; return;;
      *"certificate"*|*"x509"*|*"ssl"*|*"tls"*)
        echo "TLS/certificate problem — try -k/insecure or check scheme"; return;;
      *"permission denied"*|*"operation not permitted"*|*"requires root"*|*"you need to be root"*)
        echo "needs elevated privileges — run with sudo (e.g. masscan/some nmap scans)"; return;;
      *"command not found"*|*"no such command"*)
        echo "dependency/binary missing on PATH (e.g. go bin dir not exported)"; return;;
      *"panic"*|*"traceback"*|*"exception"*)
        echo "tool crashed internally — see .err sidecar for the stack trace"; return;;
    esac
    # fall back to first nonempty stderr line, trimmed
    local firstline; firstline="$(grep -m1 -v '^[[:space:]]*$' "$errfile" 2>/dev/null | head -c 160)"
    [[ -n "$firstline" ]] && { echo "unclassified error: ${firstline}"; return; }
  fi
  echo "nonzero exit with no stderr captured — inspect the .err sidecar"
}
