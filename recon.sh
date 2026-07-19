#!/usr/bin/env bash
###############################################################################
# recon.sh  —  WAF-aware reconnaissance orchestrator v2 (Kali)
#
#   AUTHORIZED USE ONLY. Run only against assets you own or have explicit
#   written permission to test. WAF handling = detection + throttling/UA
#   rotation to avoid false-positive blocking. NO exploitation, NO evasion.
#
#   Design goals: solid, validated output; structured execution; every
#   failure is captured and explained (simple root-cause analysis).
#
#   Usage:
#     ./recon.sh -t <target> [--mode passive|active|combined] [options]
#     ./recon.sh -t example.com --mode combined --concurrency 8
#     ./recon.sh -iL targets.txt --scope scope.txt --mode active
#     ./recon.sh --check          # preflight: list tools present/missing
#
#   Target forms:  example.com | 192.168.0.122 | http://192.168.0.122:8000/
###############################################################################
set -uo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$SCRIPT_DIR/lib/core.sh"
source "$SCRIPT_DIR/lib/validate.sh"
source "$SCRIPT_DIR/lib/content_discovery.sh"

# ---- Defaults / globals ----
TARGET=""; TARGET_FILE=""; SCOPE_FILE=""
MODE="combined"; OUTDIR=""
ASSUME_YES=false; VERBOSE=false; DO_CHECK=false; FORCE=false
THREADS=40; RATE=0; CONCURRENCY=0
TOOL_TIMEOUT=900
WAF_PRESENT=false; WAF_NAME=""; WAF_THROTTLED=false
REDUCED_WORDLISTS=false
START_TS="$(date +%s)"
i=0

CONFIG_FILE="${HOME}/.config/recon/keys.env"

WL_ROOT="/usr/share/wordlists"
SECLISTS="$WL_ROOT/seclists"
WL_FFUF="$SECLISTS/Discovery/Web-Content/raft-large-directories.txt"
WL_FEROX="$SECLISTS/Discovery/Web-Content/directory-list-2.3-medium.txt"
WL_GOBUSTER="$SECLISTS/Discovery/Web-Content/common.txt"
WL_DNS="$SECLISTS/Discovery/DNS/subdomains-top1million-110000.txt"

declare -a TARGETS=()
declare -a LIVE_WEB_URLS=()
declare -a LIGHT_WEB_URLS=()
TARGET_TYPE=""; SCHEME=""; HOST=""; PORT=""; BASE_URL=""; TARGET_DISPLAY=""; RUN=""

usage() { sed -n '2,32p' "$0" | sed 's/^#\{0,1\} \{0,1\}//'; exit 0; }

# ---------------------------------------------------------------------------
# Arg parsing
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
  case "$1" in
    -t|--target)      TARGET="${2:-}"; shift 2;;
    -iL|--list)       TARGET_FILE="${2:-}"; shift 2;;
    --scope)          SCOPE_FILE="${2:-}"; shift 2;;
    --mode)           MODE="${2:-}"; shift 2;;
    -o|--output)      OUTDIR="${2:-}"; shift 2;;
    -y|--yes)         ASSUME_YES=true; shift;;
    -v|--verbose)     VERBOSE=true; shift;;
    --check)          DO_CHECK=true; shift;;
    --force)          FORCE=true; shift;;
    -T|--threads)     THREADS="${2:-}"; shift 2;;
    -c|--concurrency) CONCURRENCY="${2:-}"; shift 2;;
    --timeout)        TOOL_TIMEOUT="${2:-}"; shift 2;;
    -h|--help)        usage;;
    *) err "Unknown option: $1"; usage;;
  esac
done
case "$MODE" in passive|active|combined) ;; *) err "Invalid mode: $MODE"; exit 1;; esac

# ---------------------------------------------------------------------------
# Preflight tool audit (--check)
# ---------------------------------------------------------------------------
preflight_check() {
  section "PREFLIGHT TOOL AUDIT"
  local categories=(
    "probe:nmap httpx dnsx naabu masscan wafw00f"
    "subdomain:subfinder assetfinder findomain amass puredns"
    "content:ffuf feroxbuster gobuster dirsearch"
    "crawl/params:katana hakrawler gau waybackurls arjun"
    "tech/vuln:whatweb nuclei nikto"
    "osint:shodan censys"
    "js:linkfinder secretfinder"
    "helpers:jq gf anew gowitness"
  )
  local present=0 missing=0 entry t
  for entry in "${categories[@]}"; do
    local cat="${entry%%:*}" tools="${entry#*:}"
    echo -e "\n${B}[$cat]${N}"
    for t in $tools; do
      if _tool_present "$t"; then echo -e "  ${G}OK${N} $t"; ((present++))
      else echo -e "  ${R}--${N} $t"; ((missing++)); fi
    done
  done
  echo -e "\n${C}Summary:${N} ${present} present, ${missing} missing."
  echo "Wordlists:"
  local w
  for w in WL_FFUF WL_FEROX WL_GOBUSTER WL_DNS; do
    local p="${!w}"
    [[ -f "$p" ]] && echo -e "  ${G}OK${N} $w ($(wc -l < "$p" 2>/dev/null) lines)" \
                  || echo -e "  ${R}--${N} $w MISSING ($p)"
  done
}

# ---------------------------------------------------------------------------
# Wordlist validation — fail loud
# ---------------------------------------------------------------------------
validate_wordlists() {
  section "WORDLIST VALIDATION"
  local problems=0 w
  for w in WL_FFUF WL_FEROX WL_GOBUSTER; do
    local p="${!w}"
    if [[ ! -f "$p" ]]; then warn "Missing ${w}: $p"; ((problems++)); else ok "${w}: $(wc -l < "$p") lines"; fi
  done
  if [[ $problems -gt 0 ]]; then
    warn "Install SecLists: sudo apt-get install -y seclists"
    if [[ "$ASSUME_YES" != true ]]; then
      read -rp "Continue with REDUCED content coverage? [y/N] " c
      [[ "${c,,}" == y ]] || { err "Aborting to keep coverage accurate."; exit 1; }
    fi
    REDUCED_WORDLISTS=true
  fi
}

# ---------------------------------------------------------------------------
# Scope + authorization
# ---------------------------------------------------------------------------
in_scope() {
  local host="$1"
  [[ -z "$SCOPE_FILE" ]] && return 0
  [[ ! -f "$SCOPE_FILE" ]] && { err "Scope file not found: $SCOPE_FILE"; exit 1; }
  local pat
  while read -r pat; do
    [[ -z "$pat" || "$pat" =~ ^# ]] && continue
    [[ "$host" == "$pat" ]] && return 0
    [[ "$host" == *".$pat" ]] && return 0
  done < "$SCOPE_FILE"
  return 1
}

authorization_gate() {
  section "AUTHORIZATION"
  echo -e "${Y}AUTHORIZED TESTING ONLY.${N} You must own these assets or hold written permission."
  [[ -n "$SCOPE_FILE" ]] && ok "Scope file: $SCOPE_FILE"
  if [[ "$ASSUME_YES" == true ]]; then warn "Auto-yes: assuming authorization confirmed."; return; fi
  read -rp "Confirm you are authorized to test the listed target(s)? [y/N] " a
  [[ "${a,,}" == y ]] || { err "Authorization not confirmed. Exiting."; exit 1; }
}

# ---------------------------------------------------------------------------
# Classification / reachability
# ---------------------------------------------------------------------------
classify_one() {
  local t="$1"; SCHEME=""; HOST=""; PORT=""; BASE_URL=""; TARGET_TYPE=""
  if [[ "$t" =~ ^https?:// ]]; then
    TARGET_TYPE="url"; SCHEME="${t%%://*}"; local rest="${t#*://}"; rest="${rest%%/*}"; HOST="${rest%%:*}"
    if [[ "$rest" == *:* ]]; then PORT="${rest##*:}"; else [[ "$SCHEME" == https ]] && PORT=443 || PORT=80; fi
    BASE_URL="${SCHEME}://${HOST}:${PORT}"
  elif [[ "$t" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then TARGET_TYPE="ip"; HOST="$t"
  else TARGET_TYPE="domain"; HOST="$t"; fi
}

reachability_check() {
  section "REACHABILITY ($HOST)"
  local reachable=false
  if [[ "$TARGET_TYPE" == url ]]; then
    if curl -skI --max-time 10 "$BASE_URL" >/dev/null 2>&1; then ok "HTTP responded on $BASE_URL"; reachable=true
    elif nc -z -w5 "$HOST" "$PORT" 2>/dev/null; then ok "Port $PORT open (nc)"; reachable=true
    elif have nmap && nmap -Pn -p "$PORT" "$HOST" 2>/dev/null | grep -q open; then ok "Port open (nmap)"; reachable=true; fi
  else
    if ping -c4 -W2 "$HOST" >/dev/null 2>&1; then ok "ICMP replies received."; reachable=true
    else
      warn "No ICMP (likely filtered). Trying HTTP/TCP..."
      if curl -skI --max-time 10 "http://$HOST" >/dev/null 2>&1 || curl -skI --max-time 10 "https://$HOST" >/dev/null 2>&1; then ok "HTTP responded."; reachable=true
      elif have nmap && nmap -Pn -sT -p 80,443,22,8080,8443 "$HOST" 2>/dev/null | grep -q open; then ok "TCP responded (nmap)."; reachable=true; fi
    fi
  fi
  if ! $reachable; then
    warn "Target unreachable via ICMP/HTTP/common TCP."
    [[ "$ASSUME_YES" == true ]] && return 0
    read -rp "Continue anyway? [y/N] " c; [[ "${c,,}" == y ]] || return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# WAF detection + adaptive throttle
# ---------------------------------------------------------------------------
detect_waf() {
  section "WAF / FIREWALL DETECTION"
  local url="${BASE_URL:-http://$HOST}"; local wd="$RUN/waf"; mkdir -p "$wd"
  if run_tool "wafw00f@$HOST" wafw00f "$wd/wafw00f.txt" -- wafw00f "$url"; then
    if grep -qiE "is behind|seems to be behind" "$wd/wafw00f.txt" 2>/dev/null && ! grep -qi "no waf detected" "$wd/wafw00f.txt" 2>/dev/null; then
      WAF_PRESENT=true
      WAF_NAME="$(grep -iE "behind" "$wd/wafw00f.txt" | head -1 | sed -E 's/.*behind (the )?//I; s/ \(.*//; s/ WAF.*//I' | tr -d '\r')"
    fi
  fi
  if [[ "$TARGET_TYPE" != url ]]; then
    TT="$(effective_tt 300)" run_tool "nmap-waf@$HOST" nmap "$wd/nmap_waf.txt" -- nmap -p80,443 --script http-waf-detect,http-waf-fingerprint "$HOST"
    grep -qiE "WAF|firewall" "$wd/nmap_waf.txt" 2>/dev/null && WAF_PRESENT=true
  fi
  if $WAF_PRESENT; then
    warn "WAF detected${WAF_NAME:+: $WAF_NAME} -> WAF-aware profile (throttled, UA rotation). No evasion."
    RATE=15; THREADS=10; [[ "$CONCURRENCY" -eq 0 ]] && CONCURRENCY=3
  else
    ok "No WAF detected -> deep profile."; RATE=120; [[ "$CONCURRENCY" -eq 0 ]] && CONCURRENCY=10
  fi
}

random_ua() {
  local uas=(
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36"
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/123.0 Safari/537.36"
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/16.0")
  echo "${uas[$RANDOM % ${#uas[@]}]}"
}

waf_adaptive_probe() {
  local url="$1"; $WAF_PRESENT || return 0
  local blocked=0 n=6 i code
  for ((i=0;i<n;i++)); do
    code="$(curl -sk -o /dev/null -w '%{http_code}' -A "$(random_ua)" --max-time 8 "${url%/}/probe_$i" 2>/dev/null)"
    [[ "$code" == 429 || "$code" == 403 ]] && ((blocked++)); sleep 0.3
  done
  if (( blocked >= 3 )) && ! $WAF_THROTTLED; then
    WAF_THROTTLED=true; RATE=$(( RATE > 6 ? RATE/2 : 5 )); THREADS=$(( THREADS > 4 ? THREADS/2 : 3 ))
    warn "[adaptive] ${blocked}/${n} probes blocked -> throttling: rate=$RATE threads=$THREADS"
  fi
}

# ---------------------------------------------------------------------------
# Passive / OSINT
# ---------------------------------------------------------------------------
load_keys() {
  [[ -f "$CONFIG_FILE" ]] && { source "$CONFIG_FILE"; ok "Loaded keys from $CONFIG_FILE"; } \
    || warn "No key file ($CONFIG_FILE); shodan/censys skipped."
}

passive_recon() {
  section "PASSIVE / OSINT ($HOST)"
  local p="$RUN/passive"; mkdir -p "$p"; local base="$HOST"
  log "crt.sh certificate transparency..."
  curl -s --max-time 30 "https://crt.sh/?q=%25.${base}&output=json" 2>/dev/null \
    | { jq -r '.[].name_value' 2>/dev/null || grep -oE '"name_value":"[^"]+"' | cut -d'"' -f4; } \
    | tr ',' '\n' | sed 's/\*\.//' | sort -u > "$p/crtsh.txt"
  MANIFEST["crtsh@$base"]="ok"; MANIFEST_DETAIL["crtsh@$base"]="$(wc -l < "$p/crtsh.txt" | tr -d ' ') names"
  ok "crt.sh: $(wc -l < "$p/crtsh.txt") names."

  run_tool "waybackurls@$base" waybackurls "$p/waybackurls.txt" -- bash -c "echo '$base' | waybackurls"
  run_tool "gau@$base" gau "$p/gau.txt" -- gau "$base"

  if [[ -n "${SHODAN_API_KEY:-}" ]]; then
    if need shodan "shodan@$base"; then
      shodan init "$SHODAN_API_KEY" >/dev/null 2>&1
      if [[ "$TARGET_TYPE" == ip ]]; then run_tool "shodan@$base" shodan "$p/shodan.txt" -- shodan host "$HOST"
      else run_tool "shodan@$base" shodan "$p/shodan.txt" -- shodan search --fields ip_str,port,org "hostname:$base"; fi
    fi
  else MANIFEST["shodan@$base"]="skipped:no-key"; MANIFEST_DETAIL["shodan@$base"]="set SHODAN_API_KEY in keys.env"; fi

  if [[ -n "${CENSYS_PAT:-}" ]]; then
    local org_hdr=()
    [[ -n "${CENSYS_ORG_ID:-}" ]] && org_hdr=(-H "X-Organization-ID: ${CENSYS_ORG_ID}")
    if [[ "$TARGET_TYPE" == ip ]]; then
      run_tool "censys@$base" curl "$p/censys.txt" -- curl -s --max-time 30 \
        "https://api.platform.censys.io/v3/global/asset/host/${HOST}" \
        -H "Authorization: Bearer ${CENSYS_PAT}" -H "Accept: application/json" "${org_hdr[@]}"
    else
      run_tool "censys@$base" curl "$p/censys.txt" -- curl -s --max-time 30 \
        -X POST "https://api.platform.censys.io/v3/global/search/query" \
        -H "Authorization: Bearer ${CENSYS_PAT}" -H "Content-Type: application/json" "${org_hdr[@]}" \
        -d "{\"query\": \"${base}\", \"page_size\": 50}"
    fi
  else
    MANIFEST["censys@$base"]="skipped:no-key"
    MANIFEST_DETAIL["censys@$base"]="set CENSYS_PAT in keys.env (Censys Platform Personal Access Token)"
  fi

  generate_dorks "$base" "$p"
}

generate_dorks() {
  local d="$1" p="$2"; local f="$p/google_dorks.md"
  {
    echo "# Google Dork URLs — ${d} (manual review; scraping breaks Google ToS)"; echo
    local q enc
    local dorks=("site:${d}" "site:${d} ext:pdf OR ext:xls OR ext:doc OR ext:log"
      "site:${d} inurl:admin OR inurl:login OR inurl:dashboard" "site:${d} intitle:index.of"
      "site:${d} ext:env OR ext:bak OR ext:old OR ext:sql" "site:${d} inurl:api OR inurl:swagger OR inurl:graphql"
      "site:pastebin.com ${d}" "site:github.com ${d}" "-www site:${d}")
    for q in "${dorks[@]}"; do
      enc="$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))" "$q" 2>/dev/null)"
      echo "- \`$q\`  ->  https://www.google.com/search?q=${enc}"
    done
  } > "$f"
  MANIFEST["dorks@$d"]="ok"; ok "Dork URLs -> $f"
}

# ---------------------------------------------------------------------------
# Subdomain enumeration (validated + wildcard-filtered)
# ---------------------------------------------------------------------------
subdomain_enum() {
  [[ "$TARGET_TYPE" != domain ]] && return 0
  section "SUBDOMAIN ENUMERATION ($HOST)"
  local do_sub="n"
  if [[ "$ASSUME_YES" == true ]]; then do_sub="y"; else read -rp "Enumerate subdomains for $HOST? [y/N] " do_sub; fi
  [[ "${do_sub,,}" == y ]] || { warn "Skipping subdomain enumeration."; return 0; }
  local s="$RUN/subdomains"; mkdir -p "$s"

  detect_wildcard_dns "$HOST" "$s/wildcard_ips.txt" || true

  TT="$(effective_tt 600)" run_tool "subfinder@$HOST" subfinder "$s/subfinder.txt" -- subfinder -d "$HOST" -silent
  run_tool "assetfinder@$HOST" assetfinder "$s/assetfinder.txt" -- bash -c "assetfinder --subs-only '$HOST'"
  run_tool "findomain@$HOST" findomain "$s/findomain.txt" -- findomain -t "$HOST" -q
  TT="$(effective_tt 900)" run_tool "amass@$HOST" amass "$s/amass.txt" -- amass enum -active -d "$HOST"

  cat "$s"/subfinder.txt "$s"/assetfinder.txt "$s"/findomain.txt "$s"/amass.txt "$RUN/passive/crtsh.txt" 2>/dev/null \
    | grep -E "(^|\.)${HOST//./\\.}$" | sort -u > "$s/all_raw.txt"
  ok "Merged raw subdomains: $(wc -l < "$s/all_raw.txt")"

  filter_wildcard "$s/all_raw.txt" "$s/wildcard_ips.txt" "$s/all_filtered.txt"
  ok "After wildcard filter: $(wc -l < "$s/all_filtered.txt")"

  confirm_live "$s/all_filtered.txt" "$s" "subdomains"
  ok "Confirmed-live: $(wc -l < "$s/subdomains_confirmed.txt" 2>/dev/null || echo 0)"

  if [[ -s "$s/subdomains_confirmed.txt" ]]; then
    local line u
    while read -r line; do u="$(echo "$line" | awk '{print $1}')"; [[ "$u" =~ ^https?:// ]] && LIVE_WEB_URLS+=("$u"); done < "$s/subdomains_confirmed.txt"
  fi
}

# ---------------------------------------------------------------------------
# Port scan / port-specific
# ---------------------------------------------------------------------------
port_scan() {
  [[ "$TARGET_TYPE" == url ]] && return 0
  section "PORT / SERVICE SCAN ($HOST) — full range (1-65535)"
  local n="$RUN/network"; mkdir -p "$n"
  local open_ports=""

  # Phase 1: fast full-range sweep. naabu first; masscan fallback; nmap -p- as
  # a last resort (slow, but always available, so a sweep never silently fails).
  if _tool_present naabu || [[ "$ASSUME_YES" == true ]]; then
    TT="$(effective_tt 1800)" run_tool "naabu@$HOST" naabu "$n/naabu.txt" -- naabu -host "$HOST" -p - -silent
    open_ports="$(grep -oE ':[0-9]+$' "$n/naabu.txt" 2>/dev/null | tr -d ':' | sort -un | paste -sd, -)"
  fi

  if [[ -z "$open_ports" ]] && { _tool_present masscan || [[ "$ASSUME_YES" == true ]]; }; then
    warn "naabu found nothing usable — trying masscan full-range fallback."
    TT="$(effective_tt 1800)" run_tool "masscan@$HOST" masscan "$n/masscan.txt" -- sudo masscan -p1-65535 "$HOST" --rate 1000 --wait 3
    open_ports="$(grep -oE 'Discovered open port [0-9]+' "$n/masscan.txt" 2>/dev/null | grep -oE '[0-9]+' | sort -un | paste -sd, -)"
  fi

  if [[ -z "$open_ports" ]]; then
    warn "No fast sweep tool available/successful — falling back to nmap -p- (slow but complete)."
    TT="$(effective_tt 3600)" run_tool "nmap-sweep@$HOST" nmap "$n/nmap_full.txt" -- nmap -Pn -p- --min-rate 500 "$HOST" -oN "$n/nmap_full.txt"
    open_ports="$(grep -E "^[0-9]+/tcp\s+open" "$n/nmap_full.txt" 2>/dev/null | cut -d/ -f1 | sort -un | paste -sd, -)"
  fi

  if [[ -z "$open_ports" ]]; then
    warn "No open ports discovered on $HOST after full-range sweep."
    return 0
  fi
  ok "Open ports discovered (full range): $open_ports"

  # Phase 2: targeted service/version detection — only on the ports phase 1
  # actually found, so -sV -sC cost is paid once, on real targets, not 65535 times.
  TT="$(effective_tt 1800)" run_tool "nmap@$HOST" nmap "$n/nmap_top.txt" -- nmap -Pn -sV -sC -p "$open_ports" "$HOST" -oN "$n/nmap_top.txt"

  # Phase 3: per-port service-type triage -> full battery vs light fingerprint pass.
  if [[ -f "$n/nmap_top.txt" ]]; then
    local p
    while read -r p; do
      [[ -n "$p" ]] && classify_and_queue_port "$p" "$n/nmap_top.txt" "$HOST"
    done < <(grep -E "^[0-9]+/tcp\s+open" "$n/nmap_top.txt" 2>/dev/null | cut -d/ -f1)
  fi
  ok "Web recon queue: ${#LIVE_WEB_URLS[@]} full + ${#LIGHT_WEB_URLS[@]} light"
}

port_specific() {
  [[ "$TARGET_TYPE" != url ]] && return 0
  section "PORT-SPECIFIC CHECK ($HOST:$PORT)"
  local n="$RUN/network"; mkdir -p "$n"; local is_web=false
  if curl -skI --max-time 10 "$BASE_URL" 2>/dev/null | grep -qiE "^HTTP/|server:|content-type:"; then is_web=true; ok "Confirmed WEB on $BASE_URL"
  else
    TT="$(effective_tt 300)" run_tool "nmap-port@$HOST" nmap "$n/port_${PORT}.txt" -- nmap -Pn -sV -p "$PORT" "$HOST"
    grep -qiE "http" "$n/port_${PORT}.txt" 2>/dev/null && is_web=true
  fi
  if $is_web; then LIVE_WEB_URLS+=("$BASE_URL")
  else warn "Non-web service — deep enum only."; TT="$(effective_tt 600)" run_tool "nmap-deep@$HOST" nmap "$n/port_${PORT}_deep.txt" -- nmap -Pn -sV -sC -A -p "$PORT" "$HOST"; fi
}

# ---------------------------------------------------------------------------
# Web recon per host
# ---------------------------------------------------------------------------
web_recon_one() {
  local url="$1"; local safe; safe="$(echo "$url" | sed 's#https\?://##; s#[:/]#_#g')"
  local d="$RUN/web/$safe"; mkdir -p "$d"; local ua; ua="$(random_ua)"
  log "=== WEB: $url ==="
  if [[ "$FORCE" != true && -f "$d/.done" ]]; then ok "[resume] $url done; skipping."; return; fi

  waf_adaptive_probe "$url"
  run_tool "whatweb@$safe" whatweb "$d/whatweb.txt" -- whatweb -a3 "$url"
  run_tool "httpx-fp@$safe" httpx "$d/httpx.txt" -- bash -c "echo '$url' | httpx -silent -title -tech-detect -server -status-code -no-color"

  content_discovery "$url" "$d/content" "$ua" "$safe"

  if _tool_present arjun || [[ "$ASSUME_YES" == true ]]; then
    local aj=(-u "$url" -oT "$d/arjun.txt"); $WAF_PRESENT && aj+=(--stable)
    TT="$(effective_tt 600)" run_tool "arjun@$safe" arjun "$d/arjun.txt" -- arjun "${aj[@]}"
  fi

  TT="$(effective_tt 600)" run_tool "katana@$safe" katana "$d/katana.txt" -- katana -u "$url" -silent -jc
  [[ ! -s "$d/katana.txt" ]] && run_tool "hakrawler@$safe" hakrawler "$d/hakrawler.txt" -- bash -c "echo '$url' | hakrawler"

  js_analysis "$url" "$d" "$safe"

  local rl=$(( RATE > 0 ? RATE : 120 ))
  TT="$(effective_tt 1800)" run_tool "nuclei@$safe" nuclei "$d/nuclei.txt" -- nuclei -u "$url" -severity info,low,medium,high,critical -rl "$rl" -H "User-Agent: $ua" -o "$d/nuclei.txt"

  [[ "$MODE" != passive ]] && TT="$(effective_tt 1200)" run_tool "nikto@$safe" nikto "$d/nikto.txt" -- nikto -h "$url" -output "$d/nikto.txt"
  run_tool "gowitness@$safe" gowitness "$d/.shot" -- gowitness scan single --url "$url" --screenshot-path "$d/"
  touch "$d/.done"
}

# Light pass for HTTP-flavored ports that aren't real content-serving apps
# (e.g. WinRM, WSDAPI). Fingerprint + nuclei only — no content brute-forcing,
# since there's no directory tree to discover and four wordlists would just
# burn time producing noise.
web_recon_light_one() {
  local url="$1"; local safe; safe="$(echo "$url" | sed 's#https\?://##; s#[:/]#_#g')"
  local d="$RUN/web/$safe"; mkdir -p "$d"
  log "=== WEB (light — management/API service): $url ==="
  if [[ "$FORCE" != true && -f "$d/.done" ]]; then ok "[resume] $url done; skipping."; return; fi

  run_tool "whatweb@$safe" whatweb "$d/whatweb.txt" -- whatweb -a3 "$url"
  run_tool "httpx-fp@$safe" httpx "$d/httpx.txt" -- bash -c "echo '$url' | httpx -silent -title -tech-detect -server -status-code -no-color"

  local rl=$(( RATE > 0 ? RATE : 120 ))
  TT="$(effective_tt 600)" run_tool "nuclei@$safe" nuclei "$d/nuclei.txt" -- nuclei -u "$url" -severity info,low,medium,high,critical -rl "$rl" -o "$d/nuclei.txt"
  touch "$d/.done"
}

js_analysis() {
  local url="$1" d="$2" safe="$3"; local jd="$d/js"; mkdir -p "$jd"
  cat "$d/katana.txt" "$d/hakrawler.txt" 2>/dev/null | grep -iE '\.js($|\?)' | sort -u > "$jd/js_files.txt"
  [[ -s "$jd/js_files.txt" ]] || echo "$url" > "$jd/js_files.txt"

  if _tool_present linkfinder || [[ "$ASSUME_YES" == true ]]; then
    local lf="/opt/LinkFinder/linkfinder.py"; have linkfinder && lf="$(command -v linkfinder)"
    : > "$jd/linkfinder.txt"; local j
    while read -r j; do timeout 120 python3 "$lf" -i "$j" -o cli >> "$jd/linkfinder.txt" 2>>"$jd/linkfinder.txt.err" || true; done < "$jd/js_files.txt"
    [[ -s "$jd/linkfinder.txt" ]] && MANIFEST["linkfinder@$safe"]="ok" || MANIFEST["linkfinder@$safe"]="ok:empty"
  fi

  if [[ -f /opt/SecretFinder/SecretFinder.py ]]; then
    : > "$jd/secretfinder_raw.txt"; local j
    while read -r j; do timeout 120 python3 /opt/SecretFinder/SecretFinder.py -i "$j" -o cli >> "$jd/secretfinder_raw.txt" 2>>"$jd/secretfinder_raw.txt.err" || true; done < "$jd/js_files.txt"
    classify_secrets "$jd/secretfinder_raw.txt" "$jd"
    local h l; h="$(wc -l < "$jd/secrets_high.txt" 2>/dev/null | tr -d ' ')"; l="$(wc -l < "$jd/secrets_low.txt" 2>/dev/null | tr -d ' ')"
    MANIFEST["secretfinder@$safe"]="ok"; MANIFEST_DETAIL["secretfinder@$safe"]="${h} high, ${l} low confidence"
    [[ "${h:-0}" -gt 0 ]] && warn "[secrets] $safe: $h HIGH-confidence — verify manually!"
  else MANIFEST["secretfinder@$safe"]="skipped:not-installed"; fi
}

web_recon() {
  local total=$(( ${#LIVE_WEB_URLS[@]} + ${#LIGHT_WEB_URLS[@]} ))
  [[ "$total" -eq 0 ]] && { warn "No live web URLs."; return 0; }
  [[ "${#LIVE_WEB_URLS[@]}" -gt 0 ]] && mapfile -t LIVE_WEB_URLS < <(printf '%s\n' "${LIVE_WEB_URLS[@]}" | sort -u)
  [[ "${#LIGHT_WEB_URLS[@]}" -gt 0 ]] && mapfile -t LIGHT_WEB_URLS < <(printf '%s\n' "${LIGHT_WEB_URLS[@]}" | sort -u)
  section "WEB RECON — ${#LIVE_WEB_URLS[@]} full + ${#LIGHT_WEB_URLS[@]} light URL(s), concurrency=${CONCURRENCY}"
  sem_init "$CONCURRENCY"
  local url
  for url in "${LIVE_WEB_URLS[@]}"; do [[ -n "$url" ]] && sem_run web_recon_one "$url"; done
  for url in "${LIGHT_WEB_URLS[@]}"; do [[ -n "$url" ]] && sem_run web_recon_light_one "$url"; done
  sem_wait
}

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
emit_results_json() {
  local jf="$RUN/results.json"
  {
    echo "{"
    echo "  \"target\": \"$TARGET_DISPLAY\","
    echo "  \"type\": \"$TARGET_TYPE\","
    echo "  \"mode\": \"$MODE\","
    echo "  \"waf_detected\": $($WAF_PRESENT && echo true || echo false),"
    echo "  \"waf_name\": \"${WAF_NAME}\","
    echo "  \"waf_throttled\": $($WAF_THROTTLED && echo true || echo false),"
    echo "  \"duration_seconds\": $(( $(date +%s) - START_TS )),"
    echo "  \"tools\": ["
    local first=true k
    for k in "${!MANIFEST[@]}"; do
      $first || echo ","; first=false
      printf '    {"tool":"%s","status":"%s","duration":%s,"detail":"%s"}' \
        "$k" "${MANIFEST[$k]}" "${MANIFEST_DURATION[$k]:-0}" "$(echo "${MANIFEST_DETAIL[$k]:-}" | sed 's/"/\\"/g')"
    done
    echo; echo "  ]"; echo "}"
  } > "$jf"
  ok "results.json -> $jf"
}

generate_report() {
  section "REPORT"
  local rpt="$RUN/REPORT.md"; local dur=$(( $(date +%s) - START_TS )); local k
  {
    echo "# Reconnaissance Report"; echo
    echo "- **Target:** \`$TARGET_DISPLAY\`"
    echo "- **Type:** $TARGET_TYPE"
    echo "- **Mode:** $MODE"
    echo "- **WAF:** $($WAF_PRESENT && echo "Detected${WAF_NAME:+ ($WAF_NAME)}, WAF-aware profile$($WAF_THROTTLED && echo ', throttled mid-scan')" || echo 'Not detected')"
    echo "- **Duration:** $((dur/60))m $((dur%60))s"
    echo "- **Date:** $(date -u +'%Y-%m-%d %H:%M UTC')"
    [[ "$REDUCED_WORDLISTS" == true ]] && echo "- **WARNING — reduced wordlists:** some content lists were missing; coverage is partial."
    echo; echo "> Authorized testing only. WAF handling = detection + throttling/UA rotation. No exploitation."

    echo; echo "---"; echo "## 1. Execution manifest"
    echo; echo "Legend: \`ok\`=found data · \`ok:empty\`=ran, genuine no-result · \`skipped:*\`=not run · \`failed/timeout\`=attention."
    echo; echo "| Tool | Status | Time | Notes |"; echo "|------|--------|------|-------|"
    for k in $(printf '%s\n' "${!MANIFEST[@]}" | sort); do
      printf "| %s | %s | %ss | %s |\n" "$k" "${MANIFEST[$k]}" "${MANIFEST_DURATION[$k]:-0}" "${MANIFEST_DETAIL[$k]:-}"
    done

    echo; echo "## 2. Root-cause analysis (failures & gaps)"; echo
    local any=false
    for k in $(printf '%s\n' "${!MANIFEST[@]}" | sort); do
      case "${MANIFEST[$k]}" in ok|ok:*) continue;; esac
      any=true; echo "- **$k** — \`${MANIFEST[$k]}\`: ${MANIFEST_DETAIL[$k]:-no detail}"
      local ef="${MANIFEST_OUTFILE[$k]:-}.err"; [[ -s "$ef" ]] && echo "  - stderr: \`$(head -1 "$ef" 2>/dev/null | head -c 160)\`"
    done
    $any || echo "_No failures or skips — every attempted tool produced clean results._"

    echo; echo "## 3. Subdomains"
    if [[ -f "$RUN/subdomains/subdomains_confirmed.txt" ]]; then
      echo "Confirmed-live: **$(wc -l < "$RUN/subdomains/subdomains_confirmed.txt")** (from $(wc -l < "$RUN/subdomains/all_raw.txt" 2>/dev/null) raw, wildcard-filtered)."
      echo '```'; head -200 "$RUN/subdomains/subdomains_confirmed.txt"; echo '```'
    else echo "_Not performed._"; fi

    echo; echo "## 4. Network / ports"
    if [[ -f "$RUN/network/nmap_top.txt" ]]; then echo '```'; grep -E "open|Nmap scan report" "$RUN/network/nmap_top.txt" | head -100; echo '```'; else echo "_Not performed._"; fi

    echo; echo "## 5. Web findings"
    if compgen -G "$RUN/web/*/" >/dev/null; then
      local wd
      for wd in "$RUN/web"/*/; do
        [[ -d "$wd" ]] || continue
        echo; echo "### $(basename "$wd")"
        [[ -s "$wd/whatweb.txt" ]] && { echo "**Tech:**"; echo '```'; head -5 "$wd/whatweb.txt"; echo '```'; }
        if [[ -s "$wd/content/content_ranked.txt" ]]; then
          local conf; conf="$(wc -l < "$wd/content/content_confirmed.txt" 2>/dev/null | tr -d ' ')"
          echo "**Content (ranked by confidence, top 40):** ${conf} confirmed-live"
          echo '```'; grep -v '^#' "$wd/content/content_ranked.txt" | head -40; echo '```'
        fi
        [[ -s "$wd/js/linkfinder.txt" ]] && { echo "**JS endpoints:**"; echo '```'; sort -u "$wd/js/linkfinder.txt" | head -50; echo '```'; }
        [[ -s "$wd/js/secrets_high.txt" ]] && { echo "**HIGH-confidence secrets (verify manually):**"; echo '```'; cat "$wd/js/secrets_high.txt"; echo '```'; }
        [[ -s "$wd/js/secrets_low.txt" ]] && echo "_Low-confidence candidates: $(wc -l < "$wd/js/secrets_low.txt") (js/secrets_low.txt — mostly noise)._"
        [[ -s "$wd/nuclei.txt" ]] && { echo "**nuclei:**"; echo '```'; head -40 "$wd/nuclei.txt"; echo '```'; }
      done
    else echo "_Not performed._"; fi

    echo; echo "## 6. OSINT / passive"
    [[ -s "$RUN/passive/shodan.txt" ]] && { echo "### Shodan"; echo '```'; head -40 "$RUN/passive/shodan.txt"; echo '```'; }
    [[ -s "$RUN/passive/censys.txt" ]] && { echo "### Censys"; echo '```'; head -40 "$RUN/passive/censys.txt"; echo '```'; }
    [[ -f "$RUN/passive/waybackurls.txt" ]] && echo "- Wayback URLs: **$(wc -l < "$RUN/passive/waybackurls.txt")**"
    [[ -f "$RUN/passive/gau.txt" ]] && echo "- gau URLs: **$(wc -l < "$RUN/passive/gau.txt")**"
    [[ -f "$RUN/passive/google_dorks.md" ]] && { echo; cat "$RUN/passive/google_dorks.md"; }

    echo; echo "---"; echo "_Raw output + .err sidecars under \`$RUN/\`. Machine-readable: \`results.json\`._"
  } > "$rpt"
  sed -i 's/\r$//' "$rpt" 2>/dev/null || true
  ok "Report -> $rpt"
}

# ---------------------------------------------------------------------------
# Per-target driver
# ---------------------------------------------------------------------------
run_target() {
  local t="$1"; classify_one "$t"; TARGET_DISPLAY="$t"
  if ! in_scope "$HOST"; then err "OUT OF SCOPE: $HOST — skipping."; return; fi
  RUN="$OUTDIR/$(echo "$HOST" | tr '/:' '__')_$(date +%H%M%S)"
  mkdir -p "$RUN"/{waf,passive,network,web,subdomains,.manifest_records}; ok "Output: $RUN"
  reachability_check || { warn "Skipping $t (unreachable)."; return; }
  detect_waf
  LIVE_WEB_URLS=()
  LIGHT_WEB_URLS=()
  case "$MODE" in
    passive) passive_recon;;
    active)  subdomain_enum; case "$TARGET_TYPE" in domain|ip) port_scan; web_recon;; url) port_specific; web_recon;; esac;;
    combined) passive_recon; subdomain_enum; case "$TARGET_TYPE" in domain|ip) port_scan; web_recon;; url) port_specific; web_recon;; esac;;
  esac
  load_manifest_records "$RUN/.manifest_records"
  generate_report; emit_results_json
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  $DO_CHECK && { preflight_check; exit 0; }
  if [[ -n "$TARGET_FILE" ]]; then
    [[ -f "$TARGET_FILE" ]] || { err "Target file not found: $TARGET_FILE"; exit 1; }
    mapfile -t TARGETS < <(grep -vE '^\s*(#|$)' "$TARGET_FILE")
  elif [[ -n "$TARGET" ]]; then TARGETS=("$TARGET")
  else err "No target. Use -t <target>, -iL <file>, or --check."; exit 1; fi

  [[ -z "$OUTDIR" ]] && OUTDIR="./recon_$(date +%Y%m%d_%H%M%S)"; mkdir -p "$OUTDIR"
  authorization_gate; validate_wordlists; load_keys

  local t
  for t in "${TARGETS[@]}"; do
    section "TARGET: $t  ($(( ++i )) / ${#TARGETS[@]})"
    # reset per-target manifest so each report is self-contained
    MANIFEST=(); MANIFEST_DETAIL=(); MANIFEST_DURATION=(); MANIFEST_OUTFILE=()
    START_TS="$(date +%s)"
    run_target "$t"
  done
  section "DONE"; ok "All targets processed. Output root: $OUTDIR"
}

main "$@"
