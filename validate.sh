#!/usr/bin/env bash
###############################################################################
# lib/validate.sh  —  Accuracy / false-positive control layer
#   - wildcard DNS baseline
#   - soft-404 calibration
#   - httpx confirmation (live status, dedupe)
#   - secret classification (high/low confidence)
#   - concurrency semaphore for safe parallelism
###############################################################################

# ---- Concurrency semaphore (bash background jobs, capped) --------------------
# Usage:  sem_init <N>;  sem_run <cmd...>;  sem_wait
_SEM_FIFO=""
sem_init() {
  local n="${1:-4}"
  _SEM_FIFO="$(mktemp -u)"; mkfifo "$_SEM_FIFO"
  exec 9<>"$_SEM_FIFO"; rm -f "$_SEM_FIFO"
  local i; for ((i=0;i<n;i++)); do echo >&9; done
}
sem_run() {
  read -u 9                       # take a slot
  { "$@"; echo >&9; } &           # release on completion
}
sem_wait() { wait; }

# ---- Wildcard DNS detection --------------------------------------------------
# Returns 0 (wildcard present) and echoes the wildcard IP set to stdout, or 1.
detect_wildcard_dns() {
  local domain="$1" out="$2"
  local rnd="zz$(date +%s%N | md5sum | cut -c1-12).${domain}"
  local ips=""
  if have dnsx; then
    ips="$(echo "$rnd" | dnsx -silent -a -resp-only 2>/dev/null | sort -u)"
  else
    ips="$(getent hosts "$rnd" 2>/dev/null | awk '{print $1}' | sort -u)"
  fi
  if [[ -n "$ips" ]]; then
    echo "$ips" > "$out"
    warn "Wildcard DNS detected for $domain (random host resolved). Subdomain results will be filtered against this baseline."
    return 0
  fi
  return 1
}

# Filter a subdomain list, dropping any that resolve ONLY to wildcard IPs.
filter_wildcard() {
  local infile="$1" wildcard_ips="$2" outfile="$3"
  if [[ ! -s "$wildcard_ips" ]]; then cp "$infile" "$outfile"; return; fi
  : > "$outfile"
  local wc; wc="$(paste -sd'|' "$wildcard_ips")"
  if have dnsx; then
    # resolve each; keep host if it has at least one IP outside the wildcard set
    while read -r host; do
      [[ -z "$host" ]] && continue
      local hips; hips="$(echo "$host" | dnsx -silent -a -resp-only 2>/dev/null | sort -u)"
      [[ -z "$hips" ]] && continue
      if echo "$hips" | grep -qvE "^(${wc})$"; then echo "$host" >> "$outfile"; fi
    done < "$infile"
  else
    cp "$infile" "$outfile"
  fi
}

# ---- Soft-404 calibration ----------------------------------------------------
# Probes a guaranteed-nonexistent path. Echoes a calibration descriptor:
#   "status:<code>;size:<bytes>;words:<n>" for the bogus path.
# Content tools use this to filter (ffuf/ferox auto-calibrate; we also post-filter).
calibrate_soft404() {
  local url="$1"
  local bogus="${url%/}/zz_$(date +%s)_nonexistent_$(head -c4 /dev/urandom | xxd -p)"
  local tmpf; tmpf="$(mktemp /tmp/s404body.XXXXXX)"
  local resp; resp="$(curl -sk -o "$tmpf" -w '%{http_code}' --max-time 15 "$bogus" 2>/dev/null)"
  local size words
  size="$(wc -c < "$tmpf" 2>/dev/null | tr -d ' ')"
  words="$(wc -w < "$tmpf" 2>/dev/null | tr -d ' ')"
  rm -f "$tmpf"
  echo "status:${resp};size:${size};words:${words}"
}

# ---- Service-type triage for discovered ports ---------------------------------
# Decides whether an HTTP-flavored open port is a real content-serving web app
# (worth the full content-discovery battery) or a management/API protocol like
# WinRM/WSDAPI (worth only a fingerprint + nuclei pass). Appends the resulting
# URL into the LIVE_WEB_URLS or LIGHT_WEB_URLS array (both must be declared by
# the caller). Never silently drops a port — every http-flavored port lands in
# exactly one of the two queues.
classify_and_queue_port() {
  local port="$1" nmap_file="$2" host="$3"
  local line; line="$(grep -E "^${port}/tcp" "$nmap_file" 2>/dev/null | head -1)"

  # Only consider ports nmap identified as some http-family service.
  echo "$line" | grep -qiE "http|ssl/http" || return 0

  local url="http://${host}:${port}"
  echo "$line" | grep -qiE "^${port}/tcp\s+open\s+ssl" && url="https://${host}:${port}"

  # Known management/API protocols that ride on HTTP but have no content tree —
  # brute-forcing directories against these wastes time and produces noise.
  if echo "$line" | grep -qiE "wsdapi|winrm|microsoft-hyperv|wbem|jmx|rmi"; then
    LIGHT_WEB_URLS+=("$url")
    debug "Port $port classified as management/API ($line) -> light recon"
    return 0
  fi

  # Otherwise, do a quick live probe: does this look like real content?
  local tmpf; tmpf="$(mktemp /tmp/triage.XXXXXX)"
  local body_size title
  body_size="$(curl -sk --max-time 8 -o "$tmpf" -w '%{size_download}' "$url" 2>/dev/null)"
  title="$(grep -ioE '<title>[^<]*</title>' "$tmpf" 2>/dev/null | head -1)"
  rm -f "$tmpf"

  if [[ -z "$title" && "${body_size:-0}" -lt 200 ]]; then
    LIGHT_WEB_URLS+=("$url")
    debug "Port $port has no title and tiny body (${body_size:-0}b) -> light recon"
  else
    LIVE_WEB_URLS+=("$url")
    debug "Port $port looks like real content (title='${title:-none}', ${body_size:-0}b) -> full recon"
  fi
}

# ---- httpx confirmation layer ------------------------------------------------
# Takes a list of URLs/hosts, returns only confirmed-live with status+title.
# Writes a clean confirmed list and a json line file.
confirm_live() {
  local infile="$1" outdir="$2" label="$3"
  mkdir -p "$outdir"
  if [[ ! -s "$infile" ]]; then : > "$outdir/${label}_confirmed.txt"; return; fi
  if need httpx "httpx-confirm@${label}"; then
    httpx -l "$infile" -silent -status-code -title -tech-detect -no-color \
      -timeout 10 -retries 2 -o "$outdir/${label}_confirmed.txt" 2>/dev/null
    httpx -l "$infile" -silent -json -timeout 10 -retries 2 \
      -o "$outdir/${label}_confirmed.jsonl" 2>/dev/null
  else
    # fallback: curl each, keep ones returning any HTTP status
    : > "$outdir/${label}_confirmed.txt"
    while read -r u; do
      [[ -z "$u" ]] && continue
      local code; code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$u" 2>/dev/null)"
      [[ "$code" =~ ^[1-5][0-9][0-9]$ && "$code" != "000" ]] && echo "$u [$code]" >> "$outdir/${label}_confirmed.txt"
    done < "$infile"
  fi
}

# ---- Secret classification ---------------------------------------------------
# Reads raw secretfinder/grep output, classifies each candidate.
# HIGH = matches a known provider key format. LOW = generic high-entropy.
# Writes two files: secrets_high.txt, secrets_low.txt
classify_secrets() {
  local infile="$1" outdir="$2"
  mkdir -p "$outdir"
  : > "$outdir/secrets_high.txt"; : > "$outdir/secrets_low.txt"
  [[ ! -s "$infile" ]] && return

  python3 - "$infile" "$outdir" <<'PY'
import sys, re, math
infile, outdir = sys.argv[1], sys.argv[2]

# Known high-confidence provider patterns
HIGH = [
    ("AWS Access Key",     re.compile(r'AKIA[0-9A-Z]{16}')),
    ("AWS Secret Key",     re.compile(r'(?i)aws.{0,20}[\'"][0-9a-zA-Z/+]{40}[\'"]')),
    ("Google API Key",     re.compile(r'AIza[0-9A-Za-z\-_]{35}')),
    ("Google OAuth",       re.compile(r'ya29\.[0-9A-Za-z\-_]+')),
    ("Stripe Live Key",    re.compile(r'sk_live_[0-9a-zA-Z]{24,}')),
    ("Stripe Pub Key",     re.compile(r'pk_live_[0-9a-zA-Z]{24,}')),
    ("Slack Token",        re.compile(r'xox[baprs]-[0-9A-Za-z\-]{10,}')),
    ("GitHub PAT",         re.compile(r'ghp_[0-9A-Za-z]{36}')),
    ("GitHub Fine PAT",    re.compile(r'github_pat_[0-9A-Za-z_]{60,}')),
    ("Twilio SID",         re.compile(r'AC[0-9a-fA-F]{32}')),
    ("Twilio Key",         re.compile(r'SK[0-9a-fA-F]{32}')),
    ("Mailgun Key",        re.compile(r'key-[0-9a-zA-Z]{32}')),
    ("SendGrid Key",       re.compile(r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}')),
    ("Private Key Block",  re.compile(r'-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----')),
    ("JWT",                re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}')),
    ("Heroku Key",         re.compile(r'(?i)heroku.{0,20}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')),
]

def entropy(s):
    if not s: return 0.0
    from collections import Counter
    n=len(s); return -sum((c/n)*math.log2(c/n) for c in Counter(s).values())

hi, lo = [], []
seen=set()
with open(infile, errors='ignore') as f:
    for line in f:
        line=line.strip()
        if not line or line in seen: continue
        seen.add(line)
        matched=False
        for name, rx in HIGH:
            if rx.search(line):
                hi.append(f"[{name}] {line[:200]}")
                matched=True; break
        if matched: continue
        # generic candidate: long token-ish substrings with high entropy
        for tok in re.findall(r'[A-Za-z0-9+/=_\-]{20,}', line):
            if entropy(tok) >= 4.0 and not re.fullmatch(r'[0-9a-fA-F\-]{36}', tok):  # skip plain UUIDs
                lo.append(f"[entropy {entropy(tok):.1f}] {line[:200]}")
                break

with open(f"{outdir}/secrets_high.txt","w") as f: f.write("\n".join(hi))
with open(f"{outdir}/secrets_low.txt","w")  as f: f.write("\n".join(lo))
print(f"secrets: {len(hi)} high-confidence, {len(lo)} low-confidence", file=sys.stderr)
PY
}
