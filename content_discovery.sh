#!/usr/bin/env bash
###############################################################################
# lib/content_discovery.sh — Differentiated content discovery (strategy A)
#
#   Each tool runs a DIFFERENT wordlist/technique so findings are
#   complementary, not redundant. Results are merged, each path re-confirmed
#   with httpx, and RANKED by confidence:
#       confidence = (#tools that found it) + (httpx confirms live ? bonus)
###############################################################################

# Wordlist assignment — each tool gets a distinct list/technique.
# Falls back gracefully if a list is missing (handled by validate_wordlists).
#
#   content_discovery <url> <content_dir> <user_agent> <safe_host_id>
#
# safe_host_id MUST be the caller's per-host identifier (e.g. "192.168.1.5_8080"),
# NOT derived from $d — every host's content dir is literally named "content",
# so $(basename "$d") collides across every host and silently merges all of
# their manifest entries into one. That was a real bug: with 24 hosts running
# in parallel, all 24 ffuf calls shared the key "ffuf@content", so only one
# host's result ever survived in the final report.
content_discovery() {
  local url="$1" d="$2" ua="$3" safe="${4:-$(basename "$d")}"
  local rl="${RATE:-0}" th="${THREADS:-40}"
  mkdir -p "$d"

  # Calibrate soft-404 first (shared across tools)
  local cal; cal="$(calibrate_soft404 "$url")"
  echo "$cal" > "$d/soft404_calibration.txt"
  local s404_size; s404_size="$(echo "$cal" | sed -n 's/.*size:\([0-9]*\).*/\1/p')"
  local s404_status; s404_status="$(echo "$cal" | sed -n 's/.*status:\([0-9]*\).*/\1/p')"
  log "[content] soft-404 baseline: status=$s404_status size=$s404_size"

  local fs_filter=""
  [[ "$s404_status" == "200" && -n "$s404_size" && "$s404_size" -gt 0 ]] && fs_filter="$s404_size"

  # --- Tool 1: ffuf — broad raft-large directories ---
  local wl_ffuf="${WL_FFUF}"
  if [[ -f "$wl_ffuf" ]]; then
    local ffuf_args=(-u "${url%/}/FUZZ" -w "$wl_ffuf" -H "User-Agent: $ua"
                     -t "$th" -mc 200,204,301,302,307,401,403,405 -ac -o "$d/ffuf.json" -of json)
    [[ "$rl" -gt 0 ]] && ffuf_args+=(-rate "$rl")
    [[ -n "$fs_filter" ]] && ffuf_args+=(-fs "$fs_filter")
    TT="$(effective_tt 900)" run_tool "ffuf@$safe" ffuf "$d/ffuf.json" -- ffuf "${ffuf_args[@]}"
  fi

  # --- Tool 2: feroxbuster — recursive spidering, files+dirs ---
  local wl_ferox="${WL_FEROX}"
  if [[ -f "$wl_ferox" ]]; then
    local fx_args=(-u "$url" -w "$wl_ferox" -A -d 2 -t "$th" -q
                   -x php,asp,aspx,jsp,html,js,txt,bak --filter-status 404 -o "$d/feroxbuster.txt")
    [[ "$rl" -gt 0 ]] && fx_args+=(--rate-limit "$rl")
    TT="$(effective_tt 1200)" run_tool "feroxbuster@$safe" feroxbuster "$d/feroxbuster.txt" -- feroxbuster "${fx_args[@]}"
  fi

  # --- Tool 3: gobuster — common list with extension permutations ---
  # gobuster does its OWN wildcard/soft-404 probe before scanning, and aborts
  # entirely ("the server returns a status code that matches the provided
  # options for non existing urls") if that probe's response looks "valid".
  # We already calibrated the real soft-404 signature above — pass it via
  # --exclude-length so gobuster's own check doesn't trip on the same thing
  # ffuf is already filtering for, instead of refusing to run at all.
  local wl_gob="${WL_GOBUSTER}"
  if [[ -f "$wl_gob" ]]; then
    local gb_args=(dir -u "$url" -w "$wl_gob" -a "$ua" -t "$th" -q
                   -x php,html,txt,bak,old,zip,config -o "$d/gobuster.txt")
    [[ -n "$s404_size" && "$s404_size" -gt 0 ]] && gb_args+=(--exclude-length "$s404_size")
    TT="$(effective_tt 900)" run_tool "gobuster@$safe" gobuster "$d/gobuster.txt" -- gobuster "${gb_args[@]}"
  fi

  # --- Tool 4: dirsearch — its curated wordlist, distinct angle ---
  if _tool_present dirsearch || [[ "${ASSUME_YES:-false}" == true ]]; then
    local ds_args=(-u "$url" --user-agent "$ua" -q --format plain -o "$d/dirsearch.txt")
    [[ "$rl" -gt 0 ]] && ds_args+=(--delay "$(awk "BEGIN{print 1/$rl}" 2>/dev/null || echo 0)")
    TT="$(effective_tt 900)" run_tool "dirsearch@$safe" dirsearch "$d/dirsearch.txt" -- dirsearch "${ds_args[@]}"
  fi

  # --- Merge + rank by confirmation ---
  rank_content_findings "$url" "$d" "$safe"
}

# Normalize each tool's output to bare paths, count agreement, confirm with httpx.
rank_content_findings() {
  local url="$1" d="$2" safe="${3:-$(basename "$d")}"
  local tmp="$d/_paths_raw.txt"; : > "$tmp"

  # ffuf json -> urls
  if [[ -s "$d/ffuf.json" ]] && have jq; then
    jq -r '.results[]?.url // empty' "$d/ffuf.json" 2>/dev/null >> "$tmp"
  elif [[ -s "$d/ffuf.json" ]]; then
    grep -oE '"url":"[^"]+"' "$d/ffuf.json" 2>/dev/null | cut -d'"' -f4 >> "$tmp"
  fi
  # feroxbuster -> urls (lines contain full URL)
  [[ -s "$d/feroxbuster.txt" ]] && grep -oE 'https?://[^ ]+' "$d/feroxbuster.txt" 2>/dev/null >> "$tmp"
  # gobuster -> "/path (Status: 200)" -> build full url
  if [[ -s "$d/gobuster.txt" ]]; then
    awk -v b="${url%/}" '{p=$1; if(p ~ /^\//) print b p}' "$d/gobuster.txt" 2>/dev/null >> "$tmp"
  fi
  # dirsearch -> contains full url usually
  [[ -s "$d/dirsearch.txt" ]] && grep -oE 'https?://[^ ]+' "$d/dirsearch.txt" 2>/dev/null >> "$tmp"

  # Normalize (strip trailing slashes dupes, fragments)
  sed -E 's/#.*$//; s#/+$##' "$tmp" | sed '/^$/d' | sort > "$d/_paths_norm.txt"

  # Count agreement (how many lines == same url across tools)
  sort "$d/_paths_norm.txt" | uniq -c | sort -rn \
    | awk '{cnt=$1; $1=""; sub(/^ /,""); print cnt"\t"$0}' > "$d/_paths_counted.txt"

  # Confirm uniques live with httpx, capture status+size
  cut -f2 "$d/_paths_counted.txt" | sort -u > "$d/_uniq_urls.txt"
  if [[ -s "$d/_uniq_urls.txt" ]]; then
    if need httpx "httpx-content@$safe"; then
      httpx -l "$d/_uniq_urls.txt" -silent -status-code -content-length -no-color \
        -timeout 10 -o "$d/_confirmed.txt" 2>/dev/null
    else
      : > "$d/_confirmed.txt"
      while read -r u; do
        local sc; sc="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$u" 2>/dev/null)"
        [[ "$sc" =~ ^[1-5][0-9][0-9]$ && "$sc" != 000 ]] && echo "$u [$sc]" >> "$d/_confirmed.txt"
      done < "$d/_uniq_urls.txt"
    fi
  fi

  # Build ranked, human-readable master file
  {
    echo "# Content findings (ranked by confidence)"
    echo "# confidence = tools_agreeing + (httpx_confirmed ? 2 : 0)"
    echo "# columns: CONFIDENCE  TOOLS_AGREE  CONFIRMED  URL  [STATUS]"
    echo
    while IFS=$'\t' read -r cnt u; do
      [[ -z "$u" ]] && continue
      local confirmed="no" statusinfo=""
      if grep -qF "$u" "$d/_confirmed.txt" 2>/dev/null; then
        confirmed="yes"
        statusinfo="$(grep -F "$u" "$d/_confirmed.txt" | head -1 | grep -oE '\[[0-9]+\]' | head -1)"
      fi
      local conf=$cnt
      [[ "$confirmed" == yes ]] && conf=$((cnt + 2))
      printf "%d\t%d\t%s\t%s\t%s\n" "$conf" "$cnt" "$confirmed" "$u" "$statusinfo"
    done < "$d/_paths_counted.txt" | sort -rn
  } > "$d/content_ranked.txt"

  # Clean merged list (just confirmed-live URLs) for downstream use
  awk -F'\t' '$3=="yes"{print $4}' "$d/content_ranked.txt" 2>/dev/null | sort -u > "$d/content_confirmed.txt"

  local total confirmed
  total="$(grep -c $'\t' "$d/content_ranked.txt" 2>/dev/null)"; total="${total:-0}"
  confirmed="$(wc -l < "$d/content_confirmed.txt" 2>/dev/null | tr -d ' ')"
  ok "[content] $safe: ${total} unique paths, ${confirmed} confirmed-live."

  # tidy temp files
  rm -f "$d"/_paths_raw.txt "$d"/_paths_norm.txt "$d"/_uniq_urls.txt
}
