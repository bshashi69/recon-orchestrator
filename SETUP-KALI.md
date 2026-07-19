# Setup Guide — Kali Linux

This guide gets `recon.sh` fully working on a clean Kali install. Budget ~15 minutes, mostly tool installation.

> **Before you start:** this tool is for testing assets you own or are explicitly authorized to test. Set up a deliberate lab target (e.g. a VM running a deliberately vulnerable app, or your own staging host) to validate the install — don't point it at third-party systems.

---

## 1. Prerequisites

Kali ships with many of these already. Verify the basics:

```bash
# Core utilities (almost certainly present)
which bash curl wget git python3 jq nc 2>/dev/null

# Bash 4+ required (associative arrays). Kali has 5.x.
bash --version | head -1
```

If `jq` is missing:
```bash
sudo apt-get update && sudo apt-get install -y jq
```

---

## 2. Clone the repository

```bash
git clone https://github.com/<you>/recon-orchestrator.git
cd recon-orchestrator
chmod +x recon.sh
```

---

## 3. Install apt-based tools

These come from Kali's repos:

```bash
sudo apt-get update
sudo apt-get install -y \
  nmap \
  masscan \
  whatweb \
  nikto \
  feroxbuster \
  gobuster \
  dirsearch \
  amass \
  findomain \
  seclists \
  jq \
  gowitness
```

| Tool | Role |
|---|---|
| nmap | Port/service scanning, WAF NSE scripts |
| masscan | Fast port sweeps |
| whatweb | Web tech fingerprinting |
| nikto | Web server checks |
| feroxbuster / gobuster / dirsearch | Content discovery (3 of the 4) |
| amass / findomain | Subdomain enumeration |
| seclists | **Wordlists** — required for full content coverage |
| gowitness | Screenshots |

---

## 4. Install Go and Go-based tools

Several modern recon tools (ProjectDiscovery suite, tomnomnom utilities) install via Go.

### 4a. Install Go

```bash
sudo apt-get install -y golang-go
go version    # confirm it works
```

### 4b. Set up your PATH

Go installs binaries to `~/go/bin`. **This must be on your PATH** or the script won't find these tools:

```bash
echo 'export PATH=$PATH:$HOME/go/bin' >> ~/.zshrc   # Kali default shell is zsh
source ~/.zshrc
# (if you use bash: append to ~/.bashrc instead)
```

### 4c. Install the tools

```bash
# ProjectDiscovery suite
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# tomnomnom + others
go install github.com/ffuf/ffuf/v2@latest
go install github.com/tomnomnom/assetfinder@latest
go install github.com/tomnomnom/waybackurls@latest
go install github.com/tomnomnom/anew@latest
go install github.com/tomnomnom/gf@latest
go install github.com/lc/gau/v2/cmd/gau@latest
go install github.com/hakluke/hakrawler@latest
go install github.com/d3mondev/puredns/v2@latest
```

> **Note on httpx:** Kali also packages an unrelated `httpx` (a Python HTTP library CLI). The script wants ProjectDiscovery's httpx. Installing via Go to `~/go/bin` and putting that *first* on your PATH avoids the conflict. Verify with `httpx -version` — it should show ProjectDiscovery output.

### 4d. Initialize nuclei templates

```bash
nuclei -update-templates
```

---

## 5. Install pip-based tools

```bash
# wafw00f (WAF detection) and arjun (parameter discovery)
pipx install wafw00f arjun
# or, if pipx isn't available:
pip install --break-system-packages wafw00f arjun
```

---

## 6. Install the JS-analysis tools (git-based)

LinkFinder and SecretFinder install to `/opt`:

```bash
# LinkFinder — JS endpoint extraction
sudo git clone https://github.com/GerbenJavado/LinkFinder /opt/LinkFinder
cd /opt/LinkFinder && sudo pip install --break-system-packages -r requirements.txt && cd -

# SecretFinder — JS secret hunting
sudo git clone https://github.com/m4ll0k/SecretFinder /opt/SecretFinder
cd /opt/SecretFinder && sudo pip install --break-system-packages -r requirements.txt jsbeautifier && cd -
```

The script looks for these at `/opt/LinkFinder/linkfinder.py` and `/opt/SecretFinder/SecretFinder.py`.

---

## 7. Configure API keys (optional)

Shodan and Censys enrich passive recon but need free API keys.

```bash
mkdir -p ~/.config/recon
cp keys.env.example ~/.config/recon/keys.env
$EDITOR ~/.config/recon/keys.env
```

Fill in:
```bash
SHODAN_API_KEY="your_key_here"          # https://account.shodan.io
CENSYS_API_ID="your_id_here"            # https://search.censys.io/account/api
CENSYS_API_SECRET="your_secret_here"
```

If you skip this, those two steps are cleanly recorded as `skipped:no-key` in the report — nothing breaks.

---

## 8. Verify the install

Run the built-in preflight audit:

```bash
./recon.sh --check
```

You'll get a category-by-category list of present (`OK`) vs missing (`--`) tools, plus a wordlist check. Aim for all green; anything missing degrades that category but won't crash the run.

Expected output shape:
```
========== PREFLIGHT TOOL AUDIT ==========
[probe]
  OK nmap
  OK httpx
  ...
[content]
  OK ffuf
  OK feroxbuster
  ...
Summary: 28 present, 0 missing.
Wordlists:
  OK WL_FFUF (62847 lines)
  ...
```

---

## 9. First run

Validate end-to-end against a target you're authorized to test, starting passive (lowest impact):

```bash
./recon.sh -t your-lab-target.example --mode passive
```

Then check the generated `recon_<timestamp>/<host>_<time>/REPORT.md`. Confirm the execution manifest shows tools running and the report renders cleanly. Once you're happy, try `--mode active` or `combined`.

---

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `command not found` for subfinder/httpx/ffuf/etc. | `~/go/bin` not on PATH. Re-do step 4b, open a new shell. |
| `httpx` behaves oddly / wrong output | PATH conflict with the Python httpx package. Ensure `~/go/bin` is *before* `/usr/bin` in PATH; check `which httpx`. |
| Report shows `failed:rcN` for an nmap/masscan scan with "needs root" | Some scan types need privileges. Run those with `sudo`, or the script will note it in root-cause analysis. |
| Many tools show `skipped:not-installed` after `-y` | Install logs are in `/tmp/install_<tool>.log`. Usually a missing Go PATH or apt package name. |
| `WARNING — reduced wordlists` in the report | SecLists not found. `sudo apt-get install -y seclists`, then confirm paths with `./recon.sh --check`. |
| `failed:rcN` with "401/invalid api key" for Shodan/Censys | Bad or expired key in `~/.config/recon/keys.env`. |
| nuclei finds nothing / errors on templates | Run `nuclei -update-templates`. |
| A tool hangs the run | It won't — `run_tool` enforces a timeout. A slow tool shows as `timeout`; raise it with `--timeout <seconds>` if legitimately needed. |

For how the pipeline works and how to read the report's diagnostics, see [ARCHITECTURE.md](ARCHITECTURE.md). For all flags and usage patterns, see [USAGE.md](USAGE.md).
