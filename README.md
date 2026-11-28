# Saber

Active pentesting orchestration toolkit. **OFFENSIVE SECURITY TOOL.**

## ⚠️ Legal & responsibility

Use Saber **only** against systems you own or are explicitly authorized to test
in writing. Unauthorized use may violate local law — in Indonesia, UU ITE
Pasal 30/33. **The operator bears full responsibility for every action executed
by this tool.** Saber logs actions, but logging is not consent.

Phases 0–5 (foundation, recon, vuln scan, exploitation, LLM triage, reporting)
— complete and verified end-to-end (exploit tested live against a real
msfrpcd in WSL2). Triage and reporting are pure-Python and need no daemon.
Phase 5 adds twenty-three tool integrations and audit modules — nmap, nikto,
gobuster, webexplore, xray, ghrecon, sqlmap, php2shell, capture (tshark),
mimikatz, and burp (Burp Suite Pro REST API), plus pure-Python modules ctlogs,
probe, rdns, routeros, wpauth, wpa, hashcrack, webverify, wireless,
accesscontrol, and a WSL2 bridge for hydra — each wrapped as a scope-gated
plugin with the same `risk_level` contract and hermetic tests. The Google VRP
engagement Fase 7 added `sessionrpc` (authenticated single-delta replay +
CORS classification) and `cdpcapture` (browser-session harvest via CDP).

| `saber/plugins/exploit.py` | Metasploit orchestration via msfrpcd — launch modules, collect sessions, run post-ex commands |
| `saber/core/msf.py` | Injectable Metasploit RPC client (pymetasploit3), fail-fast on daemon down |
| `saber/core/net.py` | Injectable network layer (DNS / TCP / TLS), hermetic tests |
| `saber/core/registry.py` | Plugin registry; modules self-register on import |
| `saber/core/scope.py` | **Hard** scope gate: any target whose resolved addresses fall outside `allow` or inside `deny` is refused, before any traffic is sent |
| `saber/core/config.py` | Guardrail config, all **soft** by operator decision (warn, never block, fully configurable) |
| `saber/core/evidence.py` | SQLite append-only audit log + signed findings (sha256 evidence hash) |
| `saber/core/plugin.py` | Module contract: `run(targets, ctx) → results`, `risk_level ∈ {passive, active, exploit}` |
| `saber/plugins/triage.py` | LLM triage — ranks recorded findings by real exploitability; deterministic severity fallback when the model is down |
| `saber/core/llm.py` | Injectable OpenAI-compatible chat client (stdlib urllib, no dependency); API key from env, never logged |
| `saber/core/report.py` | Engagement report builder — Markdown + JSON, sha256 evidence hashes for chain of custody |
| `saber/cli/app.py` | `init`, `check`, `scan`, `guardrail-report`, `report` commands |
| `saber/core/binary.py` | Generic external binary resolver + subprocess runner (arg → env → `tools/` → PATH) |
| `saber/core/http.py` | Injectable HTTP provider (urllib) for API-driven plugins — ghrecon, burp |
| `saber/plugins/nmap.py` … `burp.py` | Eleven phase-5 tool wrappers — nmap, nikto, gobuster, webexplore, xray, ghrecon, sqlmap, php2shell, capture, mimikatz, burp |
| `saber/plugins/rdns.py` | Passive rDNS enrichment — hostname lookup per IP/CIDR via ip.thc.org (throttled to the service limit) |

## Guardrail policy

By the operator's explicit decision, **all guardrails are soft**: they emit
warnings at startup and can be disabled in `saber.yaml`. This was chosen with
full acknowledgment of the risk.

**The scope gate is the exception — it is hard and cannot be disabled.** Running
an active test against an out-of-scope address is never a configuration option.

Documented consequence of IP-based scope: **any hostname that resolves into an
allowed CIDR is in scope, regardless of its name.** Operators are responsible
for the CIDRs they list — a DNS rebinding or attacker-controlled record inside a
trusted range will pass the gate.

## Hardening knobs (added November 2026)

Five gaps were closed after a review of the tool's edges — the places where a
client engagement actually breaks, as opposed to the architecture.

| Knob | Default | What it does |
|---|---|---|
| `guardrails.scan.max_expand_hosts` (or `--max-hosts`) | `2048` | Refuses a CIDR that would put more than N hosts in one run. A mistyped `/8` is 16.7M targets, 16.7M scope checks and 16.7M audit rows — it used to just try. |
| `guardrails.tools.verify` | `warn` | `off` / `warn` / `require` checksum policy for executables and Python scripts under `tools/`. Enforced inside `core/binary.run_binary`, the single choke point every shell-out plugin passes through. |
| `guardrails.llm.allow_remote` / `redact_remote` | `false` / `true` | Triage may only talk to a non-loopback model when explicitly allowed, and the prompt is redacted (IPs, hostnames, tokens → `<ip:1>`, `<host:2>`, …) with a local placeholder map to restore the answer. |
| `modules.cdpcapture.encrypt` | `false` | Capture files (live session cookies) are always written `0600`/`0700`; set this to also encrypt them. Needs the optional `cryptography` package — missing library or missing `SABER_CAPTURE_KEY` is a hard error, never a silent plaintext fallback. |
| Evidence DB | — | `saber.db` and its `-journal`/`-wal` siblings are tightened to owner-only on POSIX at creation. |

### Tooling that goes with them

```bash
# readiness check: deps, scope, tools, checksums, db perms, egress, plugins
python -m saber doctor

# pin bundled executables and Python scripts, then verify (offline)
python -m saber tools lock
python -m saber tools verify --strict
```

`tools.lock.json` is meant to be committed: it records the shipped executables
and Python scripts and is what `verify` compares against. Under `require`, a
mismatch or unknown verification mode stops execution rather than silently
falling back to a weaker policy.

### IPv6

The scope gate resolves and matches IPv6 the same way it does IPv4 now. Before
this pass, `[2001:db8::5]:443` normalized to `'['`, which was unresolvable and
therefore denied — fail-closed, but it made every IPv6 engagement impossible
without saying so.

### Plugin discovery

`python -m saber` imports every module in `saber/plugins` instead of walking a
hand-written `_MODULES` list. Two plugins (`php2shell`, `php2shell-defend`) were
already in the repo and unreachable because nobody had added them to that list —
their own tests passed, since tests import the module directly.

### Packaging

`pyproject.toml` adds the missing package metadata, `saber` console script, and
the `testpaths` setting that keeps `pytest` from descending into `tools/`
(vendored sqlmap/nmap test suites) when run from the repo root. Optional extra:
`pip install -e '.[crypto]'` for capture encryption.

CI now runs on `windows-latest` as well as Ubuntu. Windows is where the tool is
actually developed, and the Linux-only matrix could not see `.exe` resolution,
subprocess quoting, or the temp-directory ACL failure that turned 854 tests into
`PermissionError` locally while CI stayed green.

## Usage

Engagement data (scope files, `saber.yaml`, `saber.db`, reports) lives outside this repo in a sibling `saber-engagements/<name>/` directory — see `CARA_PAKAI.md`. The examples below run from the repo root and point at `../saber-engagements/<name>/`.

```bash
# 1. Create an engagement (data lives outside the repo — a sibling folder)
python -m saber init --scope-file ../saber-engagements/myclient/scope.yaml

# 2. Verify a target (no traffic sent)
python -m saber check 10.10.14.1 --scope-file ../saber-engagements/myclient/scope.yaml

# 3. Review guardrail state
python -m saber guardrail-report

# 4. Recon + vuln scan (phases 0-2)
python -m saber scan 10.10.14.1 --scope-file ../saber-engagements/myclient/scope.yaml --db ../saber-engagements/myclient/saber.db
python -m saber scan 10.10.14.1 --scope-file ../saber-engagements/myclient/scope.yaml --db ../saber-engagements/myclient/saber.db --modules recon,vulnscan --dry-run

# 5. Triage findings via LLM, then generate the report
python -m saber scan 10.10.14.1 --scope-file ../saber-engagements/myclient/scope.yaml --db ../saber-engagements/myclient/saber.db --modules vulnscan,triage
python -m saber report --scope-file ../saber-engagements/myclient/scope.yaml --db ../saber-engagements/myclient/saber.db --outdir ../saber-engagements/myclient/reports

# 6. Exploit (needs msfrpcd in WSL2 — see the Metasploit section below)
python -m saber scan 10.10.14.1 --scope-file ../saber-engagements/myclient/scope.yaml --db ../saber-engagements/myclient/saber.db --config-file ../saber-engagements/myclient/saber.yaml --modules exploit
```

Full reference — every command, every option, every module's risk level and
dependencies — in [`docs/reference.md`](docs/reference.md). Copy
[`config/saber.yaml.example`](config/saber.yaml.example) to `saber.yaml` to
see every config key with comments.

### LLM triage (phase 4)

`triage` reads findings already recorded in `saber.db`, asks the configured
model to rank them by real exploitability, and writes the ranking back with a
rationale per finding. It is passive — no target traffic. It runs in the normal
module list:

```bash
python -m saber scan 10.10.14.1 --scope-file ../saber-engagements/myclient/scope.yaml --modules vulnscan,triage
```

The endpoint defaults to the **local muskun API** (`http://127.0.0.1:8642/v1`,
an OpenAI-compatible gateway on this host; point `llm_base_url` at any other
OpenAI-compatible endpoint in `saber.yaml` instead) so finding data does not
leave the box by default. If the gateway is unreachable, triage logs
`triage.llm_failed` and falls back to deterministic ranking — the run never
fails because the model is down. Override in `saber.yaml`:

```yaml
modules:
  triage:
    llm_base_url: "http://127.0.0.1:8642/v1"
    llm_model: "hermes-agent"
    llm_api_key_env: "API_SERVER_KEY"   # env var name, not the key itself
    llm_timeout_sec: 60
    llm_max_tokens: 2048
```

Set the key in the environment, never in the config file:

```bash
export API_SERVER_KEY=***
```

**Fallback contract:** if the model is unreachable, returns non-JSON, or drops
a finding, triage degrades to deterministic severity ordering and says so in
its output and the audit log — the engagement never loses its prioritized
output, and a hallucinating model cannot silently corrupt the ranking.

**Data note:** findings describe the target's real weaknesses. Sending them to
a hosted LLM is exfiltration of engagement data. The default points at a local
server for this reason; the endpoint used is recorded in the audit log on every
run.

### Engagement report (phase 5)

```bash
python -m saber report --scope-file ../saber-engagements/myclient/scope.yaml --outdir ../saber-engagements/myclient/reports
```

Writes `reports/report.md` (human-readable: summary → triage ranking → raw
findings) and `reports/report.json` (same structure, machine-readable). Every
finding carries its sha256 evidence hash so a printed finding can be verified
against `saber.db` — chain of custody. The command fails with exit 2 if the
evidence database does not exist.

### FlowAudit report (client-facing)

```bash
python -m saber report --outdir ../saber-engagements/myclient/reports --style flowaudit
# Bukti penutupan (bukti fix klien) — bandingkan dengan run sebelumnya:
python -m saber report --outdir ../saber-engagements/myclient/reports_v2 --style flowaudit \
    --prev ../saber-engagements/myclient/reports/report.json
```

`--style flowaudit` renders `reports/report_flowaudit.md` — the client-facing
audit format: verdict (release-ready / blocked / pending) → one top fix →
backlog table P0/P1/P2 (critical→P0, high→P1, everything else→P2) →
copy-paste remediation per finding class → "what is already correct" (modules
that ran clean) → rerun diff (closed/new/still-open keyed by
module+target+title, not DB id) → health score trend (100 − critical 25 /
high 10 / medium 4 / low 1 / info 0). The anchored-outcome section is
deliberately a manual fill-in — saber does not model business flows.
`report.json` is still written so it can serve as `--prev` for the next run.

### Telegram notifications (opt-in)

Set `modules.notify.notify_telegram: true` in `saber.yaml` and export
`TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID` in the environment (the config
carries only the env var names, never the values). At the end of every
`scan`, findings at/above `notify_min_severity` (default `critical`) are
pinged to the chat — one message per finding, deduped per engagement
database, so a re-run stays quiet while a fresh engagement starts clean. A
failed send is never marked as notified (the next run retries) and a
notification error never fails the scan. The pattern is lifted from the
Mata Elang alert bridge: stdlib urllib only, no new dependencies.

### Nuclei binary

`vulnscan` shells out to the external `nuclei` binary. Resolve order:
`binary=` arg → `NUCLEI_BINARY` env → `./tools/nuclei.exe` → PATH.

Download (one-time):

```bash
curl -sL -o nuclei.zip https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip
python -c "import zipfile; zipfile.ZipFile('nuclei.zip').extractall('tools')"
./tools/nuclei.exe -version
```

### External tool binaries (phase 5 modules)

Every phase-5 module resolves its tool the same way as `vulnscan`:
`binary=` config → `<TOOL>_BINARY` env → `./tools/<bundled path>` → PATH.
Missing binary records a `binary.missing` audit entry and returns an
actionable error — the module never crashes the run.

`tools/fetch_tools.py` stages them in one go (gitignored, so nothing
accidentally ships):

```bash
.venv/Scripts/python.exe tools/fetch_tools.py            # fetch all
.venv/Scripts/python.exe tools/fetch_tools.py --only nmap,wireshark
.venv/Scripts/python.exe tools/fetch_tools.py --list     # what + where
```

| Module | Tool | How it is staged |
|---|---|---|
| `nmap` | nmap 7.99 | NSIS installer extracted into `tools/nmap` (no install, no UAC) |
| `nikto` | nikto (Perl) | source zip from `sullo/nikto@main` — needs `perl` on PATH |
| `gobuster` | gobuster 3.8 | release zip |
| `webexplore` | none | pure-Python crawler |
| `xray` | chaitin/xray 1.9 | release zip |
| `ghrecon` | none | GitHub API only; set `SABER_GITHUB_TOKEN` for rate limit + code search |
| `sqlmap` | sqlmap | source zip — runs via the venv interpreter; POST form bodies via `modules.sqlmap.data` |
| `php2shell` | php2shell 1.3.0 | repo copy (aarsaputra/php2shell, GPL-3.0) — `php2shell.py` + `lib/` staged into `tools/php2shell` (gitignored, re-copy from the repo to update); runs via the venv interpreter, `curl_cffi` optional |
| `php2shell-defend` | none | pure-Python passive audit (PHP version/SAPI vs the 21 Oct 2026 advisory); detection rules staged under `tools/php2shell-detect` (ikow/php2shell-poc, MIT + NCSC-NL guidance) — see `docs/php2shell-defend/README.md` |
| `wpauth` | none | pure-Python audit permukaan otentikasi WordPress (port dari tooltest) — 1 request per surface, tanpa biner |
| `wpa` | none | pure-stdlib offline WPA/WPA2-PSK handshake crack (PBKDF2/PRF/MIC, pcap 802.11 + hccapx parser, aircrack-compatible); emits hc22000 lines for hashcat follow-up |
| `hashcrack` | optional hashcat | offline hash identification + dictionary attack (md5/sha1/sha2/ntlm incl. a pure-Python MD4) + ZIP recovery + optional hashcat GPU bridge |
| `webverify` | none | pure-Python non-destructive PoC verification (SQLi error/boolean/time, reflected XSS, CMDi, LFI, open redirect) — port dari tooltest |
| `wireless` | netsh (Windows) | read-only WiFi site survey: interfaces, nearby networks (OPEN/WEP flagged), saved profiles |
| `accesscontrol` | none | pure-Python broken access control / IDOR audit: unauthenticated resource fetch, object-reference tampering (id+-1, uuid swap), admin-path vertical probe with soft-404 control — session cookie via env var only |
| `sessionrpc` | none | pure-Python authenticated single-delta replay of cURL captures (origin/authstrip/attacker/preflight/simple/orignull/tokenleak) with CORS/auth classification — born from the Google VRP engagement Fase 7; response bodies never recorded (one controlled exception: `tokenleak` reports matched session-token *names* only, never values), hard request budget, scope-gated on the capture's own URL; `orignull` = sandboxed-iframe opaque-origin vector; `tokenleak` = Fase 9 verbatim replay of the operator's own capture to find which endpoint returns a gsessionid-class identifier in its body |
| `cdpcapture` | websocket-client | pure-Python browser-session harvest via Chrome DevTools Protocol: navigates pages in the operator's dedicated test Chrome (0 crafted requests — observation of normal browsing), captures replayable authenticated RPC requests as cURL files, synthesizes the Cookie header from `Network.getAllCookies` when the extraInfo event loses the CDP race. Companion producer for `sessionrpc` — born from the same engagement |
| `hydra` | THC-Hydra | **WSL2** — no Windows build exists; `sudo apt install -y hydra` inside WSL once. The committed `tools/hydra/hydra_wsl.py` bridge runs it from Windows (wordlist paths remapped to `/mnt/…`) |
| `capture` | tshark 4.4 | Wireshark portable build extracted into `tools/wireshark` (no install); needs Npcap + admin at runtime |
| `mimikatz` | mimikatz | **manual** — Defender quarantines the archive on download. Fetch it yourself and set `modules.mimikatz.binary` |
| `burp` | Burp Pro | not downloaded — start Burp with its REST API listener and set `SABER_BURP_API_KEY` |
| `routeros` | none | read-only MikroTik RouterOS config audit — speaks the RouterOS API itself (TCP 8728 / TLS 8729), `/login` + `/print` sentences only, no write path; ports the Sara checks |
| `rdns` | none | passive rDNS enrichment — hostname lookup per IP/CIDR via ip.thc.org (throttled to the service limit) |

`gobuster` also needs a wordlist (`modules.gobuster.wordlist`) — none is
bundled on purpose.

### Metasploit / msfrpcd (exploit module)

`exploit` drives the Metasploit RPC daemon. Metasploit is **not** in Ubuntu's
default apt repos (only as a snap, which needs systemd and is fragile in
WSL2); use the official Rapid7 repo instead. Once, in WSL2:

```bash
# WSL2 (Ubuntu-22.04) — as root
gpg --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys C048F0B49DEEC457
gpg --export C048F0B49DEEC457 \
  | tee /etc/apt/trusted.gpg.d/metasploit.asc >/dev/null
echo 'deb https://apt.metasploit.com/ buster main' \
  > /etc/apt/sources.list.d/metasploit.list
apt update && apt install -y metasploit-framework

# start the RPC daemon (SSL on 55552 by default)
msfrpcd -P msf -a 0.0.0.0 -p 55552 -U msf
```

The Windows side connects to `127.0.0.1:55552` over **SSL** (config keys:
`modules.exploit.msfrpc_host` / `.msfrpc_port` / `.msfrpc_ssl`). WSL2 forwards
localhost to Windows automatically. The plugin runs module specs with
target-aware options, collects opened sessions, and runs post-exploitation
commands against them. Without the daemon it reports an actionable error
instead of hanging. In `--dry-run` mode it connects to nothing and records the
launch intent only.

Configure which modules to run in `saber.yaml`:

```yaml
modules:
  exploit:
    msfrpc_host: 127.0.0.1
    msfrpc_port: 55552
    msfrpc_ssl: true
    msfrpc_password: msf
    exploit_specs:
      - type: auxiliary
        name: auxiliary/scanner/portscan/tcp
        options:
          PORTS: "22,80,443"
          THREADS: 10
      - type: exploit
        name: exploit/multi/handler
        payload: cmd/unix/reverse_python
    post_commands: ["id", "uname -a"]
```

`exploit_specs` entries are `type` / `name` / `options` / `payload`. `RHOSTS`
is set per-target from the scope gate — don't hardcode it.
## Development


```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe -m pytest tests/
```

Scope engine tests include hostile-input cases (malformed targets, userinfo
tricks, resolver failures). If any fails, **do not use the tool**.

Triage tests assert the fallback contract with hostile model output (prose
instead of JSON, dropped finding ids, invented severities) — if any of those
falls back instead of corrupting the ranking, **do not trust the triage output**.
