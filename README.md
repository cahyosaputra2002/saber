# Saber

Active pentesting orchestration toolkit. **OFFENSIVE SECURITY TOOL.**

## ⚠️ Legal & responsibility

Use Saber **only** against systems you own or are explicitly authorized to test
in writing. Unauthorized use may violate local law — in Indonesia, UU ITE
Pasal 30/33. **The operator bears full responsibility for every action executed
by this tool.** Saber logs actions, but logging is not consent.

Phases 0–5 (foundation, recon, vuln scan, exploitation, LLM triage, reporting)
— complete. Exploitation needs msfrpcd in WSL2 (reboot required to enable the VM
platform on this machine). Triage and reporting are pure-Python and need no
daemon.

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

## Usage

```bash
# 1. Create an engagement scope
python -m saber init --scope-file scope.yaml

# 2. Verify a target (no traffic sent)
python -m saber check 10.10.14.1 --scope-file scope.yaml

# 3. Review guardrail state
python -m saber guardrail-report

# 4. Recon + vuln scan (phases 0-2)
python -m saber scan 10.10.14.1 --scope-file scope.yaml
python -m saber scan 10.10.14.1 --scope-file scope.yaml --modules recon,vulnscan --dry-run

# 5. Triage findings via LLM, then generate the report
python -m saber scan 10.10.14.1 --scope-file scope.yaml --modules vulnscan,triage
python -m saber report --scope-file scope.yaml --outdir reports
```

### LLM triage (phase 4)

`triage` reads findings already recorded in `saber.db`, asks the configured
model to rank them by real exploitability, and writes the ranking back with a
rationale per finding. It is passive — no target traffic. It runs in the normal
module list:

```bash
python -m saber scan 10.10.14.1 --scope-file scope.yaml --modules vulnscan,triage
```

The endpoint defaults to a **local** model server (`http://127.0.0.1:1234/v1`,
any OpenAI-compatible API: llama.cpp, LM Studio, Ollama's compat layer) so
finding data does not leave the box by default. Override in `saber.yaml`:

```yaml
modules:
  triage:
    llm_base_url: "http://127.0.0.1:1234/v1"
    llm_model: "local"
    llm_api_key_env: "SABER_LLM_API_KEY"   # env var name, not the key itself
    llm_timeout_sec: 60
    llm_max_tokens: 2048
```

Set the key in the environment, never in the config file:

```bash
export SABER_LLM_API_KEY=sk-...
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
python -m saber report --scope-file scope.yaml --outdir reports
```

Writes `reports/report.md` (human-readable: summary → triage ranking → raw
findings) and `reports/report.json` (same structure, machine-readable). Every
finding carries its sha256 evidence hash so a printed finding can be verified
against `saber.db` — chain of custody. The command fails with exit 2 if the
evidence database does not exist.
```

### Nuclei binary

`vulnscan` shells out to the external `nuclei` binary. Resolve order:
`binary=` arg → `NUCLEI_BINARY` env → `./tools/nuclei.exe` → PATH.

Download (one-time):

```bash
curl -sL -o nuclei.zip https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip
python -c "import zipfile; zipfile.ZipFile('nuclei.zip').extractall('tools')"
./tools/nuclei.exe -version
```

### Metasploit / msfrpcd (exploit module)

`exploit` drives the Metasploit RPC daemon. Start it in WSL2 once:

```bash
# WSL2 (Ubuntu-22.04)
sudo apt install metasploit-framework
msfrpcd -P msf -a 0.0.0.0 -p 55552 -U msf
```

The Windows side connects to `http://127.0.0.1:55552` (config: `msfrpc_uri`).
The plugin runs module specs with target-aware options, collects opened
sessions, and runs post-exploitation commands against them. Without the daemon
it reports an actionable error instead of hanging. In `--dry-run` mode it
connects to nothing and records the launch intent only.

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
