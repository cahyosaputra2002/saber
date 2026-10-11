# Saber

Active pentesting orchestration toolkit. **OFFENSIVE SECURITY TOOL.**

## ⚠️ Legal & responsibility

Use Saber **only** against systems you own or are explicitly authorized to test
in writing. Unauthorized use may violate local law — in Indonesia, UU ITE
Pasal 30/33. **The operator bears full responsibility for every action executed
by this tool.** Saber logs actions, but logging is not consent.

## Status

Phases 0–3 (foundation, recon, vuln scan, exploitation) — complete. Phases 4–5
(LLM triage, reporting) are not yet built. Exploitation needs msfrpcd in WSL2
(reboot required to enable the VM platform on this machine).

| `saber/plugins/exploit.py` | Metasploit orchestration via msfrpcd — launch modules, collect sessions, run post-ex commands |
| `saber/core/msf.py` | Injectable Metasploit RPC client (pymetasploit3), fail-fast on daemon down |
| `saber/core/net.py` | Injectable network layer (DNS / TCP / TLS), hermetic tests |
| `saber/core/registry.py` | Plugin registry; modules self-register on import |
| `saber/core/scope.py` | **Hard** scope gate: any target whose resolved addresses fall outside `allow` or inside `deny` is refused, before any traffic is sent |
| `saber/core/config.py` | Guardrail config, all **soft** by operator decision (warn, never block, fully configurable) |
| `saber/core/evidence.py` | SQLite append-only audit log + signed findings (sha256 evidence hash) |
| `saber/core/plugin.py` | Module contract: `run(targets, ctx) → results`, `risk_level ∈ {passive, active, exploit}` |
| `saber/cli/app.py` | `init`, `check`, `scan`, `guardrail-report` commands |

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
