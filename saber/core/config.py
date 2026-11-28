"""Configuration loading for Saber.

Guardrail policy (by operator decision): all guardrails are SOFT — they warn,
never block, and every one can be disabled here. Saber records this decision in
the run log at startup so it is never silent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_CONFIG = {
    "guardrails": {
        "blast_radius": {
            "enabled": True,  # warn when leaving defaults
            # CVE yang diizinkan untuk diuji (modul php2shell). Empty = tanpa
            # pembatasan; diisi supaya guardrail eksplisit, bukan terbuka lebar.
            "whitelisted_cves": ["CVE-2026-109618", "CVE-2026-109619"],
            "max_sessions": 5,
            "session_timeout_sec": 1800,
        },
        "exploit": {
            "require_confirm": True,  # prompt per exploit session
            "yes_mode": False,  # auto-confirm the whole session
            "dry_run_default": True,
        },
        "scan": {
            # Hard cap on how many hosts a single CIDR may expand into. A
            # mistyped /8 would otherwise be 16.7M targets in one run.
            "max_expand_hosts": 2048,
        },
        "tools": {
            # Checksum policy for bundled binaries under tools/:
            # off | warn | require
            "verify": "warn",
            "lock_path": "",
        },
        "llm": {
            # Sending findings to a non-loopback model endpoint is an explicit
            # decision, and it is redacted unless turned off.
            "allow_remote": False,
            "redact_remote": True,
        },
        "audit_log": {
            "enabled": True,  # evidence + audit logging (SOFT per operator)
            "hash_artifacts": True,
        },
    },
    "modules": {
        "recon": {"rate_limit_per_sec": 10},
        "scan": {"nuclei_templates": "default"},
        "triage": {
            "llm_base_url": "http://127.0.0.1:8642/v1",
            "llm_model": "hermes-agent",
            "llm_api_key_env": "API_SERVER_KEY",
            "llm_timeout_sec": 60,
            "llm_max_tokens": 2048,
            # CISA KEV catalog: opt-in refresh, offline scoring otherwise.
            "kev_url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "kev_cache_path": "data/kev_cves.json",
            "kev_refresh_enabled": False,
        },
        "exploit": {
            "msfrpc_host": "127.0.0.1",
            "msfrpc_port": 55552,
            "msfrpc_ssl": True,
            "msfrpc_password": "msf",
            "exploit_specs": [],
            "post_commands": [],
        },
        # --- notifications (plumbing, not a plugin — CLI calls it post-run) ---
        # Opt-in. Token + chat id are read from env vars at send time;
        # only the env var NAMES live here, never values.
        "notify": {
            "telegram": False,
            "min_severity": "critical",
            "bot_token_env": "TELEGRAM_BOT_TOKEN",
            "chat_id_env": "TELEGRAM_CHAT_ID",
        },
        # --- access control (IDOR / authz) ---
        # Session cookie lives in an env var: NAME here, value in the shell,
        # never in config/git. Targets are full URLs with object references.
        "accesscontrol": {
            "session_cookie_env": "SABER_SESSION_COOKIE",
            "max_requests": 60,
            "tamper_neighbors": 2,
            "timeout_sec": 20,
            "admin_paths": [
                "/admin",
                "/administrator",
                "/dashboard",
                "/manage",
                "/panel",
                "/api/admin",
                "/api/v1/admin",
                "/api/admin/users",
            ],
        },
        # --- program compliance (identity header, pacing, hard budget) ------
        # Bug-bounty programs require a researcher-identity header on EVERY
        # request (name differs per program: X-HackerOne-Research,
        # X-Bug-Bounty, X-HackerOne-Researcher + a stated User-Agent).
        # header_value holds a handle, not a secret; header_value_env names a
        # shell variable and WINS when set, so the handle can stay out of git.
        # Empty name = module refuses to send (fail-closed).
        "programheader": {
            "header_name": "",
            "header_value": "",
            "header_value_env": "SABER_PROGRAM_IDENTITY",
            "user_agent": "saber/1.0 (+authorized-testing)",
            "delay_sec": 1.0,
            "max_requests": 50,
            "timeout_sec": 20,
        },
        # --- two-account authorization testing (crossaccount) ------------------
        # Horizontal-IDOR test with two accounts the operator owns: account A
        # reads its own object, account B asks for the same URL. No enumeration.
        # Only env var NAMES are configured here — a credential value in yaml
        # would be a secret in a file.
        # control_url must echo the caller's identity (e.g. GET /v1/me): it is
        # how both sessions get PROVEN before any verdict, so an expired token
        # can never masquerade as "authorization works". Empty = refuse.
        "crossaccount": {
            "account_a_env": "SABER_ACCOUNT_A_AUTH",
            "account_b_env": "SABER_ACCOUNT_B_AUTH",
            "control_url": "",
            "delay_sec": 1.0,
            "max_requests": 40,
            "timeout_sec": 20,
            "check_unauthenticated": True,
        },
        # --- tool integrations ------------------------------------------------
        # Every tool plugin resolves its binary as:
        #   binary arg -> <TOOL>_BINARY env -> ./tools/<bundled> -> PATH.
        # `binary: null` means "auto-resolve"; set it to pin a path.
        "nmap": {
            "binary": None,
            "extra_args": [],
            "timeout_sec": 900,
            "rate": 0,
        },  # 0 = no --max-rate limit
        "nikto": {"binary": None, "tuning": "x", "timeout_sec": 900},
        "gobuster": {
            "binary": None,
            "wordlist": "",
            "threads": 10,
            "timeout_sec": 600,
            "modes": ["dir"],
        },
        # delay_sec: jeda antar request saat crawl (compliance feature, sama
        # seperti probe): 0 = tanpa jeda. Default 1.0 = 60 req/menit maksimum.
        "webexplore": {
            "max_depth": 2,
            "max_pages": 50,
            "timeout_sec": 15,
            "delay_sec": 1.0,
        },
        "xray": {"binary": None, "plugins": "", "timeout_sec": 1200},
        "ghrecon": {
            "token_env": "SABER_GITHUB_TOKEN",
            "timeout_sec": 30,
            "max_pages": 5,
        },  # NAME of the env var, never the token
        "sqlmap": {
            "binary": None,
            "level": 1,
            "risk": 1,
            "timeout_sec": 1200,
            "tamper": "",
            "data": "",
        },
        # php2shell: CVE-2026-109619 RCE chain (proof-of-access). force stays
        # false by default: preflight refusal is the evidence you want.
        "php2shell": {
            "binary": None,
            "cmd": "id",
            "allow_cmd": [],
            "force": False,
            "timeout_sec": 600,
            "offsets_file": "",
            "profile": "",
            "proxy": "",
        },
        # php2shell-defend: passive version/SAPI audit for the php2shell CVEs
        # (read-only GET; dry_run honored). See docs/php2shell-defend/.
        "php2shell-defend": {"timeout_sec": 15},
        # wpauth: WordPress authentication surface audit (1 request per
        # surface). login_probe false = read-only probes, no wp-login POST.
        "wpauth": {"timeout_sec": 15, "login_probe": True},
        # wpa: offline WPA/WPA2-PSK handshake crack (pure stdlib crypto:
        # PBKDF2/PRF/MIC). No monitor mode, no deauth — the operator supplies
        # the capture. Recovered PSKs are recorded as sha256-16 only.
        "wpa": {"wordlist": "", "max_attempts": 0, "threads": 0, "timeout_sec": 3600},
        # hashcrack: offline hash identification + dictionary attack, ZIP
        # password recovery, and an optional hashcat GPU bridge (binary
        # resolved via find_binary). Recovered secrets → sha256-16 only.
        "hashcrack": {
            "wordlist": "",
            "max_attempts": 0,
            "threads": 0,
            "binary": None,
            "timeout_sec": 3600,
        },
        # webverify: non-destructive PoC verification (SQLi error/boolean/
        # time, reflected XSS, CMDi, LFI, open redirect) against a URL that
        # carries a PAYLOAD placeholder in one parameter value.
        # families: pilih family yang dijalankan (kosong = semua 5):
        # ["redirect"] = 4 request, ideal untuk uji tunggal.
        "webverify": {
            "timeout_sec": 15,
            "sleep_sec": 5,
            "time_threshold": 4.0,
            "max_requests": 0,
            "families": [],
        },
        # frameaudit: framing/isolation-protection audit. Satu plain GET per
        # target; verdict dibaca dari header respons saja (body tak pernah
        # diperiksa/direkam). Meng-audit kelas clickjacking + intel referrer/
        # COOP/COEP/CORP/cookie-flags untuk riset kebocoran session-id.
        # action_check (default off): muat halaman di browser CDP operator
        # untuk mencatat aksi 1-klik security-relevant (Doktrin 3-Gate G2) --
        # aktif hanya bila eksplisit diinginkan karena ia menambah page load.
        "frameaudit": {
            "timeout_sec": 15,
            "action_check": False,
            "cdp_port": 9223,
        },
        # deepdiver: JS bundle trust-map extraction (Fase 2). Pasif: satu
        # GET halaman + satu GET per script src dalam scope. Timeout 30
        # karena bundle bisa berukuran MB.
        # reproduce (default off): muat route publik di browser CDP
        # operator untuk membuktikan chain secara runtime (Doktrin G2) --
        # opt-in karena ia menambah page load per chain.
        # victim_js (default kosong): peta route->JS langkah korban
        # SIMULASI (crafted interaction) yang hanya boleh dinyalakan
        # dengan consent eksplisit operator -- mensimulasikan apa yang
        # dilakukan korban terkecoh (input alamat + klik submit) supaya
        # sink yang hanya merespon interaksi bisa dibuktikan.
        "deepdiver": {
            "timeout_sec": 30,
            "max_bundles": 8,
            "passive": False,
            "cdp_collect": False,
            "reproduce": False,
            "cdp_port": 9223,
            "victim_js": {},
        },
        # wireless: read-only netsh WiFi site survey (Windows only).
        "wireless": {"timeout_sec": 25},
        "hydra": {
            "binary": None,
            "timeout_sec": 600,
            "wordlist": "",
            "max_attempts": 0,
        },  # 0 = no cap beyond the wordlist
        "capture": {
            "binary": None,
            "interface": "",
            "duration_sec": 60,
            "filter": "",
            "outdir": "captures",
        },
        "mimikatz": {
            "binary": None,
            "mode": "msf",
            "commands": ["sekurlsa::logonPasswords"],
        },
        "burp": {
            "api_url": "http://127.0.0.1:1337",
            "api_key_env": "SABER_BURP_API_KEY",  # env var NAME
            "timeout_sec": 60,
            "scan_timeout_sec": 1800,
        },
        "routeros": {
            "username": "admin",  # read-only account, see plugin docs
            "password": "",  # never echoed in logs or evidence
            "port": 8729,  # 8729 api-ssl | 8728 plaintext
            "plaintext": False,  # true → 8728, credentials in clear text
            "timeout_sec": 15,
        },
        "rdns": {
            # Passive: queries ip.thc.org, never the target. The throttle is
            # hard-coded by the upstream service (250 burst, 0.5/s sustained).
            "base_url": "https://ip.thc.org",
            "max_results": 100,  # the `l` parameter, capped upstream
            "max_pages": 5,  # pagination via ?p=<token>
            "rate_per_sec": 0.5,
            "burst": 250,
            "timeout_sec": 30,
            "user_agent": "saber-rdns/1.0 (+authorized-use)",
        },
        # --- ctlogs (passive CT subdomain discovery via crt.sh) --------------
        # Requests go to crt.sh only, never the target. Discovered hosts must
        # also pass the scope gate; suffix matching drops typosquat certs.
        "ctlogs": {
            "base_url": "https://crt.sh",
            "timeout_sec": 60,
            "max_hosts": 2000,
            "resolve": True,
            "user_agent": "saber-ctlogs/1.0 (+authorized-use)",
        },
        # --- probe (minimal HTTP liveness/fingerprint, one GET per target) --
        # The delay between hosts is a compliance feature, not a limitation:
        # a run must never degrade a service it does not own.
        "probe": {"timeout_sec": 15, "delay_sec": 2.0},
        # --- sessionrpc (authenticated single-delta replay of captures) ----
        # Exploit-risk module: replays captured authenticated requests with
        # one delta per mode and classifies the response from CORS headers.
        # modes = subset of origin|authstrip|attacker|preflight|simple|
        # orignull|tokenleak; the default triple is the engagement-proven
        # minimum, max_requests is a hard planned-requests budget
        # (captures x modes), fail-closed. tokenleak replays verbatim and
        # scans the operator's own body for session-token NAMES only.
        "sessionrpc": {
            "modes": ["origin", "authstrip", "attacker"],
            "evil_origin": "https://evil.example",
            "timeout_sec": 30,
            "delay_sec": 1.0,
            "max_requests": 12,
            "captures_dir": "",
            # which request headers / urlencoded body fields the attacker-shaped
            # deltas strip. Defaults = the Google Authorization shape; Meta web
            # RPC would set ["x-csrftoken"] / ["fb_dtsg"].
            "auth_headers": ["authorization"],
            "auth_body_fields": [],
            # opt-in: read the response body ONLY to a boolean (JSON error
            # envelope?) so a 200-with-errors API is not read as execution
            "detect_error_envelope": False,
        },
        # --- cdpcapture (authenticated request harvesting from a live ---
        # operator session; born from the VRP engagement Tahap 1) -------
        # pages = page URLs to browse (bare hosts become https://);
        # host_patterns = which request hosts are worth capturing
        # (wildcard = subdomains only); login_cookie/login_domain = the
        # signal that the operator finished logging into the dedicated
        # test account; max_captures = collection budget; outdir MUST be
        # set — capture files contain live session cookies and are never
        # written to a default location (fail-closed).
        "cdpcapture": {
            "pages": [],
            "host_patterns": ["*.clients6.google.com"],
            "cdp_port": 9223,
            "login_cookie": "SAPISID",
            "login_domain": "google.com",
            "login_timeout": 600,
            "capture_timeout": 40,
            "max_captures": 12,
            "outdir": "",
            "refresh_storage": False,
            # Encrypt capture files (they carry live session cookies). Needs
            # the optional `cryptography` package; off = plaintext but 0600.
            "encrypt": False,
            # the header(s) marking a request as authenticated/replayable;
            # default = Google Authorization. Meta web RPC: x-fb-friendly-name.
            "auth_headers": ["authorization"],
            # which HTTP methods are worth capturing. Default = mutating set
            # (write-impact hunting). An engagement testing authorization/IDOR
            # adds "GET" so an authenticated GET with a resource id is
            # replayable. https + auth-header gates are never relaxed.
            "capture_verbs": ["POST", "PUT", "PATCH", "DELETE"],
        },
    },
}


@dataclass
class GuardrailConfig:
    enabled: bool = True
    whitelisted_cves: list[str] = field(default_factory=list)
    max_sessions: int = 5
    session_timeout_sec: int = 1800
    require_confirm: bool = True
    yes_mode: bool = False
    dry_run_default: bool = True
    audit_enabled: bool = True
    hash_artifacts: bool = True
    # --- hardening knobs (added with the November hardening pass) ---
    max_expand_hosts: int = 2048
    tools_verify: str = "warn"
    tools_lock_path: str = ""
    llm_allow_remote: bool = False
    llm_redact_remote: bool = True
    cdpcapture_encrypt: bool = False
    msfrpc_host: str = "127.0.0.1"
    msfrpc_port: int = 55552
    msfrpc_ssl: bool = True
    msfrpc_password: str = "msf"
    llm_base_url: str = "http://127.0.0.1:8642/v1"
    llm_model: str = "hermes-agent"
    llm_api_key_env: str = "API_SERVER_KEY"
    notify_telegram: bool = False
    notify_min_severity: str = "critical"
    notify_bot_token_env: str = "TELEGRAM_BOT_TOKEN"
    notify_chat_id_env: str = "TELEGRAM_CHAT_ID"
    accesscontrol_session_cookie_env: str = "SABER_SESSION_COOKIE"
    accesscontrol_max_requests: int = 60
    accesscontrol_tamper_neighbors: int = 2
    accesscontrol_timeout_sec: int = 20
    accesscontrol_admin_paths: list = field(
        default_factory=lambda: [
            "/admin",
            "/administrator",
            "/dashboard",
            "/manage",
            "/panel",
            "/api/admin",
            "/api/v1/admin",
            "/api/admin/users",
        ]
    )
    # --- program compliance (programheader) --------------------------------
    programheader_header_name: str = ""
    programheader_header_value: str = ""
    programheader_header_value_env: str = "SABER_PROGRAM_IDENTITY"
    programheader_user_agent: str = "saber/1.0 (+authorized-testing)"
    programheader_delay_sec: float = 1.0
    programheader_max_requests: int = 50
    programheader_timeout_sec: int = 20
    # --- two-account authorization testing (crossaccount) ------------------
    # Only env var NAMES live here; the credential itself never touches yaml.
    crossaccount_account_a_env: str = "SABER_ACCOUNT_A_AUTH"
    crossaccount_account_b_env: str = "SABER_ACCOUNT_B_AUTH"
    crossaccount_control_url: str = ""
    crossaccount_delay_sec: float = 1.0
    crossaccount_max_requests: int = 40
    crossaccount_timeout_sec: int = 20
    crossaccount_check_unauthenticated: bool = True
    llm_timeout_sec: int = 60
    llm_max_tokens: int = 2048
    exploit_specs: list = field(default_factory=list)
    post_commands: list = field(default_factory=list)
    # --- tool integrations (phases 6+) ----------------------------------
    # Mirror of DEFAULT_CONFIG["modules"]; load_config maps yaml into these.
    nmap_binary: str | None = None
    nmap_extra_args: list = field(default_factory=list)
    nmap_timeout_sec: int = 900
    nmap_rate: int = 0
    nikto_binary: str | None = None
    nikto_tuning: str = "x"
    nikto_timeout_sec: int = 900
    gobuster_binary: str | None = None
    gobuster_wordlist: str = ""
    gobuster_threads: int = 10
    gobuster_timeout_sec: int = 600
    gobuster_modes: list = field(default_factory=lambda: ["dir"])
    webexplore_max_depth: int = 2
    webexplore_max_pages: int = 50
    webexplore_timeout_sec: int = 15
    webexplore_delay_sec: float = 1.0  # jeda antar request crawl (0 = tanpa jeda)
    xray_binary: str | None = None
    xray_plugins: str = ""
    xray_timeout_sec: int = 1200
    ghrecon_token_env: str = "SABER_GITHUB_TOKEN"
    ghrecon_timeout_sec: int = 30
    ghrecon_max_pages: int = 5
    sqlmap_binary: str | None = None
    sqlmap_level: int = 1
    sqlmap_risk: int = 1
    sqlmap_timeout_sec: int = 1200
    sqlmap_tamper: str = ""
    sqlmap_data: str = ""
    # --- php2shell (CVE-2026-109619 RCE chain, proof-of-access) -----------
    php2shell_binary: str | None = None
    php2shell_cmd: str = "id"
    php2shell_allow_cmd: list = field(default_factory=list)
    php2shell_force: bool = False
    php2shell_timeout_sec: int = 600
    php2shell_offsets_file: str = ""
    php2shell_profile: str = ""  # "" = tool default (bookworm) | lab
    php2shell_proxy: str = ""
    # --- php2shell-defend (passive version/SAPI audit, read-only) ----------
    php2shell_defend_timeout_sec: int = 15
    # --- wpauth (WordPress authentication surface audit) -------------------
    wpauth_timeout_sec: int = 15
    wpauth_login_probe: bool = True
    # --- wpa (offline WPA/WPA2 handshake crack, pure stdlib) --------------
    wpa_wordlist: str = ""
    wpa_max_attempts: int = 0  # 0 = no cap beyond the wordlist
    wpa_threads: int = 0  # 0 = auto (cpu_count - 2, min 2)
    wpa_timeout_sec: int = 3600
    # --- hashcrack (offline hash/ZIP dictionary attack + hashcat bridge) ---
    hashcrack_wordlist: str = ""
    hashcrack_max_attempts: int = 0  # 0 = no cap beyond the wordlist
    hashcrack_threads: int = 0  # 0 = auto
    hashcrack_binary: str | None = None
    hashcrack_timeout_sec: int = 3600
    # --- webverify (non-destructive PoC verification) ----------------------
    webverify_timeout_sec: int = 15
    webverify_sleep_sec: int = 5  # time-based SQLi sleep length
    webverify_time_threshold: float = 4.0
    webverify_max_requests: int = 0  # 0 = no budget cap
    webverify_families: list = field(default_factory=list)  # kosong = semua family
    # --- frameaudit (framing/isolation header audit, 1 GET per target) ------
    frameaudit_timeout_sec: int = 15
    # v2: the optional CDP action check (Doktrin 3-Gate gate 2). Off by
    # default: it drives a live browser page load, so it stays an explicit
    # opt-in. cdp_port targets the operator's dedicated test Chrome.
    frameaudit_action_check: bool = False
    frameaudit_cdp_port: int = 9223

    # --- deepdiver (JS bundle trust-map extraction; passive GETs) -----------
    # Mirrors the collector stage: one page GET + one GET per in-scope
    # script src; the extraction stages add no requests.
    deepdiver_timeout_sec: int = 30
    # Collector cap per target: a script-heavy page must not turn a passive
    # audit into a crawl. Mirrors the plugin's constructor default (8) so the
    # value an engagement writes in saber.yaml is the value that applies.
    deepdiver_max_bundles: int = 8
    # Operator's hard guarantee that no live browser page load happens: when
    # true the reproducer is off regardless of deepdiver_reproduce.
    deepdiver_passive: bool = False
    # Browser-assisted collection (opt-in): some hosts answer 403 to a plain
    # client but serve the same page and chunks to a real browser (measured on
    # meta.ai). When on, the page and each bundle body come from the operator's
    # Chrome session instead of the HTTP provider. `deepdiver_passive: true`
    # outranks it — a passive run never loads a page.
    deepdiver_cdp_collect: bool = False
    # Fase 2d: opt-in runtime chain reproduction via CDP. Off by default:
    # it drives a live browser page load (one per chain). cdp_port targets
    # the operator's dedicated test Chrome.
    deepdiver_reproduce: bool = False
    deepdiver_cdp_port: int = 9223
    # Fase 3: per-route simulated victim interaction for the reproducer.
    # CONSENT-GATED crafted interaction (empty by default): the JS runs on
    # the live route and simulates the tricked user. Never enabled by a
    # default; the audit trail records it (verdict victim_step=True).
    deepdiver_victim_js: dict[str, Any] = field(default_factory=dict)
    # --- wireless (read-only netsh site survey, Windows) -------------------
    wireless_timeout_sec: int = 25
    hydra_binary: str | None = None
    hydra_timeout_sec: int = 600
    hydra_wordlist: str = ""
    hydra_max_attempts: int = 0
    capture_binary: str | None = None
    capture_interface: str = ""
    capture_duration_sec: int = 60
    capture_filter: str = ""
    capture_outdir: str = "captures"
    mimikatz_binary: str | None = None
    mimikatz_mode: str = "msf"
    mimikatz_commands: list = field(
        default_factory=lambda: ["sekurlsa::logonPasswords"]
    )
    burp_api_url: str = "http://127.0.0.1:1337"
    burp_api_key_env: str = "SABER_BURP_API_KEY"
    burp_timeout_sec: int = 60
    burp_scan_timeout_sec: int = 1800
    # --- RouterOS audit (sara-style, read-only) ---------------------------
    routeros_username: str = "admin"
    routeros_password: str = ""  # login only; never logged or recorded
    routeros_port: int = 8729  # 8729 api-ssl | 8728 plaintext
    routeros_plaintext: bool = False
    routeros_timeout_sec: int = 15
    # --- CISA KEV triage enrichment (offline by default) ------------------
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    kev_cache_path: str = "data/kev_cves.json"
    kev_refresh_enabled: bool = False
    # --- rDNS passive enrichment (ip.thc.org) -----------------------------
    rdns_base_url: str = "https://ip.thc.org"
    rdns_max_results: int = 100
    rdns_max_pages: int = 5
    rdns_rate_per_sec: float = 0.5
    rdns_burst: int = 250
    rdns_timeout_sec: int = 30
    rdns_user_agent: str = "saber-rdns/1.0 (+authorized-use)"
    # --- ctlogs (passive Certificate Transparency subdomain discovery) -----
    ctlogs_base_url: str = "https://crt.sh"
    ctlogs_timeout_sec: int = 60
    ctlogs_max_hosts: int = 2000
    ctlogs_resolve: bool = True
    ctlogs_user_agent: str = "saber-ctlogs/1.0 (+authorized-use)"
    # --- probe (budgeted HTTP liveness + fingerprint) ----------------------
    probe_timeout_sec: int = 15
    probe_delay_sec: float = 2.0
    # --- sessionrpc (authenticated single-delta replay of captures) --------
    sessionrpc_modes: list = field(
        default_factory=lambda: ["origin", "authstrip", "attacker"]
    )
    sessionrpc_evil_origin: str = "https://evil.example"
    sessionrpc_timeout_sec: int = 30
    sessionrpc_delay_sec: float = 1.0
    sessionrpc_max_requests: int = 12
    sessionrpc_captures_dir: str = ""
    # auth surface the attacker-shaped deltas strip (see build_request)
    sessionrpc_auth_headers: list = field(default_factory=lambda: ["authorization"])
    sessionrpc_auth_body_fields: list = field(default_factory=list)
    # opt-in error-envelope detection (body read to a boolean only)
    sessionrpc_detect_error_envelope: bool = False
    # --- cdpcapture (browser session capture via Chrome DevTools Protocol) --
    # Mirror of DEFAULT_CONFIG["modules"]["cdpcapture"]; load_config maps
    # yaml into these. outdir stays "" by default: captures hold live
    # session cookies and must never default into a repo/CWD.
    cdpcapture_pages: list = field(default_factory=list)
    cdpcapture_host_patterns: list = field(
        default_factory=lambda: ["*.clients6.google.com"]
    )
    cdpcapture_cdp_port: int = 9223
    cdpcapture_login_cookie: str = "SAPISID"
    cdpcapture_login_domain: str = "google.com"
    cdpcapture_login_timeout: int = 600
    cdpcapture_capture_timeout: int = 40
    cdpcapture_max_captures: int = 12
    cdpcapture_outdir: str = ""
    # clear per-page origin state (SW/cache/page storage, NEVER cookies)
    # before navigation to re-trigger first-visit RPCs
    cdpcapture_refresh_storage: bool = False
    # the header(s) marking a request as authenticated/replayable
    cdpcapture_auth_headers: list = field(default_factory=lambda: ["authorization"])
    # which HTTP methods are worth capturing. Default = the mutating set
    # (write-impact hunting). An engagement testing authorization/IDOR adds
    # "GET": an authenticated GET carrying a resource id is exactly what gets
    # replayed to test access control. The https + auth-header gates stay.
    cdpcapture_capture_verbs: list = field(
        default_factory=lambda: ["POST", "PUT", "PATCH", "DELETE"]
    )

    def warnings(self) -> list[str]:
        """Soft warnings shown at startup. Empty when all defaults are kept."""
        out: list[str] = []
        if not self.enabled:
            out.append("blast-radius guardrail DISABLED")
        if self.whitelisted_cves == []:
            out.append("blast-radius CVE whitelist is EMPTY — every module may run")
        if not self.require_confirm:
            out.append("exploit human-confirm DISABLED")
        if self.yes_mode:
            out.append("--yes mode active: entire session auto-confirmed")
        if not self.audit_enabled:
            out.append("AUDIT LOG DISABLED — no evidence trail will be kept")
        if self.tools_verify == "off":
            out.append("bundled-tool checksum verification OFF (tools/ unverified)")
        if self.tools_verify == "warn":
            out.append("bundled-tool checksums are only warned about, not enforced")
        if self.llm_allow_remote and not self.llm_redact_remote:
            out.append(
                "LLM egress to a REMOTE endpoint with redaction OFF — client "
                "findings are sent verbatim"
            )
        return out


def load_config(path: str | Path | None = None) -> GuardrailConfig:
    """Load config, deep-merged over defaults. None → defaults only."""
    data = {}
    if path is not None:
        p = Path(path)
        if p.exists():
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        else:
            raise FileNotFoundError(f"config file not found: {p}")

    g = (data or {}).get("guardrails") or {}
    br = g.get("blast_radius") or {}
    ex = g.get("exploit") or {}
    al = g.get("audit_log") or {}
    mods = (data or {}).get("modules") or {}
    # The shipped saber.yaml.example and docs/reference.md document keys with
    # the module prefix (modules.sqlmap.sqlmap_binary); DEFAULT_CONFIG and the
    # getters below use bare keys (modules.sqlmap.binary). Accept both: a
    # prefixed key fills in for the bare one (bare wins when both are set), so
    # nothing documented is ever silently ignored.
    for mod_name, mod_cfg in list(mods.items()):
        if not isinstance(mod_cfg, dict):
            continue
        prefixed = {
            k: v
            for k, v in mod_cfg.items()
            if isinstance(k, str) and k.startswith(f"{mod_name}_")
        }
        if not prefixed:
            continue
        merged = dict(mod_cfg)
        for pk, v in prefixed.items():
            merged.setdefault(pk[len(mod_name) + 1 :], v)
        mods[mod_name] = merged
    triage_mod = mods.get("triage") or {}
    notify_mod = mods.get("notify") or {}
    accesscontrol_mod = mods.get("accesscontrol") or {}
    programheader_mod = mods.get("programheader") or {}
    crossaccount_mod = mods.get("crossaccount") or {}
    exploit_mod = mods.get("exploit") or {}
    nmap_mod = mods.get("nmap") or {}
    nikto_mod = mods.get("nikto") or {}
    gobuster_mod = mods.get("gobuster") or {}
    webexplore_mod = mods.get("webexplore") or {}
    xray_mod = mods.get("xray") or {}
    ghrecon_mod = mods.get("ghrecon") or {}
    sqlmap_mod = mods.get("sqlmap") or {}
    php2shell_mod = mods.get("php2shell") or {}
    php2shell_defend_mod = mods.get("php2shell-defend") or {}
    wpauth_mod = mods.get("wpauth") or {}
    wpa_mod = mods.get("wpa") or {}
    hashcrack_mod = mods.get("hashcrack") or {}
    webverify_mod = mods.get("webverify") or {}
    frameaudit_mod = mods.get("frameaudit") or {}
    deepdiver_mod = mods.get("deepdiver") or {}
    wireless_mod = mods.get("wireless") or {}
    hydra_mod = mods.get("hydra") or {}
    capture_mod = mods.get("capture") or {}
    mimikatz_mod = mods.get("mimikatz") or {}
    burp_mod = mods.get("burp") or {}
    routeros_mod = mods.get("routeros") or {}
    rdns_mod = mods.get("rdns") or {}
    ctlogs_mod = mods.get("ctlogs") or {}
    probe_mod = mods.get("probe") or {}
    sessionrpc_mod = mods.get("sessionrpc") or {}
    cdpcapture_mod = mods.get("cdpcapture") or {}

    cfg = GuardrailConfig(
        enabled=bool(
            br.get("enabled", DEFAULT_CONFIG["guardrails"]["blast_radius"]["enabled"])
        ),
        whitelisted_cves=list(
            br.get(
                "whitelisted_cves",
                DEFAULT_CONFIG["guardrails"]["blast_radius"]["whitelisted_cves"],
            )
        ),
        max_sessions=int(
            br.get(
                "max_sessions",
                DEFAULT_CONFIG["guardrails"]["blast_radius"]["max_sessions"],
            )
        ),
        session_timeout_sec=int(
            br.get(
                "session_timeout_sec",
                DEFAULT_CONFIG["guardrails"]["blast_radius"]["session_timeout_sec"],
            )
        ),
        require_confirm=bool(
            ex.get(
                "require_confirm",
                DEFAULT_CONFIG["guardrails"]["exploit"]["require_confirm"],
            )
        ),
        yes_mode=bool(
            ex.get("yes_mode", DEFAULT_CONFIG["guardrails"]["exploit"]["yes_mode"])
        ),
        dry_run_default=bool(
            ex.get(
                "dry_run_default",
                DEFAULT_CONFIG["guardrails"]["exploit"]["dry_run_default"],
            )
        ),
        audit_enabled=bool(
            al.get("enabled", DEFAULT_CONFIG["guardrails"]["audit_log"]["enabled"])
        ),
        hash_artifacts=bool(
            al.get(
                "hash_artifacts",
                DEFAULT_CONFIG["guardrails"]["audit_log"]["hash_artifacts"],
            )
        ),
        llm_base_url=str(
            triage_mod.get(
                "llm_base_url", DEFAULT_CONFIG["modules"]["triage"]["llm_base_url"]
            )
        ),
        llm_model=str(
            triage_mod.get(
                "llm_model", DEFAULT_CONFIG["modules"]["triage"]["llm_model"]
            )
        ),
        llm_api_key_env=str(
            triage_mod.get(
                "llm_api_key_env",
                DEFAULT_CONFIG["modules"]["triage"]["llm_api_key_env"],
            )
        ),
        llm_timeout_sec=int(
            triage_mod.get(
                "llm_timeout_sec",
                DEFAULT_CONFIG["modules"]["triage"]["llm_timeout_sec"],
            )
        ),
        llm_max_tokens=int(
            triage_mod.get(
                "llm_max_tokens", DEFAULT_CONFIG["modules"]["triage"]["llm_max_tokens"]
            )
        ),
        notify_telegram=bool(
            notify_mod.get("telegram", DEFAULT_CONFIG["modules"]["notify"]["telegram"])
        ),
        notify_min_severity=str(
            notify_mod.get(
                "min_severity", DEFAULT_CONFIG["modules"]["notify"]["min_severity"]
            )
        ),
        notify_bot_token_env=str(
            notify_mod.get(
                "bot_token_env", DEFAULT_CONFIG["modules"]["notify"]["bot_token_env"]
            )
        ),
        notify_chat_id_env=str(
            notify_mod.get(
                "chat_id_env", DEFAULT_CONFIG["modules"]["notify"]["chat_id_env"]
            )
        ),
        accesscontrol_session_cookie_env=str(
            accesscontrol_mod.get(
                "session_cookie_env",
                DEFAULT_CONFIG["modules"]["accesscontrol"]["session_cookie_env"],
            )
        ),
        accesscontrol_max_requests=int(
            accesscontrol_mod.get(
                "max_requests",
                DEFAULT_CONFIG["modules"]["accesscontrol"]["max_requests"],
            )
        ),
        accesscontrol_tamper_neighbors=int(
            accesscontrol_mod.get(
                "tamper_neighbors",
                DEFAULT_CONFIG["modules"]["accesscontrol"]["tamper_neighbors"],
            )
        ),
        accesscontrol_timeout_sec=int(
            accesscontrol_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["accesscontrol"]["timeout_sec"]
            )
        ),
        accesscontrol_admin_paths=list(
            accesscontrol_mod.get(
                "admin_paths", DEFAULT_CONFIG["modules"]["accesscontrol"]["admin_paths"]
            )
        ),
        programheader_header_name=str(
            programheader_mod.get(
                "header_name",
                DEFAULT_CONFIG["modules"]["programheader"]["header_name"],
            )
        ),
        programheader_header_value=str(
            programheader_mod.get(
                "header_value",
                DEFAULT_CONFIG["modules"]["programheader"]["header_value"],
            )
        ),
        programheader_header_value_env=str(
            programheader_mod.get(
                "header_value_env",
                DEFAULT_CONFIG["modules"]["programheader"]["header_value_env"],
            )
        ),
        programheader_user_agent=str(
            programheader_mod.get(
                "user_agent",
                DEFAULT_CONFIG["modules"]["programheader"]["user_agent"],
            )
        ),
        programheader_delay_sec=float(
            programheader_mod.get(
                "delay_sec",
                DEFAULT_CONFIG["modules"]["programheader"]["delay_sec"],
            )
        ),
        programheader_max_requests=int(
            programheader_mod.get(
                "max_requests",
                DEFAULT_CONFIG["modules"]["programheader"]["max_requests"],
            )
        ),
        programheader_timeout_sec=int(
            programheader_mod.get(
                "timeout_sec",
                DEFAULT_CONFIG["modules"]["programheader"]["timeout_sec"],
            )
        ),
        crossaccount_account_a_env=str(
            crossaccount_mod.get(
                "account_a_env",
                DEFAULT_CONFIG["modules"]["crossaccount"]["account_a_env"],
            )
        ),
        crossaccount_account_b_env=str(
            crossaccount_mod.get(
                "account_b_env",
                DEFAULT_CONFIG["modules"]["crossaccount"]["account_b_env"],
            )
        ),
        crossaccount_control_url=str(
            crossaccount_mod.get(
                "control_url",
                DEFAULT_CONFIG["modules"]["crossaccount"]["control_url"],
            )
        ),
        crossaccount_delay_sec=float(
            crossaccount_mod.get(
                "delay_sec",
                DEFAULT_CONFIG["modules"]["crossaccount"]["delay_sec"],
            )
        ),
        crossaccount_max_requests=int(
            crossaccount_mod.get(
                "max_requests",
                DEFAULT_CONFIG["modules"]["crossaccount"]["max_requests"],
            )
        ),
        crossaccount_timeout_sec=int(
            crossaccount_mod.get(
                "timeout_sec",
                DEFAULT_CONFIG["modules"]["crossaccount"]["timeout_sec"],
            )
        ),
        crossaccount_check_unauthenticated=bool(
            crossaccount_mod.get(
                "check_unauthenticated",
                DEFAULT_CONFIG["modules"]["crossaccount"]["check_unauthenticated"],
            )
        ),
        msfrpc_host=str(
            exploit_mod.get(
                "msfrpc_host", DEFAULT_CONFIG["modules"]["exploit"]["msfrpc_host"]
            )
        ),
        msfrpc_port=int(
            exploit_mod.get(
                "msfrpc_port", DEFAULT_CONFIG["modules"]["exploit"]["msfrpc_port"]
            )
        ),
        msfrpc_ssl=bool(
            exploit_mod.get(
                "msfrpc_ssl", DEFAULT_CONFIG["modules"]["exploit"]["msfrpc_ssl"]
            )
        ),
        msfrpc_password=str(
            exploit_mod.get(
                "msfrpc_password",
                DEFAULT_CONFIG["modules"]["exploit"]["msfrpc_password"],
            )
        ),
        exploit_specs=list(
            exploit_mod.get(
                "exploit_specs", DEFAULT_CONFIG["modules"]["exploit"]["exploit_specs"]
            )
        ),
        post_commands=list(
            exploit_mod.get(
                "post_commands", DEFAULT_CONFIG["modules"]["exploit"]["post_commands"]
            )
        ),
        nmap_binary=nmap_mod.get("binary", DEFAULT_CONFIG["modules"]["nmap"]["binary"]),
        nmap_extra_args=list(
            nmap_mod.get("extra_args", DEFAULT_CONFIG["modules"]["nmap"]["extra_args"])
        ),
        nmap_timeout_sec=int(
            nmap_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["nmap"]["timeout_sec"]
            )
        ),
        nmap_rate=int(nmap_mod.get("rate", DEFAULT_CONFIG["modules"]["nmap"]["rate"])),
        nikto_binary=nikto_mod.get(
            "binary", DEFAULT_CONFIG["modules"]["nikto"]["binary"]
        ),
        nikto_tuning=str(
            nikto_mod.get("tuning", DEFAULT_CONFIG["modules"]["nikto"]["tuning"])
        ),
        nikto_timeout_sec=int(
            nikto_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["nikto"]["timeout_sec"]
            )
        ),
        gobuster_binary=gobuster_mod.get(
            "binary", DEFAULT_CONFIG["modules"]["gobuster"]["binary"]
        ),
        gobuster_wordlist=str(
            gobuster_mod.get(
                "wordlist", DEFAULT_CONFIG["modules"]["gobuster"]["wordlist"]
            )
        ),
        gobuster_threads=int(
            gobuster_mod.get(
                "threads", DEFAULT_CONFIG["modules"]["gobuster"]["threads"]
            )
        ),
        gobuster_timeout_sec=int(
            gobuster_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["gobuster"]["timeout_sec"]
            )
        ),
        gobuster_modes=list(
            gobuster_mod.get("modes", DEFAULT_CONFIG["modules"]["gobuster"]["modes"])
        ),
        webexplore_max_depth=int(
            webexplore_mod.get(
                "max_depth", DEFAULT_CONFIG["modules"]["webexplore"]["max_depth"]
            )
        ),
        webexplore_max_pages=int(
            webexplore_mod.get(
                "max_pages", DEFAULT_CONFIG["modules"]["webexplore"]["max_pages"]
            )
        ),
        webexplore_timeout_sec=int(
            webexplore_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["webexplore"]["timeout_sec"]
            )
        ),
        webexplore_delay_sec=float(
            webexplore_mod.get(
                "delay_sec", DEFAULT_CONFIG["modules"]["webexplore"]["delay_sec"]
            )
        ),
        xray_binary=xray_mod.get("binary", DEFAULT_CONFIG["modules"]["xray"]["binary"]),
        xray_plugins=str(
            xray_mod.get("plugins", DEFAULT_CONFIG["modules"]["xray"]["plugins"])
        ),
        xray_timeout_sec=int(
            xray_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["xray"]["timeout_sec"]
            )
        ),
        ghrecon_token_env=str(
            ghrecon_mod.get(
                "token_env", DEFAULT_CONFIG["modules"]["ghrecon"]["token_env"]
            )
        ),
        ghrecon_timeout_sec=int(
            ghrecon_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["ghrecon"]["timeout_sec"]
            )
        ),
        ghrecon_max_pages=int(
            ghrecon_mod.get(
                "max_pages", DEFAULT_CONFIG["modules"]["ghrecon"]["max_pages"]
            )
        ),
        sqlmap_binary=sqlmap_mod.get(
            "binary", DEFAULT_CONFIG["modules"]["sqlmap"]["binary"]
        ),
        sqlmap_level=int(
            sqlmap_mod.get("level", DEFAULT_CONFIG["modules"]["sqlmap"]["level"])
        ),
        sqlmap_risk=int(
            sqlmap_mod.get("risk", DEFAULT_CONFIG["modules"]["sqlmap"]["risk"])
        ),
        sqlmap_timeout_sec=int(
            sqlmap_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["sqlmap"]["timeout_sec"]
            )
        ),
        sqlmap_tamper=str(
            sqlmap_mod.get("tamper", DEFAULT_CONFIG["modules"]["sqlmap"]["tamper"])
        ),
        sqlmap_data=str(
            sqlmap_mod.get("data", DEFAULT_CONFIG["modules"]["sqlmap"]["data"])
        ),
        php2shell_binary=php2shell_mod.get(
            "binary", DEFAULT_CONFIG["modules"]["php2shell"]["binary"]
        ),
        php2shell_cmd=str(
            php2shell_mod.get("cmd", DEFAULT_CONFIG["modules"]["php2shell"]["cmd"])
        ),
        php2shell_allow_cmd=list(
            php2shell_mod.get(
                "allow_cmd", DEFAULT_CONFIG["modules"]["php2shell"]["allow_cmd"]
            )
        ),
        php2shell_force=bool(
            php2shell_mod.get("force", DEFAULT_CONFIG["modules"]["php2shell"]["force"])
        ),
        php2shell_timeout_sec=int(
            php2shell_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["php2shell"]["timeout_sec"]
            )
        ),
        php2shell_offsets_file=str(
            php2shell_mod.get(
                "offsets_file", DEFAULT_CONFIG["modules"]["php2shell"]["offsets_file"]
            )
        ),
        php2shell_profile=str(
            php2shell_mod.get(
                "profile", DEFAULT_CONFIG["modules"]["php2shell"]["profile"]
            )
        ),
        php2shell_proxy=str(
            php2shell_mod.get("proxy", DEFAULT_CONFIG["modules"]["php2shell"]["proxy"])
        ),
        php2shell_defend_timeout_sec=int(
            php2shell_defend_mod.get(
                "timeout_sec",
                DEFAULT_CONFIG["modules"]["php2shell-defend"]["timeout_sec"],
            )
        ),
        wpauth_timeout_sec=int(
            wpauth_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["wpauth"]["timeout_sec"]
            )
        ),
        wpauth_login_probe=bool(
            wpauth_mod.get(
                "login_probe", DEFAULT_CONFIG["modules"]["wpauth"]["login_probe"]
            )
        ),
        wpa_wordlist=str(
            wpa_mod.get("wordlist", DEFAULT_CONFIG["modules"]["wpa"]["wordlist"])
        ),
        wpa_max_attempts=int(
            wpa_mod.get(
                "max_attempts", DEFAULT_CONFIG["modules"]["wpa"]["max_attempts"]
            )
        ),
        wpa_threads=int(
            wpa_mod.get("threads", DEFAULT_CONFIG["modules"]["wpa"]["threads"])
        ),
        wpa_timeout_sec=int(
            wpa_mod.get("timeout_sec", DEFAULT_CONFIG["modules"]["wpa"]["timeout_sec"])
        ),
        hashcrack_wordlist=str(
            hashcrack_mod.get(
                "wordlist", DEFAULT_CONFIG["modules"]["hashcrack"]["wordlist"]
            )
        ),
        hashcrack_max_attempts=int(
            hashcrack_mod.get(
                "max_attempts", DEFAULT_CONFIG["modules"]["hashcrack"]["max_attempts"]
            )
        ),
        hashcrack_threads=int(
            hashcrack_mod.get(
                "threads", DEFAULT_CONFIG["modules"]["hashcrack"]["threads"]
            )
        ),
        hashcrack_binary=hashcrack_mod.get(
            "binary", DEFAULT_CONFIG["modules"]["hashcrack"]["binary"]
        ),
        hashcrack_timeout_sec=int(
            hashcrack_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["hashcrack"]["timeout_sec"]
            )
        ),
        webverify_timeout_sec=int(
            webverify_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["webverify"]["timeout_sec"]
            )
        ),
        webverify_sleep_sec=int(
            webverify_mod.get(
                "sleep_sec", DEFAULT_CONFIG["modules"]["webverify"]["sleep_sec"]
            )
        ),
        webverify_time_threshold=float(
            webverify_mod.get(
                "time_threshold",
                DEFAULT_CONFIG["modules"]["webverify"]["time_threshold"],
            )
        ),
        webverify_max_requests=int(
            webverify_mod.get(
                "max_requests", DEFAULT_CONFIG["modules"]["webverify"]["max_requests"]
            )
        ),
        webverify_families=list(
            webverify_mod.get(
                "families", DEFAULT_CONFIG["modules"]["webverify"]["families"]
            )
        ),
        frameaudit_timeout_sec=int(
            frameaudit_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["frameaudit"]["timeout_sec"]
            )
        ),
        frameaudit_action_check=bool(
            frameaudit_mod.get(
                "action_check",
                DEFAULT_CONFIG["modules"]["frameaudit"]["action_check"],
            )
        ),
        frameaudit_cdp_port=int(
            frameaudit_mod.get(
                "cdp_port", DEFAULT_CONFIG["modules"]["frameaudit"]["cdp_port"]
            )
        ),
        deepdiver_timeout_sec=int(
            deepdiver_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["deepdiver"]["timeout_sec"]
            )
        ),
        deepdiver_max_bundles=int(
            deepdiver_mod.get(
                "max_bundles",
                DEFAULT_CONFIG["modules"]["deepdiver"]["max_bundles"],
            )
        ),
        deepdiver_passive=bool(
            deepdiver_mod.get(
                "passive",
                DEFAULT_CONFIG["modules"]["deepdiver"]["passive"],
            )
        ),
        deepdiver_cdp_collect=bool(
            deepdiver_mod.get(
                "cdp_collect",
                DEFAULT_CONFIG["modules"]["deepdiver"]["cdp_collect"],
            )
        ),
        deepdiver_reproduce=bool(
            deepdiver_mod.get(
                "reproduce",
                DEFAULT_CONFIG["modules"]["deepdiver"]["reproduce"],
            )
        ),
        deepdiver_cdp_port=int(
            deepdiver_mod.get(
                "cdp_port", DEFAULT_CONFIG["modules"]["deepdiver"]["cdp_port"]
            )
        ),
        deepdiver_victim_js=dict(
            deepdiver_mod.get(
                "victim_js", DEFAULT_CONFIG["modules"]["deepdiver"]["victim_js"]
            )
            or {}
        ),
        wireless_timeout_sec=int(
            wireless_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["wireless"]["timeout_sec"]
            )
        ),
        hydra_binary=hydra_mod.get(
            "binary", DEFAULT_CONFIG["modules"]["hydra"]["binary"]
        ),
        hydra_timeout_sec=int(
            hydra_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["hydra"]["timeout_sec"]
            )
        ),
        hydra_wordlist=str(
            hydra_mod.get("wordlist", DEFAULT_CONFIG["modules"]["hydra"]["wordlist"])
        ),
        hydra_max_attempts=int(
            hydra_mod.get(
                "max_attempts", DEFAULT_CONFIG["modules"]["hydra"]["max_attempts"]
            )
        ),
        capture_binary=capture_mod.get(
            "binary", DEFAULT_CONFIG["modules"]["capture"]["binary"]
        ),
        capture_interface=str(
            capture_mod.get(
                "interface", DEFAULT_CONFIG["modules"]["capture"]["interface"]
            )
        ),
        capture_duration_sec=int(
            capture_mod.get(
                "duration_sec", DEFAULT_CONFIG["modules"]["capture"]["duration_sec"]
            )
        ),
        capture_filter=str(
            capture_mod.get("filter", DEFAULT_CONFIG["modules"]["capture"]["filter"])
        ),
        capture_outdir=str(
            capture_mod.get("outdir", DEFAULT_CONFIG["modules"]["capture"]["outdir"])
        ),
        mimikatz_binary=mimikatz_mod.get(
            "binary", DEFAULT_CONFIG["modules"]["mimikatz"]["binary"]
        ),
        mimikatz_mode=str(
            mimikatz_mod.get("mode", DEFAULT_CONFIG["modules"]["mimikatz"]["mode"])
        ),
        mimikatz_commands=list(
            mimikatz_mod.get(
                "commands", DEFAULT_CONFIG["modules"]["mimikatz"]["commands"]
            )
        ),
        burp_api_url=str(
            burp_mod.get("api_url", DEFAULT_CONFIG["modules"]["burp"]["api_url"])
        ),
        burp_api_key_env=str(
            burp_mod.get(
                "api_key_env", DEFAULT_CONFIG["modules"]["burp"]["api_key_env"]
            )
        ),
        burp_timeout_sec=int(
            burp_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["burp"]["timeout_sec"]
            )
        ),
        burp_scan_timeout_sec=int(
            burp_mod.get(
                "scan_timeout_sec",
                DEFAULT_CONFIG["modules"]["burp"]["scan_timeout_sec"],
            )
        ),
        routeros_username=str(
            routeros_mod.get(
                "username", DEFAULT_CONFIG["modules"]["routeros"]["username"]
            )
        ),
        routeros_password=str(
            routeros_mod.get(
                "password", DEFAULT_CONFIG["modules"]["routeros"]["password"]
            )
        ),
        routeros_port=int(
            routeros_mod.get("port", DEFAULT_CONFIG["modules"]["routeros"]["port"])
        ),
        routeros_plaintext=bool(
            routeros_mod.get(
                "plaintext", DEFAULT_CONFIG["modules"]["routeros"]["plaintext"]
            )
        ),
        routeros_timeout_sec=int(
            routeros_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["routeros"]["timeout_sec"]
            )
        ),
        kev_url=str(
            triage_mod.get("kev_url", DEFAULT_CONFIG["modules"]["triage"]["kev_url"])
        ),
        kev_cache_path=str(
            triage_mod.get(
                "kev_cache_path", DEFAULT_CONFIG["modules"]["triage"]["kev_cache_path"]
            )
        ),
        kev_refresh_enabled=bool(
            triage_mod.get(
                "kev_refresh_enabled",
                DEFAULT_CONFIG["modules"]["triage"]["kev_refresh_enabled"],
            )
        ),
        rdns_base_url=str(
            rdns_mod.get("base_url", DEFAULT_CONFIG["modules"]["rdns"]["base_url"])
        ),
        rdns_max_results=int(
            rdns_mod.get(
                "max_results", DEFAULT_CONFIG["modules"]["rdns"]["max_results"]
            )
        ),
        rdns_max_pages=int(
            rdns_mod.get("max_pages", DEFAULT_CONFIG["modules"]["rdns"]["max_pages"])
        ),
        rdns_rate_per_sec=float(
            rdns_mod.get(
                "rate_per_sec", DEFAULT_CONFIG["modules"]["rdns"]["rate_per_sec"]
            )
        ),
        rdns_burst=int(
            rdns_mod.get("burst", DEFAULT_CONFIG["modules"]["rdns"]["burst"])
        ),
        rdns_timeout_sec=int(
            rdns_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["rdns"]["timeout_sec"]
            )
        ),
        rdns_user_agent=str(
            rdns_mod.get("user_agent", DEFAULT_CONFIG["modules"]["rdns"]["user_agent"])
        ),
        # --- ctlogs (mapping ini pernah hilang: yaml diabaikan diam-diam) -----
        ctlogs_base_url=str(
            ctlogs_mod.get("base_url", DEFAULT_CONFIG["modules"]["ctlogs"]["base_url"])
        ),
        ctlogs_timeout_sec=int(
            ctlogs_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["ctlogs"]["timeout_sec"]
            )
        ),
        ctlogs_max_hosts=int(
            ctlogs_mod.get(
                "max_hosts", DEFAULT_CONFIG["modules"]["ctlogs"]["max_hosts"]
            )
        ),
        ctlogs_resolve=bool(
            ctlogs_mod.get("resolve", DEFAULT_CONFIG["modules"]["ctlogs"]["resolve"])
        ),
        ctlogs_user_agent=str(
            ctlogs_mod.get(
                "user_agent", DEFAULT_CONFIG["modules"]["ctlogs"]["user_agent"]
            )
        ),
        # --- probe ------------------------------------------------------------
        probe_timeout_sec=int(
            probe_mod.get(
                "timeout_sec", DEFAULT_CONFIG["modules"]["probe"]["timeout_sec"]
            )
        ),
        probe_delay_sec=float(
            probe_mod.get("delay_sec", DEFAULT_CONFIG["modules"]["probe"]["delay_sec"])
        ),
        # --- sessionrpc --------------------------------------------------------
        sessionrpc_modes=list(
            sessionrpc_mod.get(
                "modes", DEFAULT_CONFIG["modules"]["sessionrpc"]["modes"]
            )
        ),
        sessionrpc_evil_origin=str(
            sessionrpc_mod.get(
                "evil_origin",
                DEFAULT_CONFIG["modules"]["sessionrpc"]["evil_origin"],
            )
        ),
        sessionrpc_timeout_sec=int(
            sessionrpc_mod.get(
                "timeout_sec",
                DEFAULT_CONFIG["modules"]["sessionrpc"]["timeout_sec"],
            )
        ),
        sessionrpc_delay_sec=float(
            sessionrpc_mod.get(
                "delay_sec", DEFAULT_CONFIG["modules"]["sessionrpc"]["delay_sec"]
            )
        ),
        sessionrpc_max_requests=int(
            sessionrpc_mod.get(
                "max_requests",
                DEFAULT_CONFIG["modules"]["sessionrpc"]["max_requests"],
            )
        ),
        sessionrpc_captures_dir=str(
            sessionrpc_mod.get(
                "captures_dir",
                DEFAULT_CONFIG["modules"]["sessionrpc"]["captures_dir"],
            )
        ),
        sessionrpc_auth_headers=list(
            sessionrpc_mod.get(
                "auth_headers",
                DEFAULT_CONFIG["modules"]["sessionrpc"]["auth_headers"],
            )
        ),
        sessionrpc_auth_body_fields=list(
            sessionrpc_mod.get(
                "auth_body_fields",
                DEFAULT_CONFIG["modules"]["sessionrpc"]["auth_body_fields"],
            )
        ),
        sessionrpc_detect_error_envelope=bool(
            sessionrpc_mod.get(
                "detect_error_envelope",
                DEFAULT_CONFIG["modules"]["sessionrpc"]["detect_error_envelope"],
            )
        ),
        cdpcapture_pages=list(
            cdpcapture_mod.get(
                "pages", DEFAULT_CONFIG["modules"]["cdpcapture"]["pages"]
            )
        ),
        cdpcapture_host_patterns=list(
            cdpcapture_mod.get(
                "host_patterns",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["host_patterns"],
            )
        ),
        cdpcapture_cdp_port=int(
            cdpcapture_mod.get(
                "cdp_port", DEFAULT_CONFIG["modules"]["cdpcapture"]["cdp_port"]
            )
        ),
        cdpcapture_login_cookie=str(
            cdpcapture_mod.get(
                "login_cookie",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["login_cookie"],
            )
        ),
        cdpcapture_login_domain=str(
            cdpcapture_mod.get(
                "login_domain",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["login_domain"],
            )
        ),
        cdpcapture_login_timeout=int(
            cdpcapture_mod.get(
                "login_timeout",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["login_timeout"],
            )
        ),
        cdpcapture_capture_timeout=int(
            cdpcapture_mod.get(
                "capture_timeout",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["capture_timeout"],
            )
        ),
        cdpcapture_max_captures=int(
            cdpcapture_mod.get(
                "max_captures",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["max_captures"],
            )
        ),
        cdpcapture_outdir=str(
            cdpcapture_mod.get(
                "outdir", DEFAULT_CONFIG["modules"]["cdpcapture"]["outdir"]
            )
        ),
        cdpcapture_refresh_storage=bool(
            cdpcapture_mod.get(
                "refresh_storage",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["refresh_storage"],
            )
        ),
        cdpcapture_auth_headers=list(
            cdpcapture_mod.get(
                "auth_headers",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["auth_headers"],
            )
        ),
        cdpcapture_capture_verbs=list(
            cdpcapture_mod.get(
                "capture_verbs",
                DEFAULT_CONFIG["modules"]["cdpcapture"]["capture_verbs"],
            )
        ),
    )
    # Hardening knobs live in their own sections; wiring them here (rather than
    # inside the call above) keeps the diff readable and the defaults obvious.
    scan_g = g.get("scan") or {}
    tools_g = g.get("tools") or {}
    llm_g = g.get("llm") or {}
    cfg.max_expand_hosts = int(
        scan_g.get("max_expand_hosts",
                   DEFAULT_CONFIG["guardrails"]["scan"]["max_expand_hosts"])
    )
    cfg.tools_verify = str(
        tools_g.get("verify", DEFAULT_CONFIG["guardrails"]["tools"]["verify"])
    ).lower()
    if cfg.tools_verify not in ("off", "warn", "require"):
        raise ValueError(
            f"guardrails.tools.verify must be off|warn|require, got "
            f"{cfg.tools_verify!r}"
        )
    cfg.tools_lock_path = str(
        tools_g.get("lock_path", DEFAULT_CONFIG["guardrails"]["tools"]["lock_path"])
    )
    cfg.llm_allow_remote = bool(
        llm_g.get("allow_remote",
                  DEFAULT_CONFIG["guardrails"]["llm"]["allow_remote"])
    )
    cfg.llm_redact_remote = bool(
        llm_g.get("redact_remote",
                  DEFAULT_CONFIG["guardrails"]["llm"]["redact_remote"])
    )
    cfg.cdpcapture_encrypt = bool(
        cdpcapture_mod.get("encrypt",
                           DEFAULT_CONFIG["modules"]["cdpcapture"]["encrypt"])
    )
    if cfg.max_expand_hosts < 1:
        raise ValueError("guardrails.scan.max_expand_hosts must be >= 1")
    return cfg
