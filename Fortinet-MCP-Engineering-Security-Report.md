# Fortinet MCP Server v2.0 — Engineering & Security Report

**Audience:** Network Security Engineering / Architecture review
**Scope:** Review of the attached legacy FortiGate MCP repo and the rebuilt, FortiManager/FortiAnalyzer-mediated, security-hardened MCP Server for Agentic AI (Incident, Event, Change management).
**Status:** Implementation complete and compiling; SAST clean (0 findings); 42/42 security/DAST tests passing.

> Terminology note: the requirement mentioned "SATS/DATS". These are interpreted as **SAST** (Static Application Security Testing) and **DAST** (Dynamic Application Security Testing). Both were performed — see section G.

---

## A. Repository Assessment Report (legacy repo)

The attached repository (`fortigate-mcp-server-main`, ~4,189 LOC Python) is a **direct-to-FortiGate REST wrapper**, not a FortiManager/FortiAnalyzer-mediated server. It is unsafe to expose to autonomous agents in its current form. Findings, most severe first:

| # | Severity | Finding | Evidence |
|---|----------|---------|----------|
| 1 | Critical | **Architectural mismatch.** Connects directly to each FortiGate via `/api/v2` REST. No FortiManager and no FortiAnalyzer integration at all. This violates the core requirement that configuration/change flows through FMG and investigation through FAZ. | `core/fortigate.py`; absence of any FMG/FAZ client |
| 2 | Critical | **Unrestricted change tools with no approval, dry-run, ticket, or RBAC.** `create/update/delete` for firewall policy, address, service, route, and VIP write straight to the device. An agent can mutate production firewalls in one call. | `tools/firewall.py`, `tools/network.py`, `tools/routing.py`, `tools/virtual_ip.py`, `tools/definitions.py` |
| 3 | Critical | **Runtime device registration as MCP tools.** `add_device` / `remove_device` are exposed tools, letting an agent register arbitrary devices with arbitrary credentials. | `tools/device.py` |
| 4 | High | **No inbound authentication by default.** `AuthConfig.require_auth` defaults to `False`; example `allowed_origins` is `["*"]` (CORS wildcard). | `config/models.py`, `server_http.py` |
| 5 | High | **Secrets in plaintext JSON.** `config/config.example.json` carries inline `username`/`password`/`api_token`. | `config/config.example.json` |
| 6 | High | **TLS verification disabled in examples/docs** (`verify_ssl: false`). | config examples, README |
| 7 | High | **No audit trail.** Only basic app logging; no per-call audit record, no correlation IDs, no tamper-evidence. Secrets can land in logs. | `core/logging.py` |
| 8 | High | **No input validation / output sanitization / prompt-injection defense.** Raw JSON from the device is returned to the agent verbatim, including log/comment free-text. | throughout `tools/` and `formatting/` |
| 9 | Medium | **No in-app rate limiting.** Config keys exist but are unused; only nginx-level guidance. | `config/models.py` |
| 10 | Medium | **Binds `0.0.0.0` by default.** | `server_http.py` |

**One thing done right:** the Dockerfile runs as a non-root `appuser` and has a healthcheck.

**Important caveat on the legacy SAST result:** running `bandit` against the legacy code returned *no high-severity* issues. This is misleading — bandit does not detect the design-level failures above (missing authz, unrestricted change tools, no approval gate). A clean SAST run on an unsafe design is not evidence of safety. This is precisely why DAST and an architecture review were required in addition to SAST.

**Conclusion:** rather than patch the wrapper, the server was **rebuilt** around a governed execution model. The legacy direct-FortiGate code was not carried forward; there are currently **zero direct-FortiGate tools** in v2.0 (everything is FMG/FAZ-mediated).

---

## B. Target Architecture

Full detail is in `docs/ARCHITECTURE.md`. Summary:

```
                          ┌──────────────────────────────────────────┐
   AI Agents (Incident /  │            Fortinet MCP Server            │
   Event / Change)        │                                          │
        │  bearer token    │  FastMCP transport (TLS, deny-by-default) │
        ▼                  │            │                              │
  ┌───────────┐            │  ┌─────────▼─────────┐                    │
  │  MCP tool │──────────► │  │ Governed pipeline │  (single funnel)   │
  │   call    │            │  │ 1 rate limit      │                    │
  └───────────┘            │  │ 2 RBAC (tool)     │                    │
                           │  │ 3 ADOM scope      │                    │
                           │  │ 4 change ticket   │                    │
                           │  │ 5 approval verify │                    │
                           │  │ 6 handler         │──┐                 │
                           │  │ 7 sanitize output │  │                 │
                           │  │ 8 audit (1 record)│  │                 │
                           │  └───────────────────┘  │                 │
                           │       │ circuit breakers │                 │
                           │  ┌────▼─────┐   ┌────────▼────┐            │
                           │  │ FMG client│   │ FAZ client  │ (RO)      │
                           │  └────┬─────┘   └────────┬────┘            │
                           └───────┼──────────────────┼────────────────┘
                                   ▼                  ▼
                            FortiManager        FortiAnalyzer
                          (config / change)    (logs / investigation)
                                   ▼
                         Managed FortiGates (FortiOS 8.x)
```

Key properties:
- **Single governed execution pipeline** (`tools/registry.py` → `ToolContext.execute`). Every tool call passes through rate-limit → RBAC → ADOM scope → change-ticket → approval → handler → output sanitization → exactly one audit record. **Nothing bypasses approval or audit.**
- **FMG-mediated changes** with workspace lock/commit/unlock; **FAZ is read-only by design** (the FAZ client has no write methods).
- **Deny-by-default** auth; secrets only via env/vault (never JSON); TLS verification on by default.
- **Fail-safe**: circuit breakers open on FMG/FAZ failure and return a safe `CircuitOpenError` rather than retrying blindly; the pipeline degrades to read-only behaviour when a backend is unavailable.

---

## C. Fortinet MCP Tool Catalogue

The registry exposes **69 allowlisted tools** (no generic passthrough). Distribution: **55 read-only, 5 low-risk-write, 8 high-risk-write, 1 destructive**; 50 via FortiManager, 19 via FortiAnalyzer.

Common governance metadata applied per tool: `system` (FMG/FAZ), `risk_level`, `adom_scoped` (ADOM must be in the caller's role allowlist), `requires_change_ticket`, approval requirement (auto for high/destructive), per-tool rate limit, and a fixed audit field set (`ts, correlation_id, principal, role, tool, risk_level, system, outcome, adom, vdom, device, policy_package, change_ticket, approval_id, dry_run, input_summary[redacted], detail, duration_ms`). All tools fail safe: on any validation/authz/approval/backend error they return a structured, secret-free error and write a `denied`/`rejected`/`error` audit record — never a partial write.

### Health & general (FortiManager / FortiAnalyzer, read-only)
| Tool | System | Risk | ADOM | Purpose |
|------|--------|------|------|---------|
| check_fortimanager_connectivity | FMG | read_only | – | Verify FMG reachability/auth |
| check_fortianalyzer_connectivity | FAZ | read_only | – | Verify FAZ reachability/auth |
| list_adoms | FMG | read_only | – | List ADOMs (filtered to allowlist) |
| list_managed_fortigates | FMG | read_only | ✔ | Devices managed in an ADOM |
| get_fortigate_health | FMG | read_only | ✔ | Device health via FMG |
| get_fortigate_ha_status | FMG | read_only | ✔ | HA status via FMG |
| get_config_sync_status | FMG | read_only | ✔ | Config DB/sync (drift indicator) |
| get_interface_status | FMG | read_only | ✔ | Operational interface status (FMG-aggregated) |
| get_vpn_tunnel_status | FMG | read_only | ✔ | IPsec/SSL VPN tunnel status |
| get_sdwan_health | FMG | read_only | ✔ | SD-WAN member/SLA health |
| get_license_status | FMG | read_only | ✔ | License + FortiGuard subscription status |
| check_install_job_status | FMG | read_only | – | Install/commit job state |

### FortiAnalyzer logs & investigation (read-only, ADOM-scoped, window+row capped)
| Tool | System | Risk | Purpose |
|------|--------|------|---------|
| query_traffic_logs | FAZ | read_only | Traffic logs |
| query_event_logs | FAZ | read_only | System event logs |
| query_security_logs | FAZ | read_only | Consolidated security/attack logs |
| query_ips_logs | FAZ | read_only | IPS/intrusion logs |
| query_antivirus_logs | FAZ | read_only | Antivirus detection logs |
| query_web_filter_logs | FAZ | read_only | Web filter logs |
| query_application_control_logs | FAZ | read_only | App-control logs |
| query_vpn_logs | FAZ | read_only | VPN event logs |
| query_system_logs | FAZ | read_only | System (event category) logs |
| get_log_details | FAZ | read_only | Field-level detail for one log entry |
| correlate_incident_events | FAZ | read_only | Correlate traffic+security for a src IP over a window |
| generate_incident_evidence_report | FAZ | read_only | Structured incident evidence package |
| export_event_summary_report | FAZ | read_only | Operational event summary |
| query_dlp_logs | FAZ | read_only | Data loss prevention (DLP) logs |
| query_ssl_inspection_logs | FAZ | read_only | SSL/SSH inspection logs |
| get_top_talkers | FAZ | read_only | Aggregate top talkers (srcip/dstip/app/user/service/dstport) |
| get_bandwidth_summary | FAZ | read_only | Aggregate bandwidth/session summary |
| get_event_handler_alerts | FAZ | read_only | FAZ event-handler / incident alerts |

**Input contract for log tools:** `adom`, `start`, `end` (ISO-8601; window must be ≤ `max_log_window_seconds`, default 86 400 s), optional `filter_expr`, optional `device`, `limit` (≤ `max_log_rows`, default 1 000). **Output:** structured list of log records; *all free-text fields (msg, threatname, url, comment) are wrapped in `<untrusted_data>` and injection-neutralized; secrets are redacted.*

### FortiManager policy & object reads (read-only, ADOM-scoped)
get_policy_packages, get_firewall_policies, get_policy_by_id, get_address_objects, get_service_objects, get_vip_objects, get_address_groups, get_service_groups, get_nat_rules, get_security_profiles, get_interfaces, get_zones, get_routing_table, where_used, get_policy_hit_count, detect_unused_policies, detect_shadowed_policies, detect_redundant_policies, validate_policy_risk, validate_proposed_policy_change, generate_change_plan, generate_rollback_plan, run_pre_change_validation, run_post_change_validation, check_change_approval_status.

New reads added in v2.1: `get_nat_rules` (central-SNAT + DNAT/VIP), `get_security_profiles` (antivirus|ips|webfilter|application|ssl-ssh|dnsfilter|file-filter — profile type validated against an allowlist), `get_address_groups`/`get_service_groups`, `get_interfaces`/`get_zones`/`get_routing_table`, `where_used` (change-impact: which policies reference an object — object type validated against an allowlist), and `get_policy_hit_count`.

`validate_policy_risk` / `analyze_proposed_change` return a 0–100 risk score (broad src/dst +25 each, ANY service +25, any-any-any +25, NAT+broad +10, no-logging +5) and a BLOCK/ALLOW recommendation; score ≥ 50 forces elevated approval.

### Change management (FortiManager — write/destructive, ticket + approval enforced)
| Tool | Risk | Ticket | Approval | Notes |
|------|------|--------|----------|-------|
| create_candidate_address_object | low_risk_write | ✔ | – | Candidate object in workspace |
| create_candidate_service_object | low_risk_write | ✔ | – | Candidate object in workspace |
| create_candidate_address_group | low_risk_write | ✔ | – | Candidate address group; members validated |
| create_candidate_service_group | low_risk_write | ✔ | – | Candidate service group; members validated |
| install_policy_package_dry_run | low_risk_write | ✔ | – | FMG install **preview** only |
| create_candidate_policy_change | high_risk_write | ✔ | ✔ | Broad src/dst rejected unless elevated |
| modify_candidate_policy_change | high_risk_write | ✔ | ✔ | Re-approval if payload changes |
| enable_disable_policy | high_risk_write | ✔ | ✔ | Soft containment (no delete) |
| reorder_policy | high_risk_write | ✔ | ✔ | Position validated (`before`/`after`) |
| discard_workspace_changes | high_risk_write | ✔ | ✔ | Abandon uncommitted candidates |
| submit_change_for_approval | high_risk_write | ✔ | ✔ | Privileged; `can_approve` role only |
| install_policy_package | high_risk_write | ✔ | ✔ | Requires `confirm_install=true` |
| rollback_change | high_risk_write | ✔ | ✔ | Requires `confirm_rollback=true`; revision restore |
| delete_candidate_policy_change | destructive | ✔ | ✔ | Highest gate |

**Approval tokens** are HMAC-signed and bound to `tool + adom + change_ticket + payload_hash + timestamp + approver`, single-use (replay-protected), and TTL-limited (default 900 s). Any change to the payload invalidates the token → "re-approval required".

---

## D. Agent Workflow Mapping

Detailed runnable examples are in `docs/AGENT_WORKFLOWS.md`. Mapping summary:

**Incident Management Agent** (role `incident_reader`, read-only):
1. `correlate_incident_events(adom, src_ip, window)` → traffic + security correlation.
2. `query_ips_logs` / `query_antivirus_logs` / `query_web_filter_logs` to enrich (action: allowed/blocked/denied/reset/quarantined).
3. `get_firewall_policies` / `get_policy_by_id` to resolve the matching policy, ADOM, package, VDOM, interface.
4. `generate_incident_evidence_report` → structured evidence.
5. Containment is **not** a read-only action: any block/quarantine is proposed as a candidate change and routed through the Change path with human approval.

**Event Management Agent** (role `event_reader`, read-only):
`list_managed_fortigates` → `get_fortigate_health`, `get_fortigate_ha_status`, `get_config_sync_status` (drift), `get_interface_status`, `get_vpn_tunnel_status`, `get_sdwan_health`, `get_license_status`, `check_install_job_status`; `query_event_logs`/`query_system_logs` and `get_event_handler_alerts` for repeated-event/anomaly detection, plus `get_top_talkers`/`get_bandwidth_summary` for operational summaries.

**Change Management Agent** (role `change_author`, cannot self-approve):
1. `validate_proposed_policy_change` / `validate_policy_risk` (shadowing, redundancy, unused, broad scope, risky service, NAT).
2. `create_candidate_policy_change` (ticket required; broad scope blocked unless elevated).
3. `run_pre_change_validation` → `generate_change_plan` + `generate_rollback_plan`.
4. `submit_change_for_approval` → human approver issues a bound approval token.
5. `install_policy_package_dry_run` (preview) → `install_policy_package` (`confirm_install=true`, approval token) → `check_install_job_status`.
6. `run_post_change_validation`; `rollback_change` on failure.

---

## E. Security Control Design

**Access & authorization:** deny-by-default; bearer auth required; constant-time token comparison (`hmac.compare_digest`); per-role `max_risk` + optional tool allowlist + ADOM allowlist + `can_approve`; separate FMG and FAZ credentials; no raw API passthrough; FAZ client has no write methods.

**Change safety:** mandatory change ticket and HMAC-bound, single-use, TTL-limited approval for high/destructive risk; dry-run (FMG install preview) before install; explicit `confirm_install` / `confirm_rollback` flags; FMG workspace lock/commit/unlock; broad/`any` scope blocked unless elevated; post-change validation; rollback via revision restore.

**Input validation** (`validation/validators.py`): strict validators for identifier, ADOM, VDOM, policy package, device name, object name, interface, IP, CIDR (default route `/0` blocked), FQDN, port, port range, protocol, action, policy ID, time window (hard cap) and row limit (hard cap), change ticket. `assert_not_broad` blocks `all/any/0.0.0.0/0/::/0/*` unless elevated.

**Prompt-injection & data safety** (`sanitization/sanitizers.py`): all Fortinet-origin data treated as untrusted; secrets/tokens/keys/PEM/JWT redacted; injection phrases ("ignore previous instructions", "you are now", role tags, "override approval/rbac") neutralized; free-text fields wrapped in `<untrusted_data>`; structured outputs bounded.

**Operational security:** TLS required; secrets via env/vault only; structured per-call audit with correlation IDs; optional HMAC **hash-chained, tamper-evident** audit trail (`verify_chain()` detects tampering); per-principal token-bucket rate limiting; circuit breakers fail safe; redacting log filter on every record (stderr-safe for stdio); hardened non-root container; CI runs ruff, mypy, bandit, pip-audit, gitleaks, trivy.

---

## G. SAST & DAST Validation Report

### SAST — bandit (static analysis of `src/`)
**Command:** `bandit -r src/`
**Result:** `No issues identified.` — 0 Low / 0 Medium / 0 High across 2,151 LOC.

During hardening, bandit initially flagged four findings, all triaged as false positives and annotated inline with `# nosec <ID> + justification`:

| ID | Location | Disposition |
|----|----------|-------------|
| B110 try/except/pass | FMG/FAZ client `close()` | Best-effort logout on shutdown; replaced bare `pass` with a debug log; non-fatal by design |
| B104 bind-all | `validators.py` `_BROAD_TOKENS` | String literal `0.0.0.0` is in a **denylist of values to reject**, not a bind address |
| B104 bind-all | `loader.py` posture check | Defensive comparison that **warns against** binding `0.0.0.0`; not a bind |

A clean SAST run is necessary but not sufficient — see the legacy caveat in section A. The real safety guarantees are validated dynamically below.

### DAST — security test suite (`tests/test_security.py`)
**Command:** `PYTHONPATH=src python -m pytest tests/test_security.py -q` → **42 passed.**

v2.1 added 13 tests covering the new tools: RBAC on all new reads, profile-type and where-used-type allowlist validation, top-talkers field validation, log-window caps on aggregates, alert free-text sanitization, and full ticket+approval gating on `enable_disable_policy`, `reorder_policy` (including bad-position rejection and reader-denied), and the new group-creation tools.

Each requested DAST scenario is covered by an executing test:

| Requirement | Test(s) | Result |
|-------------|---------|--------|
| Authentication failure | `test_rbac_rejects_bad_token`, `test_rbac_authn_ok` | pass |
| Authorization failure (deny-by-default) | `test_reader_blocked_from_write`, `test_unknown_tool_denied` | pass |
| ADOM scope enforcement | `test_adom_scope_enforced` | pass |
| Invalid tool inputs | `test_validate_ip_bad`, `test_cidr_rejects_default_route`, `test_change_ticket_required` | pass |
| Prompt injection in logs/object names | `test_injection_neutralized`, `test_log_output_is_sanitized`, `test_structure_wraps_free_text_and_redacts_keys` | pass |
| Secret leakage in output | `test_secret_redaction`, `test_log_output_is_sanitized` | pass |
| Excessive log query range | `test_time_window_cap`, `test_log_query_window_enforced` | pass |
| Excessive result rows | `test_row_limit_cap` | pass |
| Rate limiting | `test_rate_limit` | pass |
| Unsafe / broad change attempt | `test_broad_source_rejected_on_create`, `test_assert_not_broad_blocks`, `test_detects_any_any` | pass |
| Missing approval token | `test_write_requires_approval` | pass |
| Approval tampering / replay | `test_approval_payload_tampering_rejected` | pass |
| Valid approval succeeds | `test_write_succeeds_with_valid_approval` | pass |
| Dry-run / explicit install confirm | `test_install_requires_explicit_confirm` | pass |
| Audit integrity & tamper detection | `test_audit_hash_chain_integrity`, `test_audit_chain_file` | pass |

**Dependency scan:** CI runs `pip-audit --strict` and `trivy` on the image (HIGH/CRITICAL fail the build).

### Final security sign-off checklist
- [x] No generic/raw Fortinet API passthrough tool exists
- [x] No direct-FortiGate change tools (FMG-mediated only)
- [x] Deny-by-default inbound auth; constant-time token check
- [x] Secrets only via env/vault; loader rejects inline secrets
- [x] TLS verification on by default; CORS wildcard forbidden
- [x] High-risk/destructive changes require ticket + bound, single-use approval
- [x] Dry-run available; explicit confirm flags on install/rollback
- [x] Broad/any scope blocked unless elevated
- [x] Log windows and row counts hard-capped
- [x] All Fortinet output sanitized + injection-neutralized + secret-redacted
- [x] Tamper-evident, per-call audit with correlation IDs
- [x] Circuit breakers fail safe; per-principal rate limiting
- [x] SAST clean (0 findings); 42/42 DAST tests pass
- [x] Hardened non-root container; CI security gates defined

---

## L. Assumptions, Gaps & Items Needing Your Confirmation

**You must provide (placeholders in `config/config.example.json` / `.env.example`):**
1. FMG and FAZ hostnames/VIPs and ports.
2. Exact **ADOM names** for the allowlists (currently `<ADOM_NAME_1/2>`).
3. Least-privilege service accounts: a **change-capable FMG** account scoped to those ADOMs, and a **read-only FAZ** account. Whether you use username/password or API key per system.
4. Random secrets: approval signing key, audit HMAC key, and one bearer token per principal (`openssl rand -hex 32`).
5. TLS server cert/key for the MCP endpoint, and CA bundle(s) for verifying FMG/FAZ.
6. Whether each target ADOM is in **workspace/workflow mode** (drives lock/commit behaviour).

**Assumptions made:**
- FMG runs a JSON-RPC API at `/jsonrpc`; FAZ log search uses the async start→poll→fetch pattern. Validate against your FMG/FAZ versions.
- Target managed devices run **FortiOS 8.x**; FMG/FAZ are 7.4/7.6-class. The server records a `fortios_target_version` but does not yet branch behaviour by version.

**Known gaps / not yet implemented (require your confirmation before building):**
- **Device-monitor endpoint shapes need field-verification against your FMG version.** The status tools (`get_interface_status`, `get_vpn_tunnel_status`, `get_sdwan_health`, `get_license_status`) and aggregates (`get_top_talkers`, `get_bandwidth_summary`, `get_event_handler_alerts`) are implemented as **FMG/FAZ-aggregated reads** (no per-device "run on device" proxy), per your confirmation that FMG aggregates this data. The exact JSON field names returned vary by FMG/FAZ build — validate the parsed shapes against your environment and tell me of any differences so I can adjust the field maps.
- Audit immutability is *tamper-evident* (hash chain) but not *tamper-proof*; for true immutability, ship the JSONL to a WORM store / SIEM (recommended).
- `analyze_policy_hit_count` relies on FMG-surfaced hit counts; confirm your FMG aggregates FortiGate hit-count data.

**Residual risks:**
- Approval security depends on operational separation of the approver principal and protection of the signing key — keep `change_author` and `change_approver` as distinct principals with distinct tokens.
- Prompt-injection neutralization is defense-in-depth, not a guarantee; agents should still treat `<untrusted_data>` as non-instructional.
- Rate limits and circuit-breaker thresholds are starting values — tune to your FMG/FAZ capacity.
