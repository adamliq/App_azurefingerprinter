// Labels for entraprint's key-signal kinds (entraprint/fingerprint.py).
const LABEL = {
  new_identity: "new identity", novel_ip: "new IP", novel_network: "new network (ASN)", novel_country: "new country",
  novel_app: "new application", novel_client: "new client", novel_platform: "new device platform", novel_credential: "new credential",
  novel_access_path: "new access path", rare_app: "rare application", rare_network: "rare network", external_app: "external (multi-tenant) app",
  hosting_network: "hosting/VPS network", impossible_travel: "impossible travel", resource_burst: "resource burst (token enumeration)",
  failure_burst: "failure burst", user_enumeration: "user enumeration", distributed_spray: "distributed password spray",
  client_id_spoofing: "client-id spoofing", machine_tempo: "machine-speed tempo", mfa_fatigue: "MFA fatigue", auth_cycling: "auth-method cycling",
  legacy_auth: "legacy authentication", ca_failure: "Conditional Access failure", ca_evasion: "Conditional Access evasion",
  ca_probing: "Conditional Access probing", ca_not_applied: "Conditional Access not applied", ca_gap_client: "Conditional Access gap client",
  ca_report_only: "CA report-only hit", session_multi_network: "session on many networks", device_code_lineage: "device-code lineage",
  device_registration: "device registration", new_device_prt: "new device PRT", dev_tool_client: "developer-tool client",
  bulk_change: "bulk directory change", trusted_location_mfa_skip: "MFA skipped (trusted location)", scripted_client: "scripted client",
  client_switch: "client switch", ip_churn: "IP churn", high_failure_ratio: "high failure ratio", disabled_account: "disabled account",
  break_glass_use: "break-glass account used", threat_intel_ip: "threat-intel IP", dormant_identity: "dormant identity",
  volume_spike: "volume spike", changed_then_used: "changed, then used", risky_protocol: "phishable/legacy token flow",
  unusual_hour: "unusual hour", config_weakening: "security config weakened", credential_validation: "credential validation",
  novel_resource: "new resource", risky_change: "risky directory change", risky_sign_in: "Entra risky sign-in",
  cisa_ioc: "CISA ARTEX indicator",
};
export const SIGNAL_HELP = {};
export const sigLabel = (k) => LABEL[k] || String(k).replace(/_/g, " ");
