"""
SENTINEL – Realistic Network, Endpoint & SIEM Telemetry Enrichment
Synthesizes authentic enterprise network attributes (VLAN IPs, endpoint IDs,
protocols, payload sizes, auth status, and CEF syslog formatting) for every
simulated event without touching real hosts or networks.
"""

import hashlib
from typing import Dict, Tuple

from simulation.event_model import ActionType, Decision, SimulationEvent


DEPT_SUBNETS: Dict[str, str] = {
    "Engineering": "10.10.12",
    "Finance": "10.10.24",
    "Human Resources": "10.10.30",
    "Legal": "10.10.36",
    "Marketing": "10.10.42",
    "Executive": "10.10.50",
    "IT Security": "10.10.8",
    "Operations": "10.10.16",
}

HOST_PREFIXES: Dict[str, str] = {
    "Engineering": "WS-ENG",
    "Finance": "LT-FIN",
    "Human Resources": "WS-HR",
    "Legal": "LT-LEG",
    "Marketing": "WS-MKT",
    "Executive": "MBP-EXE",
    "IT Security": "SEC-SOC",
    "Operations": "OPS-JUMP",
}

ACTION_PROTOCOLS: Dict[ActionType, str] = {
    ActionType.READ: "HTTPS/443",
    ActionType.WRITE: "SMB/445",
    ActionType.COPY: "SFTP/22",
    ActionType.BULK_COPY: "SMB-ARCHIVE/445",
    ActionType.DELETE: "FS-PURGE/445",
    ActionType.ACCESS_ATTEMPT: "TLS-AUTH/443",
    ActionType.LOGIN: "OIDC-SSO/443",
    ActionType.LOGOUT: "OIDC-SSO/443",
    ActionType.TRANSFER: "HTTPS-EGRESS/443",
    ActionType.PRINT: "IPP-SPOOL/631",
    ActionType.QUERY: "PGSQL/5432",
    ActionType.SCAN: "LDAP-ENUM/389",
    ActionType.PERMISSION_REQUEST: "IAM-API/8443",
    ActionType.STAGING: "LOCAL-TMP/IPC",
}

ACTION_PAYLOAD_RANGES: Dict[ActionType, Tuple[int, int]] = {
    ActionType.READ: (28, 340),
    ActionType.WRITE: (45, 620),
    ActionType.COPY: (1400, 9200),
    ActionType.BULK_COPY: (48000, 320000),
    ActionType.DELETE: (12, 180),
    ActionType.ACCESS_ATTEMPT: (1, 4),
    ActionType.LOGIN: (2, 12),
    ActionType.LOGOUT: (1, 4),
    ActionType.TRANSFER: (35000, 290000),
    ActionType.PRINT: (450, 4800),
    ActionType.QUERY: (64, 2400),
    ActionType.SCAN: (18, 260),
    ActionType.PERMISSION_REQUEST: (2, 8),
    ActionType.STAGING: (18000, 145000),
}

CLASSIFICATION_MULTIPLIER: Dict[str, float] = {
    "Public": 0.7,
    "Confidential": 1.0,
    "Restricted": 1.35,
    "Top Secret": 1.75,
}


def _stable_octet(seed_text: str, low: int = 11, high: int = 240) -> int:
    digest = hashlib.sha256(seed_text.encode("utf-8")).digest()
    return low + (int.from_bytes(digest[:2], "big") % (high - low + 1))


def enrich_event_telemetry(event: SimulationEvent) -> SimulationEvent:
    """
    Populate realistic network, endpoint, payload volume, and session attributes
    onto a SimulationEvent when not already specified.
    """
    actor_seed = f"{event.actor_id}:{event.actor_dept}"
    event_seed = f"{event.event_id}:{event.actor_id}:{event.asset_id}:{event.action.name}"

    if not event.source_ip:
        if event.actor_profile_id == "PROF-EXT-01" or "impossible-travel" in event.scenario_tag:
            third = _stable_octet(event_seed + ":ext3", 10, 240)
            fourth = _stable_octet(event_seed + ":ext4", 10, 250)
            event.source_ip = f"185.220.{third}.{fourth}"
            event.geo_zone = "External-Untrusted-ASN"
        elif event.is_contractor:
            fourth = _stable_octet(actor_seed + ":con", 20, 190)
            event.source_ip = f"10.99.4.{fourth}"
            event.geo_zone = "Contractor-ZeroTrust-VDI"
        elif event.is_after_hours:
            fourth = _stable_octet(actor_seed + ":vpn", 30, 220)
            event.source_ip = f"172.24.18.{fourth}"
            event.geo_zone = "Corp-VPN-Split"
        else:
            subnet = DEPT_SUBNETS.get(event.actor_dept, "10.10.99")
            fourth = _stable_octet(actor_seed + ":lan", 15, 240)
            event.source_ip = f"{subnet}.{fourth}"
            event.geo_zone = "HQ-Campus-LAN"

    if not event.host_id:
        if event.actor_profile_id == "PROF-EXT-01":
            event.host_id = f"EXT-RELAY-{_stable_octet(event_seed, 1, 99):02d}"
        elif event.is_contractor:
            event.host_id = f"VDI-CON-{_stable_octet(actor_seed, 10, 99):02d}"
        else:
            prefix = HOST_PREFIXES.get(event.actor_dept, "WS-CORP")
            event.host_id = f"{prefix}-{_stable_octet(actor_seed, 101, 299)}"

    if not event.protocol:
        event.protocol = ACTION_PROTOCOLS.get(event.action, "HTTPS/443")

    if not event.session_id:
        sess_digest = hashlib.sha256(
            f"{event.correlation_id}:{event.actor_id}".encode("utf-8")
        ).hexdigest()[:8].upper()
        event.session_id = f"SES-{sess_digest}"

    if event.bytes_transferred_kb <= 0:
        low_kb, high_kb = ACTION_PAYLOAD_RANGES.get(event.action, (16, 256))
        frac = _stable_octet(event_seed + ":bytes", 0, 1000) / 1000.0
        raw_kb = low_kb + frac * (high_kb - low_kb)
        mult = CLASSIFICATION_MULTIPLIER.get(event.asset_classification, 1.0)
        if not event.is_permitted and event.action == ActionType.ACCESS_ATTEMPT:
            mult = 1.0
        event.bytes_transferred_kb = round(raw_kb * mult, 1)

    if not event.auth_status:
        if not event.is_permitted:
            if event.action == ActionType.ACCESS_ATTEMPT:
                event.auth_status = "401 AUTH_DENIED"
            else:
                event.auth_status = "403 RBAC_VIOLATION"
        elif event.decision == Decision.BLOCKED:
            event.auth_status = "403 DLP_CONTAINED"
        elif event.decision == Decision.FLAGGED:
            event.auth_status = "202 FLAGGED_REVIEW"
        else:
            event.auth_status = "200 OK_MFA"

    return event


def format_cef_line(event: SimulationEvent) -> str:
    """Format an enriched SimulationEvent into an ArcSight CEF SIEM syslog record."""
    enrich_event_telemetry(event)
    rule_sig = event.matched_rule_ids[0] if event.matched_rule_ids else "BASELINE-OK"
    sev_num = max(1, min(10, round(event.risk_score / 10)))
    ts_str = event.timestamp.strftime("%b %d %H:%M:%S")
    return (
        f"{ts_str} sentinel-siem CEF:0|SENTINEL|UEBA-SOC|3.5|{rule_sig}|"
        f"{event.scenario_id}:{event.action.value}|{sev_num}|"
        f"src={event.source_ip} shost={event.host_id} suser={event.actor_id} "
        f"proto={event.protocol} dstAsset={event.asset_id} "
        f"out={event.bytes_transferred_kb:.1f}KB status={event.auth_status} "
        f"score={event.risk_score} bayes={event.bayesian_posterior:.2f} "
        f"stage={event.kill_chain_stage}"
    )
