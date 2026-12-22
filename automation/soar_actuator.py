#!/usr/bin/env python3
"""Check port policy and verify VLAN changes on Cisco switches."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Allow dry runs without Netmiko.
try:
    from netmiko import ConnectHandler
    from netmiko.exceptions import (
        NetmikoAuthenticationException,
        NetmikoTimeoutException,
    )
    NETMIKO_AVAILABLE = True
except ImportError:
    ConnectHandler = None  # type: ignore

    class NetmikoTimeoutException(Exception):
        pass

    class NetmikoAuthenticationException(Exception):
        pass

    NETMIKO_AVAILABLE = False


BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"
STATE_DIR = BASE_DIR / "state"
ACTION_LOG_JSONL = LOG_DIR / "actuator_actions.jsonl"
ACTION_LOG_TEXT = LOG_DIR / "actuator_actions.log"
COOLDOWN_STATE_FILE = STATE_DIR / "actuator_cooldown.json"

# Keep local port rules in sync with the lab.
DEVICE_REGISTRY: Dict[str, Dict[str, Any]] = {
    "SW-Access-1": {
        "host": os.environ.get("SW_ACCESS_1_HOST", "192.168.10.253"),
        "device_type": "cisco_ios",
        "default_vlan": 10,
        "ports": {
            "Ethernet0/0": {
                "role": "TRUNK",
                "policy": "PROTECTED",
                "description": "Uplink trunk to Core-R1 (CRITICAL - DO NOT ISOLATE)",
            },
            "Ethernet0/1": {
                "role": "ACCESS",
                "policy": "PROTECTED",
                "description": "Ubuntu Monitoring Server port (CRITICAL - DO NOT ISOLATE)",
            },
            "Ethernet0/2": {
                "role": "ACCESS",
                "policy": "ELIGIBLE",
                "description": "User VLAN 10 access port (PC-1)",
            },
            "Ethernet0/3": {
                "role": "ACCESS",
                "policy": "ELIGIBLE",
                "description": "User VLAN 10 access port (PC-2)",
            },
        },
    },
    "SW-Access-2": {
        "host": os.environ.get("SW_ACCESS_2_HOST", "192.168.20.253"),
        "device_type": "cisco_ios",
        "default_vlan": 20,
        "ports": {
            "Ethernet0/0": {
                "role": "TRUNK",
                "policy": "PROTECTED",
                "description": "Uplink trunk to Branch-R2 (CRITICAL - DO NOT ISOLATE)",
            },
            "Ethernet0/1": {
                "role": "ACCESS",
                "policy": "ELIGIBLE",
                "description": "User VLAN 20 access port (Kali-Linux endpoint)",
            },
            "Ethernet0/2": {
                "role": "ACCESS",
                "policy": "ELIGIBLE",
                "description": "User VLAN 20 access port",
            },
            "Ethernet0/3": {
                "role": "UNKNOWN",
                "policy": "UNKNOWN",
                "description": "VLAN 1 observed; endpoint connection unverified",
            },
        },
    },
    "SW-DMZ": {
        "host": os.environ.get("SW_DMZ_HOST", "192.168.50.253"),
        "device_type": "cisco_ios",
        "default_vlan": 50,
        "ports": {
            "Ethernet0/0": {
                "role": "ACCESS",
                "policy": "PROTECTED",
                "description": "DMZ Uplink to Core-R1 Et0/3 (PROTECTED)",
            },
            "Ethernet0/1": {
                "role": "ACCESS",
                "policy": "PROTECTED",
                "description": "DMZ Server port (PROTECTED infrastructure server)",
            },
        },
    },
}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def normalize_interface(raw_port: str) -> Optional[str]:
    """Normalize Ethernet aliases or return None."""
    if not raw_port or not isinstance(raw_port, str):
        return None
    cleaned = raw_port.strip()
    match = re.match(r"^(?:ethernet|eth|et|e)\s*(\d+/\d+)$", cleaned, re.IGNORECASE)
    if not match:
        return None
    return f"Ethernet{match.group(1)}"


def evaluate_local_policy(
    switch_name: str, raw_port: str
) -> Tuple[bool, str, Optional[str], Dict[str, Any]]:
    """Check the switch and port against local policy."""
    if switch_name not in DEVICE_REGISTRY:
        return (
            False,
            "INVALID_TARGET",
            None,
            {"reason": f"Switch '{switch_name}' is not in DEVICE_REGISTRY."},
        )

    normalized_port = normalize_interface(raw_port)
    if not normalized_port:
        return (
            False,
            "INVALID_TARGET",
            None,
            {"reason": f"Port '{raw_port}' is not a valid Cisco Ethernet identifier."},
        )

    switch_info = DEVICE_REGISTRY[switch_name]
    ports_map = switch_info.get("ports", {})
    if normalized_port not in ports_map:
        return (
            False,
            "BLOCKED_UNKNOWN_PORT",
            normalized_port,
            {
                "reason": (
                    f"Port '{normalized_port}' on '{switch_name}' is not registered "
                    "in local policy table; default-deny applied."
                )
            },
        )

    port_meta = ports_map[normalized_port]
    role = port_meta.get("role", "UNKNOWN")
    policy = port_meta.get("policy", "UNKNOWN")
    desc = port_meta.get("description", "")

    if role != "ACCESS" or policy != "ELIGIBLE":
        return (
            False,
            "BLOCKED_POLICY",
            normalized_port,
            {
                "reason": (
                    f"Port '{normalized_port}' on '{switch_name}' has role='{role}', "
                    f"policy='{policy}' ({desc}). Action denied."
                ),
                "port_role": role,
                "port_policy": policy,
            },
        )

    return (
        True,
        "POLICY_OK",
        normalized_port,
        {
            "reason": f"Port '{normalized_port}' is ACCESS and ELIGIBLE ({desc}).",
            "port_role": role,
            "port_policy": policy,
            "host": switch_info["host"],
            "default_vlan": switch_info["default_vlan"],
        },
    )


def load_cooldown_state() -> Dict[str, Any]:
    if not COOLDOWN_STATE_FILE.exists():
        return {"incidents": {}, "port_actions": {}}
    try:
        with COOLDOWN_STATE_FILE.open("r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                data.setdefault("incidents", {})
                data.setdefault("port_actions", {})
                return data
    except Exception:
        pass
    return {"incidents": {}, "port_actions": {}}


def save_cooldown_state(state: Dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with COOLDOWN_STATE_FILE.open("w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)


def check_and_record_cooldown(
    incident_id: str,
    switch_name: str,
    normalized_port: str,
    action: str,
    mode: str,
    cooldown_seconds: int,
    ignore_cooldown: bool = False,
) -> Tuple[bool, Optional[str]]:
    """Limit repeats by incident and port for each action and mode."""
    if ignore_cooldown or cooldown_seconds <= 0:
        return True, None

    now_ts = int(dt.datetime.now(dt.timezone.utc).timestamp())
    state = load_cooldown_state()
    incidents = state["incidents"]
    port_actions = state["port_actions"]

    inc_key = f"{incident_id}:{action}:{mode}"
    if inc_key in incidents:
        prev_ts = int(incidents[inc_key].get("timestamp_epoch", 0))
        elapsed = now_ts - prev_ts
        if elapsed < cooldown_seconds:
            return (
                False,
                f"Duplicate incident execution blocked: incident_id='{incident_id}' "
                f"(action='{action}', mode='{mode}') was already processed {elapsed}s ago "
                f"(cooldown={cooldown_seconds}s).",
            )

    port_key = f"{switch_name}:{normalized_port}:{action}:{mode}"
    if port_key in port_actions:
        prev_ts = int(port_actions[port_key].get("timestamp_epoch", 0))
        elapsed = now_ts - prev_ts
        if elapsed < cooldown_seconds:
            return (
                False,
                f"Port cooldown active: '{switch_name} {normalized_port}' "
                f"(action='{action}', mode='{mode}') was executed {elapsed}s ago "
                f"(cooldown={cooldown_seconds}s).",
            )

    record = {
        "timestamp_epoch": now_ts,
        "timestamp_utc": utc_now_iso(),
        "incident_id": str(incident_id),
        "switch": switch_name,
        "port": normalized_port,
        "action": action,
        "mode": mode,
    }
    incidents[inc_key] = record
    port_actions[port_key] = record
    save_cooldown_state(state)
    return True, None


def build_planned_commands(
    normalized_port: str, action: str, target_vlan: int
) -> List[str]:
    """Build VLAN commands without saving the startup configuration."""
    if action == "quarantine":
        return [
            f"interface {normalized_port}",
            "switchport mode access",
            f"switchport access vlan {target_vlan}",
        ]
    elif action == "recover":
        return [
            f"interface {normalized_port}",
            "switchport mode access",
            f"switchport access vlan {target_vlan}",
        ]
    raise ValueError(f"Unsupported action: {action}")


def verify_static_access_port(
    running_cfg_output: str,
    switchport_output: str,
    expected_port: str,
) -> Tuple[bool, str]:
    """Check that both outputs identify the same static access port."""
    cfg_text = running_cfg_output or ""
    sw_text = switchport_output or ""

    cfg_name = re.search(
        r"^[ \t]*interface[ \t]+(\S+)[ \t]*$",
        cfg_text,
        re.IGNORECASE | re.MULTILINE,
    )
    sw_name = re.search(
        r"^[ \t]*Name:[ \t]*(\S+)[ \t]*$",
        sw_text,
        re.IGNORECASE | re.MULTILINE,
    )
    if not cfg_name or not sw_name:
        return False, "Missing interface identity in running-config or switchport output."

    if (
        normalize_interface(cfg_name.group(1)) != expected_port
        or normalize_interface(sw_name.group(1)) != expected_port
    ):
        return False, f"Switch output does not identify target port {expected_port}."

    required_patterns = (
        (cfg_text, r"^[ \t]*switchport[ \t]+mode[ \t]+access[ \t]*$"),
        (sw_text, r"^[ \t]*Switchport:[ \t]*Enabled[ \t]*$"),
        (sw_text, r"^[ \t]*Administrative Mode:[ \t]*static access[ \t]*$"),
        (sw_text, r"^[ \t]*Operational Mode:[ \t]*static access[ \t]*$"),
    )
    if any(
        re.search(pattern, output, re.IGNORECASE | re.MULTILINE) is None
        for output, pattern in required_patterns
    ):
        return False, f"{expected_port} is not confirmed as a static access port."

    return True, f"{expected_port} is confirmed as a static access port."
    
def verify_port_vlan(
    running_cfg_output: str,
    switchport_output: str,
    expected_vlan: int,
    expected_port: Optional[str] = None,
) -> Tuple[bool, str]:
    """Verify the port, access mode and VLAN in both outputs."""
    cfg_text = running_cfg_output or ""
    sw_text = switchport_output or ""

    if expected_port is None:
        cfg_name = re.search(
            r"^[ \t]*interface[ \t]+(\S+)[ \t]*$",
            cfg_text,
            re.IGNORECASE | re.MULTILINE,
        )
        expected_port = (
            normalize_interface(cfg_name.group(1)) if cfg_name else None
        )
    if expected_port is None:
        return False, "Cannot identify the target port in running-config."

    port_ok, detail = verify_static_access_port(
        cfg_text, sw_text, expected_port
    )
    if not port_ok:
        return False, detail

    cfg_vlan_match = re.search(
        r"^[ \t]*switchport[ \t]+access[ \t]+vlan[ \t]+(\d+)[ \t]*$",
        cfg_text,
        re.IGNORECASE | re.MULTILINE,
    )
    sw_vlan_match = re.search(
        r"^[ \t]*Access Mode VLAN:[ \t]*(\d+)\b",
        sw_text,
        re.IGNORECASE | re.MULTILINE,
    )
    if not cfg_vlan_match or not sw_vlan_match:
        return False, "VLAN is not explicitly confirmed in both switch outputs."

    cfg_vlan = int(cfg_vlan_match.group(1))
    sw_vlan = int(sw_vlan_match.group(1))
    if cfg_vlan != expected_vlan or sw_vlan != expected_vlan:
        return (
            False,
            f"VLAN mismatch on {expected_port}: running-config={cfg_vlan}, "
            f"switchport={sw_vlan}, expected={expected_vlan}.",
        )

    return True, f"Verified {expected_port} is static access VLAN {expected_vlan}."
    

def write_action_log(payload: Dict[str, Any]) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    with ACTION_LOG_JSONL.open("a", encoding="utf-8") as jf:
        jf.write(json.dumps(payload, ensure_ascii=False) + "\n")

    line = (
        f"[{payload['timestamp_utc']}] incident_id={payload['incident_id']} "
        f"mode={payload['mode']} action={payload['action']} "
        f"target={payload['switch']}:{payload.get('normalized_port') or payload['raw_port']} "
        f"status={payload['status']} verified={payload['verified']} "
        f"reason=\"{payload['reason']}\"\n"
    )
    with ACTION_LOG_TEXT.open("a", encoding="utf-8") as tf:
        tf.write(line)


def execute_ssh_apply(
    host: str,
    normalized_port: str,
    planned_commands: List[str],
    target_vlan: int,
    *,
    action: str,
    incident_id: str,
    switch_name: str,
) -> Tuple[str, bool, str, Dict[str, str]]:
    """Check the apply gate and verify the VLAN after the change."""
    if os.environ.get("SOAR_ALLOW_APPLY", "false").lower() != "true":
        return (
            "BLOCKED_SAFETY_GATE",
            False,
            "Apply mode requested, but environment safety gate SOAR_ALLOW_APPLY!='true'. "
            "Staying safe without touching switch.",
            {},
        )

    if not NETMIKO_AVAILABLE:
        return (
            "ERROR_DEPENDENCY",
            False,
            "Netmiko package is not installed in the active Python environment.",
            {},
        )

    ssh_user = os.environ.get("SOAR_SSH_USER")
    ssh_password = os.environ.get("SOAR_SSH_PASSWORD")
    ssh_secret = os.environ.get("SOAR_SSH_SECRET", ssh_password)

    if not ssh_user or not ssh_password:
        return (
            "ERROR_CREDENTIALS_MISSING",
            False,
            "Environment variables SOAR_SSH_USER / SOAR_SSH_PASSWORD are not set.",
            {},
        )

    device_params = {
        "device_type": "cisco_ios",
        "host": host,
        "username": ssh_user,
        "password": ssh_password,
        "secret": ssh_secret,
        "timeout": 15,
        "conn_timeout": 10,
    }

    snapshots: Dict[str, str] = {}
    try:
        with ConnectHandler(**device_params) as conn:
            conn.enable()
            pre_cfg = conn.send_command(f"show running-config interface {normalized_port}")
            pre_sw = conn.send_command(f"show interfaces {normalized_port} switchport")
            snapshots["pre_running_config"] = pre_cfg
            snapshots["pre_switchport"] = pre_sw

            # Reject ambiguous port output before changing the VLAN.
            pre_ok, pre_detail = verify_static_access_port(
                pre_cfg, pre_sw, normalized_port
            )
            if not pre_ok:
                return ("BLOCKED_LIVE_PORT_STATE", False, pre_detail, snapshots)
            if action == "quarantine":
                import sqlite3

                match = re.search(
                    r"^[ \t]*Access Mode VLAN:[ \t]*(\d+)\b",
                    pre_sw, re.IGNORECASE | re.MULTILINE,
                )
                if match is None:
                    return ("BLOCKED_ORIGINAL_VLAN", False,
                            "Cannot read the current access VLAN.", snapshots)

                original_vlan = int(match.group(1))
                vlan_ok, detail = verify_port_vlan(
                    pre_cfg, pre_sw, original_vlan, expected_port=normalized_port
                )
                if not vlan_ok:
                    return ("BLOCKED_ORIGINAL_VLAN", False, detail, snapshots)
                if original_vlan == 999 or target_vlan != 999:
                    return ("BLOCKED_ORIGINAL_VLAN", False,
                            "Quarantine requires a move from a different VLAN to 999.",
                            snapshots)

                try:
                    STATE_DIR.mkdir(parents=True, exist_ok=True)
                    db = sqlite3.connect(STATE_DIR / "recovery.sqlite3")
                    try:
                        with db:
                            db.execute("""
                                CREATE TABLE IF NOT EXISTS quarantine_baseline (
                                    incident_id TEXT NOT NULL,
                                    switch_name TEXT NOT NULL,
                                    port_name TEXT NOT NULL,
                                    original_vlan INTEGER NOT NULL,
                                    recorded_at TEXT NOT NULL,
                                    PRIMARY KEY (incident_id, switch_name, port_name)
                                )
                            """)
                            db.execute("""
                                INSERT INTO quarantine_baseline
                                VALUES (?, ?, ?, ?, ?)
                            """, (incident_id, switch_name, normalized_port,
                                  original_vlan, utc_now_iso()))
                    finally:
                        db.close()
                except (OSError, sqlite3.Error) as exc:
                    return ("BLOCKED_RECOVERY_RECORD", False,
                            f"Could not save a new recovery record: {exc}", snapshots)
            elif action == "recover":
                import sqlite3

                vlan_ok, detail = verify_port_vlan(
                    pre_cfg, pre_sw, 999, expected_port=normalized_port
                )
                if not vlan_ok:
                    return ("BLOCKED_LIVE_PORT_STATE", False, detail, snapshots)

                try:
                    db_path = (STATE_DIR / "recovery.sqlite3").resolve()
                    db = sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True)
                    try:
                        with db:
                            db.execute("BEGIN IMMEDIATE")
                            latest = db.execute("""
                                SELECT incident_id, original_vlan
                                FROM quarantine_baseline
                                WHERE switch_name = ? AND port_name = ?
                                ORDER BY rowid DESC LIMIT 1
                            """, (switch_name, normalized_port)).fetchone()

                            if latest is None:
                                return ("BLOCKED_RECOVERY_RECORD", False,
                                        "No recovery record for this port.", snapshots)
                            if latest != (incident_id, target_vlan):
                                return ("BLOCKED_RECOVERY_MISMATCH", False,
                                        "Incident or restore VLAN does not match.", snapshots)

                            db.execute("""
                                CREATE TABLE IF NOT EXISTS recovery_attempt (
                                    incident_id TEXT NOT NULL,
                                    switch_name TEXT NOT NULL,
                                    port_name TEXT NOT NULL,
                                    reserved_at TEXT NOT NULL,
                                    PRIMARY KEY (incident_id, switch_name, port_name)
                                )
                            """)
                            attempt = db.execute("""
                                INSERT INTO recovery_attempt
                                    (incident_id, switch_name, port_name, reserved_at)
                                VALUES (?, ?, ?, ?)
                                ON CONFLICT (incident_id, switch_name, port_name)
                                DO NOTHING
                            """, (incident_id, switch_name, normalized_port, utc_now_iso()))
                            if attempt.rowcount == 0:
                                return ("BLOCKED_RECOVERY_ALREADY_ATTEMPTED", False,
                                        "Recovery already reserved for this incident and port.",
                                        snapshots)
                    finally:
                        db.close()
                except (OSError, sqlite3.Error) as exc:
                    return ("BLOCKED_RECOVERY_RECORD", False,
                            f"Cannot reserve recovery: {exc}", snapshots)

            cfg_out = conn.send_config_set(planned_commands)
            snapshots["config_session_output"] = cfg_out

            post_cfg = conn.send_command(
                f"show running-config interface {normalized_port}"
            )
            post_sw = conn.send_command(
                f"show interfaces {normalized_port} switchport"
            )
            snapshots["post_running_config"] = post_cfg
            snapshots["post_switchport"] = post_sw

            verified, verify_msg = verify_port_vlan(
                post_cfg, post_sw, target_vlan, expected_port=normalized_port
            )
            if verified:
                return ("APPLIED_VERIFIED", True, verify_msg, snapshots)
            return ("ERROR_VERIFY_FAILED", False, verify_msg, snapshots)

    except NetmikoAuthenticationException as exc:
        return (
            "ERROR_SSH_AUTH",
            False,
            f"SSH authentication failed to {host}: {exc}",
            snapshots,
        )
    except NetmikoTimeoutException as exc:
        return (
            "ERROR_SSH_TIMEOUT",
            False,
            f"SSH connection timed out to {host}: {exc}",
            snapshots,
        )
    except Exception as exc:
        return (
            "ERROR_SSH_EXCEPTION",
            False,
            f"Unexpected SSH/Netmiko error on {host}: {exc}",
            snapshots,
        )


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="SOAR Python/Netmiko Port Actuator (Default: dry-run)"
    )
    parser.add_argument(
        "--incident-id",
        required=True,
        help="Unique incident identifier from n8n/PostgreSQL (or manual test ID)",
    )
    parser.add_argument(
        "--switch",
        required=True,
        help="Target switch hostname (e.g., SW-Access-1, SW-Access-2)",
    )
    parser.add_argument(
        "--port",
        required=True,
        help="Target switch interface (e.g., Et0/1, Ethernet0/1)",
    )
    parser.add_argument(
        "--action",
        choices=["quarantine", "recover"],
        default="quarantine",
        help="Action to perform: 'quarantine' (to VLAN 999) or 'recover' (restore VLAN)",
    )
    parser.add_argument(
        "--mode",
        choices=["dry-run", "apply"],
        default="dry-run",
        help="Execution mode. Defaults to 'dry-run' (no SSH config changes).",
    )
    parser.add_argument(
        "--quarantine-vlan",
        type=int,
        default=999,
        help="Quarantine VLAN ID (default: 999)",
    )
    parser.add_argument(
        "--restore-vlan",
        type=int,
        default=None,
        help="Target VLAN ID when --action recover is used (e.g., 20)",
    )
    parser.add_argument(
        "--cooldown-seconds",
        type=int,
        default=300,
        help="Cooldown window in seconds to prevent duplicate actions (default: 300)",
    )
    parser.add_argument(
        "--ignore-cooldown",
        action="store_true",
        help="Bypass local cooldown state (for controlled administrative recovery only)",
    )
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)

    policy_ok, policy_status, normalized_port, policy_details = evaluate_local_policy(
        args.switch, args.port
    )

    if not policy_ok or normalized_port is None:
        result_payload = {
            "timestamp_utc": utc_now_iso(),
            "incident_id": str(args.incident_id),
            "switch": args.switch,
            "raw_port": args.port,
            "normalized_port": normalized_port,
            "action": args.action,
            "mode": args.mode.upper().replace("-", "_"),
            "target_vlan": None,
            "status": policy_status,
            "verified": False,
            "planned_commands": [],
            "reason": policy_details.get("reason", "Blocked by local port policy."),
        }
        write_action_log(result_payload)
        print(json.dumps(result_payload, ensure_ascii=False))
        return 2

    if args.action == "recover" and args.mode == "apply" and args.restore_vlan is None:
        result_payload = {
            "timestamp_utc": utc_now_iso(),
            "incident_id": str(args.incident_id),
            "switch": args.switch,
            "raw_port": args.port,
            "normalized_port": normalized_port,
            "action": args.action,
            "mode": "APPLY",
            "target_vlan": None,
            "status": "BLOCKED_RESTORE_VLAN_MISSING",
            "verified": False,
            "planned_commands": [],
            "reason": "Manual recovery requires an explicit --restore-vlan.",
        }
        write_action_log(result_payload)
        print(json.dumps(result_payload, ensure_ascii=False))
        return 2

    if args.action == "quarantine":
        target_vlan = args.quarantine_vlan
    else:
        target_vlan = (
            args.restore_vlan
            if args.restore_vlan is not None
            else int(policy_details.get("default_vlan", 20))
        )
    # Check prerequisites before starting the cooldown.
    if args.mode == "apply":
        preflight = None
        if os.environ.get("SOAR_ALLOW_APPLY", "false").lower() != "true":
            preflight = (
                "BLOCKED_SAFETY_GATE",
                "Apply safety gate is closed; no SSH commands sent.",
            )
        elif not NETMIKO_AVAILABLE:
            preflight = (
                "ERROR_DEPENDENCY",
                "Netmiko is unavailable in this Python environment.",
            )
        elif not os.environ.get("SOAR_SSH_USER") or not os.environ.get(
            "SOAR_SSH_PASSWORD"
        ):
            preflight = (
                "ERROR_CREDENTIALS_MISSING",
                "Switch SSH credentials are not set in this environment.",
            )

        if preflight is not None:
            status, reason = preflight
            result_payload = {
                "timestamp_utc": utc_now_iso(),
                "incident_id": str(args.incident_id),
                "switch": args.switch,
                "host": policy_details.get("host"),
                "raw_port": args.port,
                "normalized_port": normalized_port,
                "action": args.action,
                "mode": "APPLY",
                "target_vlan": target_vlan,
                "status": status,
                "verified": False,
                "planned_commands": [],
                "reason": reason,
                "snapshots": {},
            }
            write_action_log(result_payload)
            print(json.dumps(result_payload, ensure_ascii=False))
            return 4
    cooldown_ok, cooldown_reason = check_and_record_cooldown(
        incident_id=str(args.incident_id),
        switch_name=args.switch,
        normalized_port=normalized_port,
        action=args.action,
        mode=args.mode,
        cooldown_seconds=args.cooldown_seconds,
        ignore_cooldown=args.ignore_cooldown,
    )
    if not cooldown_ok:
        result_payload = {
            "timestamp_utc": utc_now_iso(),
            "incident_id": str(args.incident_id),
            "switch": args.switch,
            "raw_port": args.port,
            "normalized_port": normalized_port,
            "action": args.action,
            "mode": args.mode.upper().replace("-", "_"),
            "target_vlan": target_vlan,
            "status": "BLOCKED_COOLDOWN",
            "verified": False,
            "planned_commands": [],
            "reason": cooldown_reason,
        }
        write_action_log(result_payload)
        print(json.dumps(result_payload, ensure_ascii=False))
        return 3

    planned_commands = build_planned_commands(normalized_port, args.action, target_vlan)

    if args.mode == "dry-run":
        result_payload = {
            "timestamp_utc": utc_now_iso(),
            "incident_id": str(args.incident_id),
            "switch": args.switch,
            "host": policy_details.get("host"),
            "raw_port": args.port,
            "normalized_port": normalized_port,
            "action": args.action,
            "mode": "DRY_RUN",
            "target_vlan": target_vlan,
            "status": "DRY_RUN_READY",
            "verified": False,
            "planned_commands": planned_commands,
            "reason": (
                f"Dry-run completed: {args.switch} {normalized_port} passed policy check "
                f"for action='{args.action}' to VLAN {target_vlan}. No SSH commands sent."
            ),
        }
        write_action_log(result_payload)
        print(json.dumps(result_payload, ensure_ascii=False))
        return 0

    status, verified, reason, snapshots = execute_ssh_apply(
        host=str(policy_details["host"]),
        normalized_port=normalized_port,
        planned_commands=planned_commands,
        target_vlan=target_vlan,
        action=args.action,
        incident_id=str(args.incident_id),
        switch_name=args.switch,
    )
    result_payload = {
        "timestamp_utc": utc_now_iso(),
        "incident_id": str(args.incident_id),
        "switch": args.switch,
        "host": policy_details.get("host"),
        "raw_port": args.port,
        "normalized_port": normalized_port,
        "action": args.action,
        "mode": "APPLY",
        "target_vlan": target_vlan,
        "status": status,
        "verified": verified,
        "planned_commands": planned_commands,
        "reason": reason,
        "snapshots": snapshots,
    }
    write_action_log(result_payload)
    print(json.dumps(result_payload, ensure_ascii=False))
    return 0 if verified else 4


if __name__ == "__main__":
    sys.exit(main())
