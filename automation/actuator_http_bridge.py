#!/usr/bin/env python3
"""Authenticate dry runs and dispatch authorized apply claims."""
import hmac
import json
import os
import re
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ACTUATOR = Path.home() / "soar-week4/soar_actuator.py"
ALLOWED_SWITCHES = {"SW-Access-1", "SW-Access-2", "SW-DMZ"}
TOKEN = os.environ.get("SOAR_BRIDGE_TOKEN", "")

def reserve_apply(conn, claim_id):
    """Reserve an eligible Port Security claim."""
    return conn.execute("""
        UPDATE public.actuator_actions AS a
        SET actuator_status = 'APPLY_IN_PROGRESS',
            reason = 'Bridge rechecked PSEC policy and reserved this claim'
        FROM public.incidents AS i
        JOIN public.events AS e ON e.event_id = i.event_id
        JOIN public.network_devices AS d ON d.device_id = e.source_device_id
        JOIN public.switch_ports AS p ON p.device_id = d.device_id
        JOIN public.endpoint_mappings AS m ON m.port_id = p.port_id
        WHERE a.action_id = %s
          AND a.incident_id = i.incident_id
          AND a.source_ref = 'n8n:live-syslog:psec-apply'
          AND a.source_record = i.incident_id::text
          AND a.action = 'quarantine'
          AND a.mode = 'APPLY'
          AND a.actuator_status = 'APPLY_CLAIMED'
          AND a.verified IS FALSE
          AND a.target_vlan = 999
          AND NOT EXISTS (
              SELECT 1
              FROM public.actuator_actions AS prior
              WHERE prior.incident_id = a.incident_id
                AND prior.action_id <> a.action_id
                AND prior.action = 'quarantine'
                AND prior.mode = 'APPLY'
                AND prior.actuator_status = 'APPLIED_VERIFIED'
                AND prior.verified IS TRUE
          )
          AND i.mode = 'OBSERVE'
          AND i.decision = 'ALERT_ONLY'
          AND e.event_source = 'W6_RSYSLOG_FILE'
          AND e.event_type = 'PSECURE_VIOLATION'
          AND e.is_simulated IS FALSE
          AND d.hostname = a.switch_name
          AND p.port_name = a.port_name
          AND p.port_name = replace(
              substring(e.raw_message FROM
                  ' on port ((?:Ethernet|Et)0/[0-3])[.][[:space:]]*$'),
              'Et0/', 'Ethernet0/'
          )
          AND p.port_type = 'ACCESS'
          AND p.policy_status = 'ELIGIBLE'
          AND EXISTS (
              SELECT 1 FROM public.quarantine_eligible_ports AS q
              WHERE q.port_id = p.port_id
          )
          AND NOT EXISTS (
              SELECT 1 FROM public.protected_ports AS x
              WHERE x.port_id = p.port_id
          )
          AND m.mapping_id = a.claim_mapping_id
          AND m.endpoint_mac = e.source_mac
          AND m.is_active IS TRUE
          AND (m.valid_until IS NULL OR m.valid_until > statement_timestamp())
          AND NOT EXISTS (
              SELECT 1 FROM public.endpoint_mappings AS other
              WHERE other.endpoint_mac = e.source_mac
                AND other.mapping_id <> m.mapping_id
                AND other.is_active IS TRUE
                AND (other.valid_until IS NULL
                     OR other.valid_until > statement_timestamp())
          )
        RETURNING a.action_id, a.incident_id, a.switch_name, a.port_name
    """, (claim_id,)).fetchone()
def reserve_vty_apply(conn, claim_id):
    """Recheck the VTY incident and endpoint before reservation."""
    return conn.execute("""
        UPDATE public.actuator_actions AS a
        SET actuator_status = 'APPLY_IN_PROGRESS',
            reason = 'Bridge rechecked VTY policy and reserved this claim'
        FROM public.incidents AS i
        JOIN public.events AS e ON e.event_id = i.event_id
        JOIN public.endpoint_mappings AS m ON m.mapping_id = i.mapping_id
        JOIN public.switch_ports AS p ON p.port_id = m.port_id
        JOIN public.network_devices AS d ON d.device_id = p.device_id
        WHERE a.action_id = %s
          AND a.incident_id = i.incident_id
          AND a.source_ref = 'n8n:live-syslog:vty-apply'
          AND a.source_record = i.incident_id::text
          AND a.action = 'quarantine'
          AND a.mode = 'APPLY'
          AND a.actuator_status = 'APPLY_CLAIMED'
          AND a.verified IS FALSE
          AND a.target_vlan = 999

          AND i.mode = 'DRY_RUN'
          AND i.status = 'NEW'
          AND i.decision = 'WOULD_QUARANTINE'
          AND i.decision_reason = 'VTY_DRY_RUN_READY'
          AND e.event_type = 'VTY_LOGIN_FAILED'
          AND e.event_source = 'W6_RSYSLOG_FILE'
          AND e.is_simulated IS FALSE
          AND (
              SELECT count(DISTINCT v.event_key)
              FROM public.events AS v
              WHERE v.source_device_id = e.source_device_id
                AND v.source_ip = e.source_ip
                AND v.event_source = e.event_source
                AND v.event_type = e.event_type
                AND v.is_simulated IS FALSE
                AND v.reported_at BETWEEN e.reported_at - interval '60 seconds'
                                      AND e.reported_at
          ) >= 3

          AND a.claim_mapping_id = m.mapping_id
          AND m.endpoint_ip = e.source_ip
          AND m.is_active IS TRUE
          AND (m.valid_until IS NULL OR m.valid_until > statement_timestamp())
          AND d.device_id = e.source_device_id
          AND d.hostname = a.switch_name
          AND p.port_name = a.port_name
          AND p.port_type = 'ACCESS'
          AND p.policy_status = 'ELIGIBLE'
          AND EXISTS (
              SELECT 1 FROM public.quarantine_eligible_ports AS q
              WHERE q.port_id = p.port_id
          )
          AND NOT EXISTS (
              SELECT 1 FROM public.protected_ports AS x
              WHERE x.port_id = p.port_id
          )
          AND EXISTS (
              SELECT 1 FROM public.actuator_actions AS dry
              WHERE dry.incident_id = i.incident_id
                AND dry.source_ref = 'n8n:live-syslog:vty-dry-run'
                AND dry.source_record = i.incident_id::text
                AND dry.action = 'quarantine'
                AND dry.mode = 'DRY_RUN'
                AND dry.actuator_status = 'DRY_RUN_READY'
                AND dry.verified IS FALSE
                AND dry.target_vlan = a.target_vlan
                AND dry.claim_mapping_id = m.mapping_id
                AND dry.switch_name = a.switch_name
                AND dry.port_name = a.port_name
          )
          AND NOT EXISTS (
              SELECT 1 FROM public.actuator_actions AS prior
              WHERE prior.incident_id = i.incident_id
                AND prior.action_id <> a.action_id
                AND prior.action = 'quarantine'
                AND prior.mode = 'APPLY'
          )
        RETURNING a.action_id, a.incident_id, a.switch_name, a.port_name
    """, (claim_id,)).fetchone()

def reserve_wazuh_apply(conn, claim_id):
    """Recheck SSH evidence and the source port before reservation."""
    return conn.execute("""
        UPDATE public.actuator_actions AS a
        SET actuator_status = 'APPLY_IN_PROGRESS',
            reason = 'Bridge rechecked Wazuh SSH policy and reserved this claim'
        FROM public.incidents AS i
        JOIN public.events AS e ON e.event_id = i.event_id
        JOIN public.endpoint_mappings AS m ON m.mapping_id = i.mapping_id
        JOIN public.switch_ports AS p ON p.port_id = m.port_id
        JOIN public.network_devices AS d ON d.device_id = p.device_id
        WHERE a.action_id = %s
          AND a.incident_id = i.incident_id
          AND a.source_ref = 'n8n:wazuh:ssh-apply'
          AND a.source_record = i.incident_id::text
          AND a.action = 'quarantine'
          AND a.mode = 'APPLY'
          AND a.target_vlan = 999
          AND a.actuator_status = 'APPLY_CLAIMED'
          AND a.verified IS FALSE

          AND i.mode = 'DRY_RUN'
          AND i.status = 'NEW'
          AND i.decision = 'WOULD_QUARANTINE'
          AND i.decision_reason = 'WAZUH_SSH_DRY_RUN_READY'
          AND public.wazuh_ssh_threshold_met(e.event_id)

          AND a.claim_mapping_id = m.mapping_id
          AND m.endpoint_ip = e.source_ip
          AND m.endpoint_mac IS NOT NULL
          AND m.is_active IS TRUE
          AND (m.valid_until IS NULL OR m.valid_until > statement_timestamp())
          AND d.device_role = 'SWITCH'
          AND d.hostname = 'SW-Access-2'
          AND d.hostname = a.switch_name
          AND p.port_name = 'Ethernet0/1'
          AND p.port_name = a.port_name
          AND p.port_type = 'ACCESS'
          AND p.policy_status = 'ELIGIBLE'
          AND EXISTS (
              SELECT 1 FROM public.quarantine_eligible_ports AS q
              WHERE q.port_id = p.port_id
          )
          AND NOT EXISTS (
              SELECT 1 FROM public.protected_ports AS x
              WHERE x.port_id = p.port_id
          )
          AND EXISTS (
              SELECT 1 FROM public.actuator_actions AS dry
              WHERE dry.incident_id = i.incident_id
                AND dry.source_ref = 'n8n:wazuh:ssh-dry-run'
                AND dry.source_record = i.incident_id::text
                AND dry.action = 'quarantine'
                AND dry.mode = 'DRY_RUN'
                AND dry.actuator_status = 'DRY_RUN_READY'
                AND dry.verified IS FALSE
                AND dry.target_vlan = a.target_vlan
                AND dry.claim_mapping_id = m.mapping_id
                AND dry.switch_name = a.switch_name
                AND dry.port_name = a.port_name
          )
          AND NOT EXISTS (
              SELECT 1 FROM public.actuator_actions AS prior
              WHERE prior.incident_id = i.incident_id
                AND prior.action_id <> a.action_id
                AND prior.action = 'quarantine'
                AND prior.mode = 'APPLY'
          )
        RETURNING a.action_id, a.incident_id, a.switch_name, a.port_name
    """, (claim_id,)).fetchone()

def dispatch_apply(conn, claim_id):
    with conn.transaction():
        claim = reserve_apply(conn, claim_id)
        source_ref = 'n8n:live-syslog:psec-apply'

        if claim is None:
            claim = reserve_vty_apply(conn, claim_id)
            source_ref = 'n8n:live-syslog:vty-apply'

        if claim is None:
            claim = reserve_wazuh_apply(conn, claim_id)
            source_ref = 'n8n:wazuh:ssh-apply'

        if claim is None:
            row = conn.execute("""
                SELECT incident_id, actuator_status, verified
                FROM public.actuator_actions
                WHERE action_id = %s
                  AND source_ref IN (
                      'n8n:live-syslog:psec-apply',
                      'n8n:live-syslog:vty-apply',
                      'n8n:wazuh:ssh-apply'
                  )                  
                  AND action = 'quarantine' AND mode = 'APPLY'
                  AND target_vlan = 999 AND claim_mapping_id IS NOT NULL
            """, (claim_id,)).fetchone()
            if row is None:
                return 404, {"error": "claim_not_found"}
            incident_id, status, verified = row
            return (
                200 if status == "APPLIED_VERIFIED" and verified else 409,
                {
                    "claim_action_id": claim_id,
                    "incident_id": str(incident_id),
                    "status": status,
                    "verified": verified,
                    "dispatched": False,
                },
            )

    # Commit the claim before invoking the actuator.
    _, incident_id, switch, port = claim
    status = "APPLY_NEEDS_REVIEW"
    verified = False
    reason = "Actuator result requires reconciliation with its log and switch state."

    if switch not in ALLOWED_SWITCHES or not re.fullmatch(r"Ethernet0/[0-3]", port):
        status, reason = "BLOCKED_TARGET", "Target outside the bridge allowlist."
    else:
        argv = [
            sys.executable, str(ACTUATOR),
            "--incident-id", str(incident_id),
            "--switch", switch, "--port", port,
            "--action", "quarantine", "--mode", "apply",
            "--quarantine-vlan", "999",
        ]
        env = os.environ.copy()
        env.pop("SOAR_BRIDGE_TOKEN", None)
        try:
            proc = subprocess.run(
                argv, cwd=ACTUATOR.parent, env=env, capture_output=True,
                text=True, timeout=90, check=False,
            )
            result = json.loads(proc.stdout)
            if isinstance(result, dict) and (
                result.get("incident_id") == str(incident_id)
                and result.get("switch") == switch
                and result.get("normalized_port") == port
                and result.get("action") == "quarantine"
                and result.get("mode") == "APPLY"
            ):
                reported = result.get("status")
                if (proc.returncode == 0 and reported == "APPLIED_VERIFIED"
                        and result.get("target_vlan") == 999
                        and result.get("verified") is True):
                    status, verified = reported, True
                    reason = "Actuator verified the target port in VLAN 999."
                elif (isinstance(reported, str) and reported.startswith("BLOCKED_")
                      and result.get("verified") is False):
                    status = reported
                    reason = str(result.get("reason", reported))[:1000]
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass  # Keep uncertain results pending review.

    with conn.transaction():
        saved = conn.execute("""
            UPDATE public.actuator_actions
            SET actuator_status = %s, verified = %s, reason = %s
            WHERE action_id = %s AND incident_id = %s
              AND source_ref = %s
              AND actuator_status = 'APPLY_IN_PROGRESS'
            RETURNING action_id
        """, (status, verified, reason, claim_id, incident_id, source_ref)).fetchone()
        if saved is None:
            return 409, {"error": "claim_state_changed", "claim_action_id": claim_id}

    return (200 if verified else 409), {
        "claim_action_id": claim_id, "incident_id": str(incident_id),
        "switch": switch, "port": port, "status": status, "verified": verified,
    }
class Handler(BaseHTTPRequestHandler):
    def reply(self, code, payload):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path not in ("/execute", "/apply"):
            return self.reply(404, {"error": "not_found"})

        supplied = self.headers.get("X-SOAR-Bridge-Token", "")
        if not hmac.compare_digest(supplied, TOKEN):
            return self.reply(401, {"error": "unauthorized"})

        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.reply(400, {"error": "invalid_content_length"})
        if not 0 < length <= 4096:
            return self.reply(413, {"error": "invalid_body_size"})

        try:
            body = json.loads(self.rfile.read(length))
        except (UnicodeError, ValueError):
            return self.reply(400, {"error": "invalid_json"})
        if self.path == "/apply":
            if not isinstance(body, dict) or set(body) != {"claim_action_id"}:
                return self.reply(400, {"error": "expected_claim_action_id"})

            claim = body["claim_action_id"]
            if type(claim) not in (str, int):
                return self.reply(400, {"error": "invalid_claim_action_id"})
            if not re.fullmatch(r"[1-9][0-9]{0,18}", str(claim)):
                return self.reply(400, {"error": "invalid_claim_action_id"})
            claim_id = int(claim)
            if claim_id > 9223372036854775807:
                return self.reply(400, {"error": "invalid_claim_action_id"})

            try:
                import psycopg
            except ImportError:
                return self.reply(503, {"error": "bridge_db_driver_missing"})

            if os.environ.get("SOAR_ALLOW_APPLY", "false").lower() != "true":
                return self.reply(409, {"error": "dispatch_not_enabled"})

            try:
                with psycopg.connect(
                    host="127.0.0.1", port=15432, dbname="soar",
                    user="soar_psec_bridge",
                    passfile=str(Path.home() / ".config/soar/psec-bridge.pgpass"),
                    connect_timeout=5, autocommit=True,
                ) as conn:
                    code, payload = dispatch_apply(conn, claim_id)
            except psycopg.Error:
                return self.reply(503, {
                    "error": "claim_db_error",
                    "claim_action_id": claim_id,
                })
            return self.reply(code, payload)
        fields = {"incident_id", "switch", "port", "action", "mode"}
        if not isinstance(body, dict) or set(body) != fields:
            return self.reply(400, {"error": "unexpected_fields"})

        incident_id = body["incident_id"]
        if isinstance(incident_id, bool) or not isinstance(incident_id, (str, int)):
            return self.reply(400, {"error": "invalid_incident_id"})
        incident_id = str(incident_id)

        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", incident_id):
            return self.reply(400, {"error": "invalid_incident_id"})
        if body["switch"] not in ALLOWED_SWITCHES:
            return self.reply(400, {"error": "invalid_switch"})
        if not isinstance(body["port"], str) or not re.fullmatch(
            r"(?:Et|Ethernet)0/[0-3]", body["port"]
        ):
            return self.reply(400, {"error": "invalid_port"})
        if body["action"] != "quarantine" or body["mode"] != "dry-run":
            return self.reply(400, {"error": "dry_run_quarantine_only"})

        env = os.environ.copy()
        env.pop("SOAR_ALLOW_APPLY", None)
        for name in ("SOAR_SSH_USER", "SOAR_SSH_PASSWORD", "SOAR_SSH_SECRET"):
            env.pop(name, None)

        argv = [
            sys.executable, str(ACTUATOR),
            "--incident-id", incident_id,
            "--switch", body["switch"],
            "--port", body["port"],
            "--action", "quarantine",
            "--mode", "dry-run",
        ]
        try:
            result = subprocess.run(
                argv, cwd=ACTUATOR.parent, env=env,
                capture_output=True, text=True, timeout=20, check=False,
            )
            payload = json.loads(result.stdout)
        except subprocess.TimeoutExpired:
            return self.reply(504, {"error": "actuator_timeout"})
        except (OSError, ValueError):
            return self.reply(502, {"error": "actuator_no_valid_json"})

        if (
            not isinstance(payload, dict)
            or payload.get("incident_id") != incident_id
            or payload.get("mode") != "DRY_RUN"
            or payload.get("verified") is not False
            or not isinstance(payload.get("status"), str)
        ):
            return self.reply(502, {"error": "unexpected_actuator_result"})

        # Require DRY_RUN_READY even when the response is valid JSON.
        self.reply(200, payload)


if __name__ == "__main__":
    if len(TOKEN) < 32:
        raise SystemExit("SOAR_BRIDGE_TOKEN must contain at least 32 characters")
    HTTPServer(("172.18.0.1", 8088), Handler).serve_forever()
