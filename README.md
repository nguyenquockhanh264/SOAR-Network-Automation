# SOAR Network Automation

This project monitors a simulated enterprise network and automates incident response. It handles four scenarios: Port Security violations, interface flapping, failed VTY logins on switches, and failed SSH logins on a DMZ server.

The lab uses n8n to coordinate response decisions, PostgreSQL to store policies and incident history, and Python to verify switch ports and apply authorized VLAN changes. Moving an access port to VLAN 999 provides logical isolation at Layer 2. Interface flapping triggers an alert only.

## Run the offline tests

From the repository root, run the following command with Python 3.

```bash
python -BS -m unittest discover -s tests -v
```

The tests use synthetic switch output and relay responses to check port identity, VLAN verification, and acknowledgment handling. They run without SSH, n8n, PostgreSQL, or network devices. They do not test the live system end to end.

## Trace a Port Security event

[`syslog_live_forwarder.py`](automation/syslog_live_forwarder.py) filters switch messages and forwards matching events to n8n. Follow these nodes in [the Syslog workflow](workflows/syslog.json) to trace an eligible event.

| Workflow node | What to check |
| --- | --- |
| Record event | Which event did PostgreSQL store? |
| PSEC - Find dry-run candidate | Does the address match an eligible switch port? |
| PSEC - Request actuator dry-run | Can the actuator prepare the proposed commands? |
| PSEC - Claim quarantine apply | Did the workflow obtain authorization to proceed? |
| PSEC - Dispatch quarantine apply | Which claim did the workflow send to the bridge? |
| PSEC - Read apply result from DB | Did the actuator verify the VLAN change? |

The [HTTP bridge](automation/actuator_http_bridge.py) rechecks the claim. The [actuator](automation/soar_actuator.py) validates the port and reads back the VLAN from the switch. A successful dry run alone does not confirm isolation. See the workflow’s `connections` section for the rejection paths.

## Repository guide

| Directory | Contents |
| --- | --- |
| [automation](automation/) | Syslog forwarder, SNMP collector, actuator, HTTP bridge, and host health checks |
| [workflows](workflows/) | n8n workflows for switch events and Wazuh SSH alerts |
| [wazuh](wazuh/) | SSH decoder and rule, alert relay, checkpoint handling, receipt validation, and host health checks |
| [database](database/) | PostgreSQL schema with seven tables, two views, and one function |
| [grafana](grafana/) | Dashboard for network monitoring and incident review |
| [tests](tests/) | Offline tests for switch verification and relay receipts |

The two `system_health.py` files contain different checks for the automation and Wazuh hosts.

## Report version and scope

The [snapshot cited in Appendix C](https://github.com/nguyenquockhanh264/SOAR-Network-Automation/tree/4a7330429f5a2ad0aaf9f190d448401583408aad) combines Python sources exported on 13 December 2026, n8n workflows and a Grafana dashboard exported on 14 December, and the PostgreSQL schema exported on 22 December.

The `events` table includes `failures_60s`, `risk_score`, `risk_level`, and `risk_version`. The schema export contains no event records or endpoint mappings. Restoring it has not been tested. The `CREATE SCHEMA public` statement may fail if the schema already exists. Do not load the dump into a running lab database.

## Lab precautions

- Use an isolated lab. The workflow templates are inactive, but they can change switch VLANs once configured and enabled. Do not overwrite active workflows.
- Credential references, instance metadata, and webhook IDs were removed. Telegram chat IDs were replaced with `REPLACE_CHAT_ID`. Node names, connections, and queries were preserved.
- Review internal addresses, filesystem paths, container names, service accounts, and webhook paths before publishing. The repository omits deployment passwords, virtual machines, event data, and full deployment settings.
- Read the Syslog forwarder as source code. Importing it can execute module-level code.
