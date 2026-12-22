#!/usr/bin/env python3
"""Read-only, local health checks for the two SOAR hosts."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request

RESULTS = []


def report(level, name, detail):
    RESULTS.append(level)
    print(f'[{level}] {name} | {detail}', flush=True)


def command(arguments, timeout=15, input_text=None):
    result = subprocess.run(arguments, input=input_text, capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f'{arguments[0]} exited {result.returncode}')
    return result.stdout.strip()


def properties(unit):
    output = command(['systemctl', '--no-pager', 'show', unit,
                      '-p', 'LoadState', '-p', 'ActiveState', '-p', 'SubState',
                      '-p', 'UnitFileState', '-p', 'Result', '-p', 'NRestarts',
                      '-p', 'MainPID', '-p', 'Restart', '-p', 'RestartUSec'])
    return dict(line.split('=', 1) for line in output.splitlines() if '=' in line)


def check_unit(unit, oneshot=False):
    values = properties(unit)
    active = values.get('ActiveState')
    if oneshot:
        healthy = values.get('Result') == 'success' and active in ('inactive', 'active', 'activating')
    else:
        healthy = active == 'active'
    detail = ', '.join(f'{key}={values.get(key, "unknown")}' for key in
                       ('ActiveState', 'SubState', 'UnitFileState', 'Result', 'NRestarts', 'Restart'))
    report('PASS' if healthy else 'FAIL', unit, detail)
    if not oneshot and values.get('UnitFileState') != 'enabled':
        report('WARN', unit + ' startup', 'Unit is not enabled')
    return values


def database(statement):
    return command(['/usr/bin/docker', 'exec', '-i', 'soar-week3-postgres-1',
                    'psql', '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                    '-U', 'soar_admin', '-d', 'soar'], timeout=20,
                   input_text='BEGIN READ ONLY;\n' + statement + '\nROLLBACK;')


def http_health(name, url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as response:
        payload = json.load(response)
        if response.status != 200 or not isinstance(payload, dict):
            raise ValueError('Unexpected health response')
    if name == 'Grafana' and payload.get('database') != 'ok':
        raise ValueError('Grafana database health is not ok')
    if name == 'n8n' and payload.get('status') != 'ok':
        raise ValueError('n8n status is not ok')
    report('PASS', name + ' HTTP', 'Local health endpoint responded successfully')


def route_check(address):
    routes = json.loads(command(['ip', '-j', '-4', 'route', 'get', address]))
    route = routes[0]
    good = route.get('dev') == 'enp0s8' and route.get('prefsrc') == '192.168.10.1'
    report('PASS' if good else 'FAIL', 'Route ' + address,
           f"dev={route.get('dev')} source={route.get('prefsrc')} via={route.get('gateway')}")


def snmp_samples():
    devices = json.loads(Path('/opt/soar-monitoring/devices.json').read_text())
    expected = []
    for device in devices:
        for index, name in device['ports'].items():
            expected.append((device['ip'], int(index), name))
    # Escape local device names before building SQL.
    def literal(value):
        return "'" + str(value).replace("'", "''") + "'"
    values = ','.join(f'({literal(ip)}::inet,{index},{literal(name)})' for ip, index, name in expected)
    output = database('''WITH expected(ip,idx,name) AS (VALUES %s)
SELECT coalesce(json_agg(row_to_json(result)), '[]'::json) FROM (
 SELECT e.ip::text AS ip,e.name AS port,s.poll_result,s.if_name,
        extract(epoch FROM (now()-s.polled_at)) AS age_seconds,
        s.polled_at,s.last_ok_at,s.admin_status,s.oper_status
 FROM expected e LEFT JOIN LATERAL (
   SELECT * FROM public.snmp_interface_samples
   WHERE device_host=e.ip AND if_index=e.idx
   ORDER BY polled_at DESC LIMIT 1
 ) s ON true ORDER BY e.ip,e.idx
) result;''' % values)
    # Ignore psql transaction tags.
    rows = json.loads(next(line for line in output.splitlines() if line.startswith('[')))
    fresh = 0
    for row in rows:
        age = row['age_seconds']
        good = (age is not None and 0 <= float(age) <= 90
                and row['poll_result'] == 'ok' and row['if_name'] == row['port'])
        fresh += int(good)
        if not good:
            report('WARN', f"SNMP {row['ip']} {row['port']}", json.dumps(row, ensure_ascii=False))
    report('PASS' if fresh == len(expected) else 'WARN', 'SNMP freshness',
           f'{fresh}/{len(expected)} interfaces have matching successful samples within 90 seconds')
    pending = len(list(Path('/var/lib/soar-monitoring/pending').glob('*.json')))
    report('PASS' if pending == 0 else 'WARN', 'Collector pending batches', str(pending))


def apply_gate():
    values = properties('soar-actuator-bridge.service')
    pid = int(values.get('MainPID', '0'))
    if pid <= 0:
        raise ValueError('Bridge has no running PID')
    environment = Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
    matches = [entry.split(b'=', 1)[1] for entry in environment
               if entry.startswith(b'SOAR_ALLOW_APPLY=')]
    gate = matches[0].decode() if matches else 'unset'
    if gate.lower() not in ('true', 'false', '1', '0', 'unset'):
        gate = 'unrecognized value'
    report('INFO', 'APPLY process environment', gate + ' (configuration display only)')


def relay_checkpoint():
    checkpoint = Path('/home/wazuh/.local/state/wazuh-n8n-relay/checkpoint.json')
    state = json.loads(checkpoint.read_text())
    root = Path('/var/ossec/logs/alerts')
    relative = Path(state['file'])
    if relative.is_absolute() or '..' in relative.parts:
        raise ValueError('Invalid checkpoint path')
    path = root / relative
    offset = state['offset']
    if type(offset) is not int or offset < 0:
        raise ValueError('Invalid offset')
    if path.exists():
        size = path.stat().st_size
        with path.open('rb') as stream:
            if offset:
                stream.seek(offset-1)
                boundary = stream.read(1) == b'\n'
            else:
                boundary = True
        active = os.path.samefile(path, root / 'alerts.json')
        report('PASS' if offset <= size and boundary else 'FAIL', 'Relay checkpoint boundary',
               f"file={relative} offset={offset} size={size} completed={state.get('completed')}")
        if active:
            report('PASS' if offset == size else 'WARN', 'Relay current file',
                   f'Checkpoint file matches alerts.json, pending_bytes={max(0,size-offset)}')
        else:
            report('WARN', 'Relay current file', 'Checkpoint refers to a different inode than alerts.json')
    elif Path(str(path)+'.gz').exists():
        report('WARN', 'Relay checkpoint', f'Archived file {relative}, offset={offset}. Review relay progress')
    else:
        report('FAIL', 'Relay checkpoint', 'Referenced daily file is missing')
    report('INFO', 'Relay delivery', 'Checkpoint position alone does not verify a new n8n receipt')


def wazuh_processes():
    result = subprocess.run(
        ['/var/ossec/bin/wazuh-control', 'status'],
        capture_output=True, text=True, timeout=20)
    if result.returncode not in (0, 1):
        raise RuntimeError(f'wazuh-control status exited {result.returncode}')
    output = result.stdout
    essential = ('wazuh-apid', 'wazuh-db', 'wazuh-analysisd', 'wazuh-remoted',
                 'wazuh-logcollector', 'wazuh-modulesd', 'wazuh-execd')
    for process in essential:
        running = any(line.strip() == process + ' is running...' for line in output.splitlines())
        report('PASS' if running else 'FAIL', process, 'running' if running else 'not confirmed running')


def safe_check(name, function, *arguments):
    try:
        return function(*arguments)
    except (OSError, RuntimeError, ValueError, KeyError, StopIteration,
            subprocess.TimeoutExpired) as error:
        report('FAIL', name, f'{type(error).__name__}: {error}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('host', choices=('automation', 'wazuh'))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error('Run using sudo to read process environment and service files')
    print('Checked UTC ' + dt.datetime.now(dt.timezone.utc).isoformat(), flush=True)
    if args.host == 'automation':
        for unit in ('docker.service', 'rsyslog.service', 'soar-syslog-forwarder.service',
                     'soar-actuator-bridge.service', 'soar-snmp-collector.timer'):
            safe_check(unit, check_unit, unit)
        safe_check('Collector service', check_unit, 'soar-snmp-collector.service', True)
        for name in ('postgres', 'n8n', 'grafana'):
            container = f'soar-week3-{name}-1'
            def inspect_container(target=container):
                state = json.loads(command(['docker', 'inspect', '--type', 'container', target]))[0]
                running = state['State']['Running']
                health = state['State'].get('Health', {}).get('Status', 'not configured')
                report('PASS' if running and health not in ('unhealthy','starting') else 'FAIL',
                       target, f'running={running} health={health} restart={state["HostConfig"]["RestartPolicy"]["Name"]}')
            safe_check(container, inspect_container)
        safe_check('n8n HTTP', http_health, 'n8n', 'http://127.0.0.1:5678/healthz')
        safe_check('Grafana HTTP', http_health, 'Grafana', 'http://127.0.0.1:3000/api/health')
        for address in ('192.168.20.253','192.168.50.253'):
            safe_check('Route '+address, route_check, address)
        safe_check('DB and SNMP', snmp_samples)
        safe_check('APPLY environment', apply_gate)
    else:
        for unit in ('wazuh-manager.service', 'wazuh-n8n-relay.service'):
            safe_check(unit, check_unit, unit)
        safe_check('Wazuh processes', wazuh_processes)
        safe_check('Relay checkpoint', relay_checkpoint)
    failed = RESULTS.count('FAIL')
    warnings = RESULTS.count('WARN')
    print(f'CHECK_RESULT failures={failed} warnings={warnings}', flush=True)
    return 2 if failed else (1 if warnings else 0)


if __name__ == '__main__':
    sys.exit(main())
