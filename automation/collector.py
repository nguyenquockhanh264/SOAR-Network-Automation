#!/usr/bin/env python3
"""Collect SNMP samples and store them in PostgreSQL."""
import concurrent.futures
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid

ROOT = Path('/opt/soar-monitoring')
STATE = Path('/var/lib/soar-monitoring')
NAME = '.1.3.6.1.2.1.1.5.0'
UPTIME = '.1.3.6.1.2.1.1.3.0'
IFNAME = '.1.3.6.1.2.1.31.1.1.1.1'
ADMIN = '.1.3.6.1.2.1.2.2.1.7'
OPER = '.1.3.6.1.2.1.2.2.1.8'


def sql(value):
    if value is None:
        return 'NULL'
    if isinstance(value, int):
        return str(value)
    return "'" + str(value).replace("'", "''") + "'"


def database(statement, timeout=20):
    result = subprocess.run(
        ['/usr/bin/docker', 'exec', '-i', 'soar-week3-postgres-1',
         'psql', '-X', '-v', 'ON_ERROR_STOP=1', '-U', 'soar_admin', '-d', 'soar'],
        input=statement, text=True, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('PostgreSQL command failed: ' + result.stderr[-1000:])
    return result.stdout


def parse_values(output):
    values = {}
    for line in output.splitlines():
        match = re.fullmatch(r'(\.[\d.]+) = (.*)', line.strip())
        if match:
            values[match[1]] = match[2]
    return values


def text_value(value):
    if not value.startswith('STRING: '):
        raise ValueError('Expected SNMP string')
    return value[8:].strip().strip('"')


def integer_value(value):
    match = re.fullmatch(r'(?:(?:INTEGER|Timeticks):\s*)?(\d+)', value)
    if not match:
        raise ValueError('Expected numeric SNMP value')
    return int(match[1])


def poll(device):
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat()
    ports = device['ports']
    oids = [NAME, UPTIME]
    for index in ports:
        oids.extend([f'{IFNAME}.{index}', f'{ADMIN}.{index}', f'{OPER}.{index}'])
    # Net-SNMP reads credentials from the local config.
    environment = dict(os.environ, SNMPCONFPATH=str(ROOT / 'snmp'), LC_ALL='C', MIBS='')
    rows = []
    try:
        result = subprocess.run(
            ['/usr/bin/snmpget', '-v2c', '-On', '-Oe', '-Ot', '-t', '2', '-r', '1',
             device['ip'], *oids], capture_output=True, text=True,
            timeout=7, env=environment)
        if result.returncode:
            label = 'timeout' if 'Timeout:' in result.stderr else 'snmp_error'
            raise RuntimeError(label)
        values = parse_values(result.stdout)
        system_name = text_value(values[NAME])
        uptime = integer_value(values[UPTIME])
        for index, expected_name in ports.items():
            actual_name = text_value(values[f'{IFNAME}.{index}'])
            admin = integer_value(values[f'{ADMIN}.{index}'])
            oper = integer_value(values[f'{OPER}.{index}'])
            if actual_name != expected_name:
                rows.append([int(index), expected_name, 'ifindex_mismatch', None, None])
            elif admin not in (1, 2, 3) or oper not in range(1, 8):
                rows.append([int(index), expected_name, 'invalid_status', None, None])
            else:
                rows.append([int(index), actual_name, 'ok', admin, oper])
    except (RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        label = str(error) if isinstance(error, RuntimeError) else 'decode_or_process_error'
        system_name, uptime = None, None
        rows = [[int(index), name, label, None, None] for index, name in ports.items()]
    return [dict(device_host=device['ip'], polled_at=timestamp, sys_name=system_name,
                 uptime_ticks=uptime, if_index=row[0], if_name=row[1],
                 poll_result=row[2], admin_status=row[3], oper_status=row[4]) for row in rows]


def insert_batch(path):
    batch = json.loads(path.read_text())
    entries = []
    for number, row in enumerate(batch['rows'], 1):
        entries.append('(' + ','.join(sql(value) for value in [
            batch['id'], number, row['polled_at'], row['device_host'], row['if_index'],
            row['sys_name'], row['if_name'], row['poll_result'], row['admin_status'],
            row['oper_status'], row['uptime_ticks']]) + ')')
    statement = '''BEGIN;
SET LOCAL lock_timeout = '3s';
SET LOCAL statement_timeout = '12s';
WITH incoming(source_file,sample_no,polled_at,device_host,if_index,sys_name,
              if_name,poll_result,admin_status,oper_status,uptime_ticks) AS (
VALUES %s
), typed AS (
SELECT source_file,sample_no,polled_at::timestamptz,device_host::inet,if_index,
       sys_name,if_name,poll_result,admin_status::smallint,oper_status::smallint,
       uptime_ticks::bigint FROM incoming
)
INSERT INTO public.snmp_interface_samples
(source_file,sample_no,polled_at,device_host,if_index,sys_name,if_name,poll_result,
 admin_status,oper_status,uptime_ticks,gap_s,last_ok_at)
SELECT t.*, round(extract(epoch FROM (t.polled_at - p.last_poll)))::integer,
       CASE WHEN t.poll_result='ok' THEN t.polled_at ELSE p.last_ok END
FROM typed t
LEFT JOIN LATERAL (
 SELECT max(s.polled_at) AS last_poll,
        max(s.polled_at) FILTER (WHERE s.poll_result='ok') AS last_ok
 FROM public.snmp_interface_samples s
 WHERE s.device_host=t.device_host AND s.if_index=t.if_index
   AND s.polled_at < t.polled_at
) p ON true
ON CONFLICT (source_file,sample_no) DO NOTHING;
COMMIT;''' % ',\n'.join(entries)
    database(statement)
    path.unlink()


def main():
    STATE.mkdir(parents=True, exist_ok=True)
    lock = (STATE / 'collector.lock').open('w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise RuntimeError('Another collector is running')
    spool = STATE / 'pending'
    spool.mkdir(exist_ok=True)
    # Retry queued batches first. The primary key prevents duplicates.
    for path in sorted(spool.glob('*.json')):
        insert_batch(path)
    devices = json.loads((ROOT / 'devices.json').read_text())
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        rows = [row for group in executor.map(poll, devices) for row in group]
    identifier = 'LIVE-' + dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ') + '-' + uuid.uuid4().hex
    path = spool / (identifier + '.json')
    temporary = path.with_suffix('.tmp')
    with temporary.open('w') as output:
        json.dump(dict(id=identifier, rows=rows), output)
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(path)
    insert_batch(path)
    ok = sum(row['poll_result'] == 'ok' for row in rows)
    print(f'BATCH_STORED id={identifier} samples={len(rows)} ok={ok} errors={len(rows)-ok}', flush=True)
    for device in devices:
        subset = [row for row in rows if row['device_host'] == device['ip']]
        print(f"DEVICE {device['name']} {device['ip']} results={','.join(sorted({row['poll_result'] for row in subset}))}", flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(f'COLLECTOR_FAILED {error}', file=sys.stderr, flush=True)
        sys.exit(1)
