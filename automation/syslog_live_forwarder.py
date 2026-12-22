#!/usr/bin/env python3
"""Forward selected link, VTY and Port Security events to n8n."""
import hashlib
import json
import os
import re
import fcntl
import time
import tempfile
import urllib.error
import urllib.request
from getpass import getpass
from pathlib import Path

LOG = Path("/var/log/network-devices.log")
URL = "http://127.0.0.1:5678/webhook/w6-syslog-live-observe"
STATE = Path.home() / "soar-week3/syslog_forwarder_cursor.json"
LOCK = Path.home() / "soar-week3/syslog_forwarder.lock"
PATTERN = re.compile(
    r"^\S+ (?:192\.168\.10\.253|192\.168\.20\.253) \d+: .*"
    r"(?:"
    r"%LINK-3-UPDOWN: Interface (?:Ethernet|Et)0/[0-3], "
    r"changed state to (?:up|down)"
    r"|%LINK-5-CHANGED: Interface (?:Ethernet|Et)0/[0-3], "
    r"changed state to administratively down"
    r"|%SEC_LOGIN-4-LOGIN_FAILED: Login failed "
    r"\[user: [^\]\r\n]*\] \[Source: (?:\d{1,3}\.){3}\d{1,3}\] "
    r"\[localport: \d+\] \[Reason: [^\]\r\n]+\]"
    r"|%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, "
    r"caused by MAC address (?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4} "
    r"on port (?:Ethernet|Et)0/[0-3]\."
    r")(?:\s|$)"
)
token = os.environ.get("SOAR_SYSLOG_TOKEN") or (getpass("Live Webhook token: ") if os.isatty(0) else "")
if not token:
    raise SystemExit("STOP: missing token")

def save_cursor(device, inode, offset):
    """Atomically store the next byte offset to read."""
    fd, temporary = tempfile.mkstemp(
        prefix=".syslog-cursor-", dir=STATE.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump(
                {"device": device, "inode": inode, "offset": offset},
                out,
            )
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, STATE)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


with LOCK.open("a+") as lock:
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit("STOP: another forwarder holds the lock")

    with LOG.open("rb") as log:
        identity = os.fstat(log.fileno())
        device, inode = identity.st_dev, identity.st_ino

        if STATE.exists():
            try:
                saved = json.loads(STATE.read_text(encoding="utf-8"))
                offset = saved["offset"]
                if (
                    saved["device"] != device
                    or saved["inode"] != inode
                    or type(offset) is not int
                    or not 0 <= offset <= identity.st_size
                ):
                    raise ValueError("log identity or offset changed")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise SystemExit(
                    f"STOP: cursor needs inspection ({type(exc).__name__})"
                ) from None
            log.seek(offset)
            print(f"RESUMED_FROM_SAVED_OFFSET={offset}", flush=True)
        else:
            # Skip historical entries on first startup.
            log.seek(0, os.SEEK_END)
            save_cursor(device, inode, log.tell())
            print(
                f"INITIALIZED_AT_CURRENT_EOF={log.tell()} "
                "(older unsent lines require separate review)",
                flush=True,
            )

        print("WATCHING_NEW_INTERFACE_LINES", flush=True)
        try:
            while True:
                current = LOG.stat()
                if (
                    current.st_dev != device
                    or current.st_ino != inode
                    or current.st_size < log.tell()
                ):
                    raise SystemExit("STOP: log rotated or truncated")

                position = log.tell()
                line = log.readline()
                if not line or not line.endswith(b"\n"):
                    log.seek(position)
                    time.sleep(0.3)
                    continue

                raw = line.rstrip(b"\r\n").decode("utf-8", errors="replace")
                if PATTERN.search(raw):
                    key = "W6-LIVE-FILE-" + hashlib.sha256(
                        raw.encode("utf-8")
                    ).hexdigest()
                    body = json.dumps({
                        "event_key": key,
                        "raw_message": raw,
                        "is_simulated": False,
                    }).encode("utf-8")
                    request = urllib.request.Request(
                        URL,
                        data=body,
                        headers={
                            "Content-Type": "application/json",
                            "X-SOAR-Syslog-Token": token,
                        },
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(
                            request, timeout=10
                        ) as response:
                            if response.status != 200:
                                raise SystemExit(
                                    f"STOP: HTTP {response.status}"
                                )
                    except urllib.error.HTTPError as exc:
                        raise SystemExit(
                            f"STOP: HTTP {exc.code}"
                        ) from None
                    except urllib.error.URLError as exc:
                        raise SystemExit(
                            "STOP: REQUEST_ERROR "
                            f"{type(exc.reason).__name__}"
                        ) from None

                current = LOG.stat()
                if (
                    current.st_dev != device
                    or current.st_ino != inode
                    or current.st_size < log.tell()
                ):
                    raise SystemExit(
                        "STOP: log changed before cursor save"
                    )

                save_cursor(device, inode, log.tell())
                if PATTERN.search(raw):
                    print(f"FORWARDED_HTTP_200 key={key}", flush=True)
        except KeyboardInterrupt:
            print("\nSTOPPED_BY_OPERATOR")
