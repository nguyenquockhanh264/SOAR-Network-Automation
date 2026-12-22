import gzip
import hashlib
import os
import json
import time
from pathlib import Path

from relay_cursor import ALERTS_DIR, CHECKPOINT, next_available_daily, open_daily, resume_position
from relay_delivery import deliver_once, save_checkpoint


def decode_alert_line(line, name, start):
    if not line.startswith(b"\x00"):
        return json.loads(line)

    payload = line.lstrip(b"\x00")
    # Accept only a valid JSON object after stripping leading NULs.
    alert = json.loads(payload.decode("utf-8"))
    if not isinstance(alert, dict):
        raise ValueError("NUL-prefixed payload is not a JSON object")

    evidence_dir = CHECKPOINT.parent / "corrupt-lines"
    evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    digest = hashlib.sha256(line).hexdigest()
    evidence = evidence_dir / f"{name.replace('/', '_')}.{start}.{digest}.bin"
    try:
        fd = os.open(evidence, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if evidence.read_bytes() != line:
            raise ValueError("Existing corruption evidence does not match")
    else:
        with os.fdopen(fd, "wb") as saved:
            saved.write(line)
            saved.flush()
            os.fsync(saved.fileno())
    directory = os.open(evidence_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    print(f"NUL_PREFIX_RECOVERED file={name} offset={start} "
          f"removed={len(line)-len(payload)} alert_id={alert.get('id')} "
          f"evidence={evidence.name}", flush=True)
    return alert

WEBHOOK = "http://192.168.56.10:5678/webhook/wazuh-ssh-alert"


def daily_rotation_finished(name, stream, offset):
    from datetime import date
    from relay_cursor import MONTHS

    year, month, filename = name.split('/')
    day = date(int(year), MONTHS.index(month) + 1, int(filename[-7:-5]))
    old_path = ALERTS_DIR / name
    if next_available_daily(day) is None:
        return False
    try:
        opened = os.fstat(stream.fileno())
        old = old_path.stat()
        active = (ALERTS_DIR / 'alerts.json').stat()
    except FileNotFoundError:
        return False
    same_old = (opened.st_dev, opened.st_ino) == (old.st_dev, old.st_ino)
    active_changed = (opened.st_dev, opened.st_ino) != (active.st_dev, active.st_ino)
    return same_old and active_changed and opened.st_size == old.st_size == offset


def run_day(name, offset):
    archived = Path(str(ALERTS_DIR / name) + ".gz")
    state = {"version": 1, "file": name, "offset": offset, "completed": False}

    with open_daily(name) as stream:
        if stream.seek(offset) != offset:
            raise ValueError(f"Checkpoint vượt cuối file: {name} offset={offset}")
        if offset:
            stream.seek(offset - 1)
            previous_byte = stream.read(1)

            if not previous_byte:
                raise ValueError(
                    f"Checkpoint vượt cuối file: {name} offset={offset}"
                )

            if previous_byte != b"\n":
                # Resume only at a complete record.
                window_start = max(0, offset - 65536)
                stream.seek(window_start)
                prefix = stream.read(offset - window_start)

                if len(prefix) != offset - window_start:
                    raise ValueError("File changed during checkpoint recovery")

                boundary = prefix.rfind(b"\n")

                if boundary < 0 and window_start != 0:
                    raise ValueError(
                        f"Không tìm được ranh giới dòng: {name} offset={offset}"
                    )

                recovered = window_start + boundary + 1
                stream.seek(recovered)
                candidate = stream.readline(1048577)

                if (not candidate.endswith(b"\n")
                        or len(candidate) > 1048576
                        or not recovered < offset < stream.tell()):
                    raise ValueError(
                        f"Dòng phục hồi không hoàn chỉnh: {name} offset={offset}"
                    )

                try:
                    record = json.loads(
                        candidate.lstrip(b"\x00").decode("utf-8")
                    )
                except (ValueError, UnicodeError) as exc:
                    raise ValueError(
                        f"JSON phục hồi không hợp lệ: {name} offset={offset}"
                    ) from exc

                if (not isinstance(record, dict)
                        or not isinstance(record.get("rule"), dict)
                        or not isinstance(record.get("agent"), dict)
                        or not record.get("id")
                        or record["rule"].get("id") is None):
                    raise ValueError("Invalid Wazuh record during recovery")

                stream.seek(recovered)
                print(
                    f"CHECKPOINT_REALIGNED file={name} "
                    f"old_offset={offset} recovered_offset={recovered} "
                    f"rewind_bytes={offset-recovered}",
                    flush=True,
                )

        while True:
            start = stream.tell()
            line = stream.readline()

            if not line:
                if archived.is_file():
                    # The archive may contain records beyond the old EOF.
                    with gzip.open(archived, "rb") as archive:
                        if archive.seek(start) != start:
                            raise ValueError(f"Bản nén ngắn hơn checkpoint: {name}")
                        if archive.read(1):
                            raise ValueError(
                                f"Bản nén còn dữ liệu sau offset {start}: {name}; cần đối chiếu"
                            )
                    save_checkpoint(CHECKPOINT, {**state, "offset": start, "completed": True})
                    print(f"DAY_COMPLETE file={name} offset={start}", flush=True)
                    return
                if daily_rotation_finished(name, stream, start):
                    save_checkpoint(CHECKPOINT, {**state, "offset": start, "completed": True})
                    print(f"DAY_COMPLETE_ROTATED file={name} offset={start}", flush=True)
                    return
                time.sleep(1)
                continue

            if not line.endswith(b"\n"):
                if archived.is_file():
                    raise ValueError(f"Dòng cuối bản lưu chưa hoàn chỉnh: {name} offset={start}")
                stream.seek(start)
                time.sleep(1)
                continue

            try:
                alert = decode_alert_line(line, name, start)
            except ValueError as exc:
                raise ValueError(f"JSON lỗi: {name} offset={start}") from exc

            state["offset"] = stream.tell()
            rule = str(alert.get("rule", {}).get("id", ""))
            agent = alert.get("agent", {}).get("id")
            if agent != "001" or rule not in ("5760", "100002"):
                save_checkpoint(CHECKPOINT, state)
                continue

            delay = 2
            while not deliver_once(alert, WEBHOOK, CHECKPOINT, state):
                print(f"RETRY id={alert['id']} in={delay}s", flush=True)
                time.sleep(delay)
                delay = min(delay * 2, 60)


def main():
    while True:
        try:
            name, offset = resume_position()
            run_day(name, offset)
        except FileNotFoundError:
            # The next daily file may not exist yet.
            time.sleep(2)


if __name__ == "__main__":
    main()
