import gzip
import json
from datetime import date
from pathlib import Path

ALERTS_DIR = Path("/var/ossec/logs/alerts")
CHECKPOINT = Path.home() / ".local/state/wazuh-n8n-relay/checkpoint.json"
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def daily_name(day):
    return f"{day.year}/{MONTHS[day.month - 1]}/ossec-alerts-{day.day:02d}.json"


def next_available_daily(day):
    """Return the earliest existing daily archive after day."""
    candidates = set()
    for path in ALERTS_DIR.glob("*/*/ossec-alerts-*.json*"):
        if not path.is_file():
            continue
        name = path.relative_to(ALERTS_DIR).as_posix().removesuffix(".gz")
        try:
            year, month, filename = name.split("/")
            candidate = date(int(year), MONTHS.index(month) + 1,
                             int(filename[-7:-5]))
        except ValueError:
            continue
        if candidate > day and daily_name(candidate) == name:
            candidates.add(candidate)
    return daily_name(min(candidates)) if candidates else None


def resume_position():
    state = json.loads(CHECKPOINT.read_text(encoding="utf-8"))
    if type(state.get("version")) is not int or state["version"] != 1:
        raise ValueError("Phiên bản checkpoint không được hỗ trợ")

    name = state["file"]
    year, month, filename = name.split("/")
    day = date(int(year), MONTHS.index(month) + 1, int(filename[-7:-5]))
    if daily_name(day) != name:
        raise ValueError(f"Tên file trong checkpoint không hợp lệ: {name}")

    offset = state["offset"]
    if type(offset) is not int or offset < 0 or type(state["completed"]) is not bool:
        raise ValueError("Offset hoặc trạng thái completed không hợp lệ")

    if state["completed"]:
        next_name = next_available_daily(day)
        if next_name is None:
            raise FileNotFoundError(f"Chưa có file cảnh báo sau {name}")
        return next_name, 0
    return name, offset


def open_daily(name):
    path = ALERTS_DIR / name
    try:
        return path.open("rb")
    except FileNotFoundError:
        return gzip.open(str(path) + ".gz", "rb")


if __name__ == "__main__":
    name, offset = resume_position()
    with open_daily(name) as stream:
        stream.seek(offset)
        first_line = stream.readline()
    print(f"RESUME_FILE={name}")
    print(f"START_OFFSET={offset} FIRST_LINE_BYTES={len(first_line)}")
