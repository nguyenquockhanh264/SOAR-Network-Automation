import json
import os
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from relay_receipt import accepted_receipt

OPENER = build_opener(ProxyHandler({}))


def post_alert(url, payload):
    request = Request(
        url, data=payload, method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with OPENER.open(request, timeout=130) as response:
            return response.status, json.load(response)
    except HTTPError as error:
        with error:
            return error.code, {}


def save_checkpoint(path, state):
    path = Path(path)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as temp:
        temp_path = Path(temp.name)
        try:
            json.dump(state, temp)
            temp.write("\n")
            temp.flush()
            os.fsync(temp.fileno())
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp_path, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temp_path.unlink(missing_ok=True)


def deliver_once(alert, url, checkpoint, next_state, post=post_alert):
    alert_id = alert["id"]
    rule = str(alert["rule"]["id"])
    payload = json.dumps({
        "id": "WAZuh-" + alert_id,
        "full_log": alert["full_log"],
        "alert": alert,
    }).encode("utf-8")

    try:
        status, body = post(url, payload)
    except (OSError, ValueError) as error:
        print(f"DELIVERY_ERROR id={alert_id} error={type(error).__name__}", flush=True)
        return False

    if not accepted_receipt(rule, alert_id, status, body):
        print(f"RECEIPT_PENDING id={alert_id} http={status}", flush=True)
        return False

    save_checkpoint(checkpoint, next_state)
    print(f"ACK id={alert_id} event_id={body['event_id']} offset={next_state['offset']}",
          flush=True)
    return True
