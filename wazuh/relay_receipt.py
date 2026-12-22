def valid_db_id(value):
    if type(value) not in (str, int):
        return False
    text = str(value)
    return text.isascii() and text.isdigit() and int(text) > 0


def accepted_receipt(rule, alert_id, status, body):
    if status != 200 or not isinstance(body, dict):
        return False
    if body.get("alert_id") != alert_id or not valid_db_id(body.get("event_id")):
        return False

    receipt = body.get("receipt")
    if rule == "100002":
        return receipt == "STORED"

    if rule != "5760" or not valid_db_id(body.get("incident_id")):
        return False
    if receipt == "DECIDED":
        return body.get("decision") in ("DENY", "ALERT_ONLY")
    if receipt == "APPLIED_VERIFIED":
        return (
            body.get("verified") is True
            and body.get("actuator_status") == "APPLIED_VERIFIED"
            and valid_db_id(body.get("claim_action_id"))
        )
    return False
