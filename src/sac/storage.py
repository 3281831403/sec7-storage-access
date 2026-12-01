"""Storage Access API: cross-site access decisions and grant lifecycle.

One decision walks four ordered stages: the request is parsed, both origins are
reduced to site keys, the same-site short circuit and the user-gesture gate are
applied, and a grant is written under the per-top-site limit.  Grants expire,
can be revoked, and every refusal leaves the state untouched.
"""

from __future__ import annotations

TWO_LEVEL = ("co.uk", "org.uk", "com.au", "co.jp", "com.br")
GRANT_TTL = 2592000
MAX_GRANTS = 3
REQUEST_PARAMS = ("gesture", "ttl")


def _valid_host(host):
    if not host or len(host) > 253:
        return False
    for label in host.split("."):
        if not label or len(label) > 63:
            return False
        if any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789-" for ch in label):
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def _norm_origin(value):
    if not isinstance(value, str):
        raise ValueError("invalid origin")
    scheme, sep, rest = value.strip().partition("://")
    if not sep or scheme.lower() != "https" or not rest:
        raise ValueError("invalid origin")
    if "?" in rest or "#" in rest:
        raise ValueError("invalid origin")
    authority = rest.split("/", 1)[0]
    if "@" in authority:
        raise ValueError("invalid origin")
    host, colon, port = authority.partition(":")
    host = host.strip(".").lower()
    if not _valid_host(host):
        raise ValueError("invalid origin")
    if not colon:
        return "https://" + host
    if not (port.isascii() and port.isdigit()):
        raise ValueError("invalid origin")
    number = int(port)
    if not 0 < number < 65536:
        raise ValueError("invalid origin")
    if number == 443:
        return "https://" + host
    return "https://" + host + ":" + str(number)


def site_key(origin):
    """Reduce one origin to its registrable-site key, ignoring the port."""
    normalised = _norm_origin(origin)
    host = normalised.split("://", 1)[1].split(":", 1)[0]
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL:
        site = ".".join(labels[-3:])
    elif len(labels) > 2:
        site = ".".join(labels[-2:])
    else:
        site = host
    return "https://" + site


def parse_request(raw):
    """Parse ``<embedded>|<top>|gesture=<0|1>|ttl=<seconds>``."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid request")
    parts = raw.split("|")
    if len(parts) < 2:
        raise ValueError("invalid request")
    embedded = _norm_origin(parts[0])
    top = _norm_origin(parts[1])
    seen = {}
    warnings = []
    for part in parts[2:]:
        part = part.strip()
        if not part:
            continue
        field, sep, value = part.partition("=")
        field = field.strip().lower()
        if not sep or not field:
            raise ValueError("invalid request")
        if field not in REQUEST_PARAMS:
            warnings.append("unknown:" + field)
            continue
        if field in seen:
            warnings.append("duplicate:" + field)
            continue
        seen[field] = value.strip()
    gesture = False
    if "gesture" in seen:
        text = seen["gesture"]
        if text == "1":
            gesture = True
        elif text == "0":
            gesture = False
        else:
            warnings.append("gesture-invalid")
    ttl = GRANT_TTL
    if "ttl" in seen:
        text = seen["ttl"]
        if text.isascii() and text.isdigit() and 1 <= int(text) <= GRANT_TTL:
            ttl = int(text)
        else:
            warnings.append("ttl-invalid")
    return {
        "embedded": embedded,
        "top": top,
        "gesture": gesture,
        "ttl": ttl,
        "warnings": sorted(set(warnings)),
    }


def _is_stale(deadline, now):
    return now > deadline


def _check_state(state):
    if not isinstance(state, dict) or not isinstance(state.get("grants"), dict):
        raise ValueError("invalid state")
    for key, grant in state["grants"].items():
        if not isinstance(grant, dict) or "expires_at" not in grant:
            raise ValueError("invalid state")
        if "|" not in key:
            raise ValueError("invalid state")


def _copy(state):
    return {"grants": {key: dict(value) for key, value in state["grants"].items()}}


def grant(state, key, now, ttl=GRANT_TTL):
    """Write one grant for ``<top>|<embedded>`` directly."""
    _check_state(state)
    if not isinstance(key, str) or "|" not in key:
        raise ValueError("invalid key")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= GRANT_TTL:
        raise ValueError("invalid ttl")
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    top, _, embedded = key.partition("|")
    new = _copy(state)
    new["grants"][key] = {
        "expires_at": now + ttl,
        "granted_at": now,
        "top": top,
        "embedded": embedded,
    }
    return {"state": new, "codes": []}


def decide(state, request, now):
    """Decide one storage-access request and write a grant when allowed."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    parsed = parse_request(request) if isinstance(request, str) else dict(request)
    top = site_key(parsed["top"])
    embedded = site_key(parsed["embedded"])
    key = top + "|" + embedded
    untouched = _copy(state)
    if top == embedded:
        return {"state": untouched, "allow": False, "codes": ["same-site"], "key": key}
    if not parsed["gesture"]:
        return {"state": untouched, "allow": False, "codes": ["gesture-required"], "key": key}
    existing = state["grants"].get(key)
    if existing is not None and not _is_stale(existing["expires_at"], now):
        return {"state": untouched, "allow": True, "codes": ["existing-grant"], "key": key}
    active = [
        row
        for row in state["grants"].values()
        if row["top"] == top and not _is_stale(row["expires_at"], now)
    ]
    if len(active) >= MAX_GRANTS:
        return {"state": untouched, "allow": False, "codes": ["grant-limit"], "key": key}
    new = untouched
    new["grants"][key] = {
        "expires_at": now + parsed["ttl"],
        "granted_at": now,
        "top": top,
        "embedded": embedded,
    }
    return {"state": new, "allow": True, "codes": [], "key": key}


def revoke(state, key):
    """Remove one grant; revoking an unknown key is a silent no-op."""
    _check_state(state)
    if key not in state["grants"]:
        return {"state": _copy(state), "codes": []}
    new = _copy(state)
    del new["grants"][key]
    return {"state": new, "codes": []}


def expire(state, now):
    """Drop stale grants; repeats change nothing."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    new = _copy(state)
    dropped = []
    for key in sorted(new["grants"]):
        if _is_stale(new["grants"][key]["expires_at"], now):
            del new["grants"][key]
            dropped.append(key)
    return {"state": new, "dropped": tuple(dropped)}


def summary(state):
    """Count grants overall and per top-level site."""
    _check_state(state)
    by_top = {}
    for grant_row in state["grants"].values():
        top = grant_row["top"]
        by_top[top] = by_top.get(top, 0) + 1
    return {
        "grants": len(state["grants"]),
        "by_top": {key: by_top[key] for key in sorted(by_top)},
    }