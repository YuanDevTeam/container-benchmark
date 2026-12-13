"""Align controller actions, verified phases and low-rate echo observations."""


def _difference(later, earlier):
    if later is not None and earlier is not None:
        return round(later - earlier, 3)


def _protocol(samples, flow, offset, origin, offline, end, verified):
    # Anchor the intervals to one shared, verified reply. A delayed answer to
    # a request from before the outage cannot demonstrate a new send path.
    previous = None
    matched = []
    credited = []
    for sample in samples:
        if "replyMs" not in sample:
            continue
        reply = round(sample["replyMs"] + offset, 3)
        if reply < 0 and "coreSocket" in sample:
            previous = reply
        if sample["sentMs"] + offset < offline or reply >= end:
            continue
        matched.append(reply)
        if "coreSocket" in sample:
            credited.append(reply)

    continuous = min(credited, default=None)
    formal = round((flow["responseTimeNs"] - origin) / 1e6, 3)
    # Formal probes start after the controller's offline receipt.
    first = min([*credited, formal])
    raw = min([*matched, formal])
    return {
        "lastBeforeMs": previous,
        "firstMatchedMs": raw,
        "firstVerifiedMs": first,
        "firstVerifiedSource": "continuity" if first == continuous else "phase",
        "firstContinuousVerifiedMs": continuous,
        "firstFormalMs": formal,
        "matchedGapMs": _difference(raw, previous),
        "verifiedGapMs": _difference(first, previous),
        "continuousGapMs": _difference(continuous, previous),
        "continuousLagMs": _difference(continuous, first),
        "verificationAfterFormalMs": _difference(verified, formal),
    }


def describe_handover(report):
    """Describe the first outage. Keep timing independent of case acceptance."""
    timing = report["continuity"]
    action = next(
        a
        for a in report["actions"]
        if a["action"] in ("disconnect", "disable", "rapid")
    )
    events = action.get("events", [])
    if len(events) < 2 or events[1]["event"] != "offline":
        return None
    origin = events[0]["atMs"] * 1_000_000
    offline = events[1]["atMs"] - events[0]["atMs"]
    offset = (timing["startedNs"] - origin) / 1e6
    position = next(
        i
        for i, phase in enumerate(report["phases"])
        if phase["action"] in ("disable", "disconnect", "rapid-1", "rapid-3")
    )
    transition, *later = timing["transitions"][position - 1 :]
    end = later[0]["startMs"] + offset if later else float("inf")
    phase = report["phases"][position]
    verification = next(
        (
            s["verifiedNs"]
            for s in report.get("sampling", [])
            if s["action"] == phase["action"]
        ),
        None,
    )
    verified = round((verification - origin) / 1e6, 3) if verification else None
    result = {
        "scope": "observed echo intervals, not exact downtime or phase acceptance",
        "originNs": origin,
        "offlineMs": offline,
        "formalVerifiedMs": verified,
        "monitorConfirmedMs": round(transition["confirmedMs"] + offset, 3),
    }
    for kind in ("tcp", "udp"):
        result[kind] = _protocol(
            timing[kind]["samples"],
            phase["flows"][kind],
            offset,
            origin,
            offline,
            end,
            verified,
        )
    return result
