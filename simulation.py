"""Offline synthetic telemetry. All timestamps are Unix seconds."""

from random import Random

LEVELS = ["Critical", "High", "Medium", "Low"]
OWNERS = ["Unassigned", "Maya Chen", "Eli Brooks", "Alex Morgan"]
INDICATORS = [
    {"value": "203.0.113.42", "category": "Suspicious login", "confidence": 96},
    {"value": "198.51.100.18", "category": "Credential abuse", "confidence": 87},
    {"value": "relay.example.invalid", "category": "Untrusted relay", "confidence": 74},
]
RULES = {
    "Suspicious login detected": (
        "Critical",
        "A successful login used a flagged source or unfamiliar device.",
        "Verify the device with the account owner. Review MFA records and revoke suspicious sessions.",
    ),
    "Repeated authentication failures": (
        "High",
        "Five failures occurred within five minutes for one account and source.",
        "Compare sign-in history with expected activity. Review rate limits and check for a subsequent success.",
    ),
    "Privileged role change": (
        "Medium",
        "A synthetic identity received elevated permissions.",
        "Match the grant to an approved change and review effective permissions.",
    ),
    "Untrusted relay observed": (
        "High",
        "The proxy recorded a fictional watchlist domain.",
        "Review proxy records and confirm whether the destination is approved.",
    ),
    "Policy review overdue": (
        "Low",
        "The sample endpoint missed its scheduled policy review.",
        "Confirm the policy owner and schedule a configuration review.",
    ),
}


def record(state, event):
    logs = state["logs"]
    event["id"] = f"EV-{10000 + len(logs)}"
    logs.insert(0, event)
    kind = event["event"]
    if kind == "Login success":
        if not event["new_device"] and event["source"] not in [
            i["value"] for i in INDICATORS
        ]:
            return
        kind = "Suspicious login detected"
    elif kind == "Login failure":
        matches = [
            e
            for e in logs
            if 0 <= event["time"] - e["time"] <= 300
            and all(e[k] == event[k] for k in ("source", "account", "event"))
        ]
        if len(matches) != 5:
            return
        kind = "Repeated authentication failures"
    elif kind not in RULES:
        return
    alerts = state["alerts"]
    alerts.insert(
        0,
        {
            "id": f"ALT-{2401 + len(alerts)}",
            "title": kind,
            "severity": RULES[kind][0],
            "evidence": event["id"],
            "time": event["time"],
            "source": event["source"],
            "account": event["account"],
            "status": "Open",
        },
    )


def simulate(state, scenario, now, account="alex.demo"):
    for j in range(5 if scenario == "Failures" else 1):
        record(
            state,
            {
                "time": now,
                "account": account,
                "new_device": scenario == "Login",
                "source": {"Login": "203.0.113.42", "Failures": "198.51.100.18"}.get(
                    scenario, "192.0.2.9"
                ),
                "event": "Login failure" if scenario == "Failures" else "Login success",
            },
        )


def create_case(state, alert, now, actor):
    item = {
        "id": f"INC-{501 + len(state['incidents'])}",
        "alert": alert["id"],
        "title": alert["title"],
        "severity": alert["severity"],
        "status": "Open",
        "owner": "Unassigned",
        "time": now,
        "history": [{"time": now, "actor": actor, "action": "Investigation created"}],
    }
    state["incidents"].insert(0, item)
    alert["status"] = "Investigating"
    return item


def seed(now):
    rng = Random(42)
    state = {"alerts": [], "incidents": [], "logs": [], "audit": []}
    for hour in reversed(range(24)):
        count = [
            24,
            32,
            20,
            41,
            54,
            37,
            69,
            45,
            31,
            40,
            25,
            34,
            56,
            78,
            54,
            39,
            47,
            28,
            34,
            58,
            45,
            65,
            39,
            25,
        ][hour]
        for j in range(count):
            t = now - hour * 3600 - 3550 + j * 3500 // count
            kind = rng.choices(
                ["Login success", "Policy sync", "Session ended", *list(RULES)[2:]],
                [45, 25, 20, 4, 2, 4],
            )[0]
            record(
                state,
                {
                    "time": t,
                    "account": rng.choice(
                        ["m.chen", "svc.backup", "e.brooks", "a.morgan"]
                    ),
                    "event": kind,
                    "new_device": rng.random() < 0.028,
                    "source": "relay.example.invalid"
                    if kind == "Untrusted relay observed"
                    else f"192.0.2.{rng.randint(3, 99)}",
                },
            )
        if hour % 2:
            simulate(state, "Failures", now - hour * 3600 - 30, "svc.reports")
    simulate(state, "Failures", now - 38, "m.chen")
    simulate(state, "Login", now - 12)
    for a in reversed(state["alerts"][4::7]):
        case = create_case(state, a, a["time"] + 1, "Automation")
        case["owner"] = rng.choice(OWNERS[1:])
        case["status"] = rng.choice(["Investigating", "Resolved"])
        a["status"] = case["status"]
        case["history"].append(
            {
                "time": a["time"] + 2,
                "actor": case["owner"],
                "action": "Assigned · " + case["status"],
            }
        )
    state["audit"] = sorted(
        [dict(h, target=c["id"]) for c in state["incidents"] for h in c["history"]],
        key=lambda h: -h["time"],
    )
    return state
