from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
from typing import Any


ATTACK = {
    "failed_login_burst": {
        "id": "T1110.001",
        "name": "Password Guessing",
        "tactic": "Credential Access",
    },
    "successful_login": {
        "id": "T1078.004",
        "name": "Cloud Accounts",
        "tactic": "Initial Access, Persistence, Privilege Escalation, Defense Evasion",
    },
    "credential_persistence": {
        "id": "T1098.001",
        "name": "Additional Cloud Credentials",
        "tactic": "Persistence, Privilege Escalation",
    },
    "privilege_change": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence, Privilege Escalation",
    },
    "account_discovery": {
        "id": "T1087.004",
        "name": "Cloud Account",
        "tactic": "Discovery",
    },
    "data_access": {
        "id": "T1530",
        "name": "Data from Cloud Storage Object",
        "tactic": "Collection",
    },
}

STAGE_TITLES = {
    "failed_login_burst": "Repeated failed console authentication",
    "successful_login": "Console authentication succeeded after failures",
    "credential_persistence": "Cloud credentials or login profile created",
    "privilege_change": "Identity permissions or trust policy changed",
    "account_discovery": "Account or identity inventory queried",
    "data_access": "S3 object data accessed",
}

PERSISTENCE_EVENTS = {"CreateAccessKey", "CreateLoginProfile", "CreateVirtualMFADevice"}
PRIVILEGE_EVENTS = {
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "PutGroupPolicy",
    "CreatePolicyVersion",
    "UpdateAssumeRolePolicy",
}
DISCOVERY_EVENTS = {
    "GetAccountAuthorizationDetails",
    "ListUsers",
    "ListRoles",
    "ListPolicies",
    "ListAttachedUserPolicies",
    "ListAttachedRolePolicies",
}
QUALIFYING_PAIRS = (
    {"failed_login_burst", "successful_login"},
    {"successful_login", "credential_persistence"},
    {"credential_persistence", "privilege_change"},
    {"privilege_change", "account_discovery"},
    {"privilege_change", "data_access"},
    {"account_discovery", "data_access"},
    {"credential_persistence", "data_access"},
)


def _parse_time(value: Any, reference: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{reference}: eventTime must be an ISO-8601 string")
    try:
        timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError(f"{reference}: invalid eventTime {value!r}") from error
    if timestamp.tzinfo is None:
        raise ValueError(f"{reference}: eventTime must include a timezone")
    return timestamp.astimezone(timezone.utc)


def load_events(path: str | Path) -> list[dict[str, Any]]:
    """Load CloudTrail records from a JSON document or newline-delimited JSON."""
    source = Path(path)
    text = source.read_text(encoding="utf-8")
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        records = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"line {line_number}: invalid JSON: {error.msg}") from error
            if not isinstance(record, dict):
                raise ValueError(f"line {line_number}: each record must be a JSON object")
            records.append(record)
        if not records:
            raise ValueError("input contains no CloudTrail records")
    else:
        if isinstance(document, list):
            records = document
        elif isinstance(document, dict) and isinstance(document.get("Records"), list):
            records = document["Records"]
        elif isinstance(document, dict):
            records = [document]
        else:
            raise ValueError("input must be a CloudTrail object, Records object, array, or JSONL")

    for index, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise ValueError(f"record {index}: each CloudTrail record must be an object")
        record.setdefault("_labReference", f"record-{index:04d}")
    return records


def _actor_key(event: dict[str, Any]) -> tuple[str, str]:
    identity = event.get("userIdentity") or {}
    if not isinstance(identity, dict):
        identity = {}
    principal = identity.get("principalId") or identity.get("arn") or identity.get("userName")
    if not principal:
        principal = "unknown"
    label = identity.get("arn") or identity.get("principalId") or identity.get("userName")
    return str(principal), str(label or principal)


def _event_reference(event: dict[str, Any]) -> str:
    return str(event.get("eventID") or event["_labReference"])


def _is_failed_login(event: dict[str, Any]) -> bool:
    if event.get("eventName") != "ConsoleLogin":
        return False
    response = event.get("responseElements")
    response_status = response.get("ConsoleLogin") if isinstance(response, dict) else None
    return bool(event.get("errorCode") or event.get("errorMessage") or response_status == "Failure")


def _make_signal(
    stage: str,
    events: list[dict[str, Any]],
    explanation: str,
) -> dict[str, Any]:
    technique = ATTACK[stage]
    return {
        "stage": stage,
        "title": STAGE_TITLES[stage],
        "attack": technique,
        "confidence": "medium" if stage in {"account_discovery", "data_access"} else "high",
        "explanation": explanation,
        "evidence_refs": sorted({_event_reference(event) for event in events}),
    }


def _analyze_cluster(
    events: list[dict[str, Any]],
    actor_label: str,
    failure_threshold: int,
    failure_window_minutes: int,
) -> dict[str, Any] | None:
    signals: dict[str, dict[str, Any]] = {}
    failed_by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for event in events:
        if _is_failed_login(event):
            failed_by_ip[str(event.get("sourceIPAddress") or "unknown")].append(event)

    for source_ip, failures in failed_by_ip.items():
        for end_index, latest in enumerate(failures):
            latest_time = latest["_parsedTime"]
            matching = [
                candidate
                for candidate in failures[: end_index + 1]
                if latest_time - candidate["_parsedTime"] <= timedelta(minutes=failure_window_minutes)
            ]
            if len(matching) >= failure_threshold:
                signals["failed_login_burst"] = _make_signal(
                    "failed_login_burst",
                    matching,
                    f"{len(matching)} failed console sign-ins from {source_ip} "
                    f"within {failure_window_minutes} minutes.",
                )
                break

    if "failed_login_burst" in signals:
        burst_refs = set(signals["failed_login_burst"]["evidence_refs"])
        latest_failure_by_ip: dict[str, datetime] = {}
        for event in events:
            if _event_reference(event) in burst_refs:
                latest_failure_by_ip[str(event.get("sourceIPAddress") or "unknown")] = event["_parsedTime"]
        for event in events:
            response = event.get("responseElements")
            if (
                event.get("eventName") == "ConsoleLogin"
                and isinstance(response, dict)
                and response.get("ConsoleLogin") == "Success"
            ):
                source_ip = str(event.get("sourceIPAddress") or "unknown")
                prior_failure = latest_failure_by_ip.get(source_ip)
                if prior_failure and timedelta(0) <= event["_parsedTime"] - prior_failure <= timedelta(hours=1):
                    signals["successful_login"] = _make_signal(
                        "successful_login",
                        [
                            candidate
                            for candidate in events
                            if _event_reference(candidate) in burst_refs
                            and str(candidate.get("sourceIPAddress") or "unknown") == source_ip
                        ]
                        + [event],
                        f"A successful console sign-in from {source_ip} followed the failed-login burst.",
                    )

    event_sets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        name = event.get("eventName")
        if name in PERSISTENCE_EVENTS:
            event_sets["credential_persistence"].append(event)
        if name in PRIVILEGE_EVENTS:
            event_sets["privilege_change"].append(event)
        if name in DISCOVERY_EVENTS:
            event_sets["account_discovery"].append(event)
        if name == "GetObject" and event.get("eventSource") == "s3.amazonaws.com":
            event_sets["data_access"].append(event)

    explanations = {
        "credential_persistence": "An API call created or provisioned an identity credential.",
        "privilege_change": "An API call changed an identity policy or role trust relationship.",
        "account_discovery": "An API call enumerated account identities or authorization details.",
        "data_access": "An S3 GetObject data event was present in the supplied telemetry.",
    }
    for stage, matching in event_sets.items():
        signals[stage] = _make_signal(stage, matching, explanations[stage])

    stages = set(signals)
    if not any(pair <= stages for pair in QUALIFYING_PAIRS):
        return None

    stage_by_reference: dict[str, list[str]] = defaultdict(list)
    for stage, signal in signals.items():
        for reference in signal["evidence_refs"]:
            stage_by_reference[reference].append(stage)

    timeline = []
    for event in events:
        reference = _event_reference(event)
        event_stages = stage_by_reference.get(reference, [])
        if not event_stages:
            continue
        timestamp = event["_parsedTime"]
        timeline.append(
            {
                "time": timestamp.isoformat().replace("+00:00", "Z"),
                "event_name": str(event.get("eventName") or "UnknownEvent"),
                "event_source": str(event.get("eventSource") or "unknown"),
                "actor": actor_label,
                "source_ip": str(event.get("sourceIPAddress") or "unknown"),
                "stages": sorted(event_stages),
                "evidence_ref": reference,
            }
        )

    matched_times = [
        event["_parsedTime"]
        for event in events
        if _event_reference(event) in stage_by_reference
    ]
    first_time = min(matched_times)
    last_time = max(matched_times)
    digest = hashlib.sha256(
        f"{actor_label}|{first_time.isoformat()}|{last_time.isoformat()}".encode("utf-8")
    ).hexdigest()[:10].upper()
    ordered_signals = sorted(
        signals.values(),
        key=lambda signal: min(
            event["_parsedTime"]
            for event in events
            if _event_reference(event) in signal["evidence_refs"]
        ),
    )
    return {
        "incident_id": f"INC-{digest}",
        "actor": actor_label,
        "window_start": first_time.isoformat().replace("+00:00", "Z"),
        "window_end": last_time.isoformat().replace("+00:00", "Z"),
        "summary": f"{len(ordered_signals)} correlated behavior types associated with {actor_label}.",
        "findings": ordered_signals,
        "timeline": timeline,
    }


def analyze(
    records: list[dict[str, Any]],
    *,
    source_name: str,
    failure_threshold: int = 3,
    failure_window_minutes: int = 15,
    correlation_hours: int = 24,
) -> dict[str, Any]:
    if failure_threshold < 2:
        raise ValueError("failure threshold must be at least 2")
    if failure_window_minutes < 1 or correlation_hours < 1:
        raise ValueError("time windows must be positive")

    groups: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    for index, event in enumerate(records, start=1):
        if not isinstance(event, dict):
            raise ValueError(f"record {index}: each CloudTrail record must be an object")
        reference = str(event.get("eventID") or event.get("_labReference") or f"record-{index:04d}")
        event["_labReference"] = reference
        event["_parsedTime"] = _parse_time(event.get("eventTime"), reference)
        key, label = _actor_key(event)
        groups[key].append((label, event))

    incidents = []
    max_gap = timedelta(hours=correlation_hours)
    for actor_events in groups.values():
        actor_events.sort(key=lambda item: item[1]["_parsedTime"])
        clusters: list[list[tuple[str, dict[str, Any]]]] = []
        for actor_item in actor_events:
            if not clusters or actor_item[1]["_parsedTime"] - clusters[-1][-1][1]["_parsedTime"] > max_gap:
                clusters.append([actor_item])
            else:
                clusters[-1].append(actor_item)
        for cluster in clusters:
            cluster_events = [event for _, event in cluster]
            incident = _analyze_cluster(
                cluster_events,
                cluster[0][0],
                failure_threshold,
                failure_window_minutes,
            )
            if incident:
                incidents.append(incident)

    incidents.sort(key=lambda incident: (incident["window_start"], incident["actor"]))
    return {
        "tool": "cloudtrail-incident-investigator",
        "input_file": Path(source_name).name,
        "events_analyzed": len(records),
        "incidents": incidents,
        "notes": [
            "This report analyzes only the supplied local data; it does not connect to AWS.",
            "All included sample telemetry is fictional and synthetic.",
            "ATT&CK mappings describe behavior patterns, not proof of malicious activity.",
        ],
    }
