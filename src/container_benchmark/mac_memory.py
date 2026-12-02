"""Validate the Network Extension's final Mach footprint receipt."""

from __future__ import annotations

from .memory_policy import assess_memory

FINAL_OBSERVATION_POINT = "after-core-stop-destroy-and-observer-join"
TASK_VM_INFO_REV3_WORDS = 84
PROCESS_SCOPE = "network-extension-process"
MEMORY_COVERAGE = (
    "initialization",
    "active",
    "drain",
    "core-stop",
    "core-destroy",
    "observer-join",
    "final-kernel-read",
)


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _uint(value, *, positive=False):
    return (
        type(value) is int and (value > 0 if positive else value >= 0) and value < 2**64
    )


def evaluate(extension, *, qualified, applicable=True):
    """Require a kernel lifetime peak from the full provider process."""
    extension = _mapping(extension)
    memory = _mapping(extension.get("memory"))
    usage = _mapping(extension.get("usage"))
    pid, current, peak = (
        extension.get("pid"),
        memory.get("currentBytes"),
        memory.get("lifetimePeakBytes"),
    )
    words = memory.get("returnedWords")
    coverage = memory.get("coverage")
    checks = {
        "schema": type(memory.get("schemaVersion")) is int
        and memory["schemaVersion"] == 1,
        "metric": memory.get("metric") == "physical_footprint"
        and memory.get("unit") == "bytes",
        "scope": memory.get("scope") == PROCESS_SCOPE,
        "extensionIdentity": _uint(pid, positive=True)
        and memory.get("processID") == pid
        and type(memory.get("processID")) is int,
        "coverage": isinstance(coverage, list)
        and all(isinstance(phase, str) for phase in coverage)
        and set(MEMORY_COVERAGE) <= set(coverage),
        "finalObservation": memory.get("finalObservation") is True
        and memory.get("observationPoint") == FINAL_OBSERVATION_POINT,
        "machSuccess": type(memory.get("machStatus")) is int
        and memory["machStatus"] == 0,
        "fieldCoverage": type(words) is int and words >= TASK_VM_INFO_REV3_WORDS,
        "available": all(
            memory.get(key) is True
            for key in ("available", "currentAvailable", "peakAvailable")
        ),
        "byteValues": _uint(current, positive=True) and _uint(peak, positive=True),
        "peakCoversCurrent": _uint(current) and _uint(peak) and peak >= current,
    }
    valid = all(checks.values())
    assessment = assess_memory(
        "macos",
        {
            "metric": "physical_footprint",
            "unit": "bytes",
            "available": valid,
            "peakBytes": peak,
            "currentBytes": current,
            "peakKind": "kernel_lifetime",
            "scope": PROCESS_SCOPE,
            "source": "TASK_VM_INFO.ledger_phys_footprint_peak",
            "processID": pid,
        },
        qualified=qualified,
        applicable=applicable,
    )
    rss = usage.get("maxRSSBytes")
    return {
        "status": assessment["status"],
        "observedStatus": assessment["observedStatus"],
        "qualified": assessment["qualified"] is True,
        "policy": assessment["policy"],
        "requiredForAcceptance": assessment["requiredForAcceptance"],
        "gateMet": assessment["gateMet"],
        "metric": "physical_footprint",
        "unit": "bytes",
        "scope": PROCESS_SCOPE,
        "coverage": coverage if valid else None,
        "peakBytes": peak if valid else None,
        "currentBytes": current if valid else None,
        "limitBytes": assessment["limitBytes"],
        "evidenceAvailable": valid,
        "checks": checks,
        "resident": {
            "metric": "rss",
            "unit": "bytes",
            "diagnosticOnly": True,
            "peakBytes": rss if _uint(rss, positive=True) else None,
            "scope": PROCESS_SCOPE,
        },
    }
