"""Pair a sealed Vole window with one stock Linux Mihomo capacity measurement."""

from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .linux_builder import LinuxGuest


@dataclass(frozen=True)
class Reservation:
    """The CN DNS origin needs both guest addresses before either workload starts."""

    guest: LinuxGuest
    stack: ExitStack
    reference_ids: tuple[str, str]

    def verify(self, root, manifest):
        from .mac_full_linux_reference import _json, reference_dns_nonce

        root = Path(root).resolve(strict=True)
        if (
            self.guest.role != "full-reference"
            or self.guest.root.resolve(strict=True) != root
            or self.guest.record.get("joined") is True
            or self.guest.ipv4 == manifest["dnsCarrier"]["sourceIPv4"]
        ):
            raise ValueError("reference requires its own guest in the same window")
        dns = _json(root / "inputs/dns-origin.json")
        if dns.get("reference_pressure_receipt") != {
            "run_id": self.reference_ids[0],
            "nonce": reference_dns_nonce(*self.reference_ids),
            "source_ipv4": self.guest.ipv4,
            "result_path": "/run/benchmark/dns-reference-result.json",
        }:
            raise ValueError("reference guest differs from its frozen DNS ledger")


def guest_window_closed(record, manifest):
    """Only actual Vole guest observations can establish a clean handoff."""
    from .linux_compound_guest import CLEANUP_REQUIREMENTS
    from .mac_full_plan import LINUX_PATHS

    report = record.get("linuxGuest") or {}
    driver = report.get("driver") or {}
    cleanup = report.get("cleanup") or {}
    tun = report.get("tun") or {}
    return (
        manifest.get("executionDriver") == "linux-vole"
        and manifest.get("path") in LINUX_PATHS
        and record.get("linuxGuestJoined") is True
        and not record.get("linuxGuestExitCode")
        and report.get("status") == "GUEST_MEASURED"
        and report.get("runID") == manifest.get("runID")
        and report.get("windowID") == manifest.get("windowID")
        and report.get("processingMode") == manifest.get("mode")
        and driver.get("formalWindow") is True
        and driver.get("status") == "MEASURED"
        and driver.get("owners", {}).get("joined") is True
        and tun.get("kind") == manifest.get("path")
        and tun.get("traffic_seen") is True
        and all(cleanup.get(field) is True for field in CLEANUP_REQUIREMENTS)
    )


def maybe_run_reference(
    root,
    manifest,
    prepared,
    record,
    peer,
    *,
    guest,
    reference_stack,
    reference_ids,
    build,
    core_sha,
):
    """Run after joining Vole, while the original DNS, origins and peer are live."""
    from .mac_full_runtime import _maybe_reference

    # No workload is launched on a passing or non-formal primary window. Even
    # then the idle guest reserved for its distinct DNS source must be joined.
    record["referenceReservation"] = guest.record
    try:
        _maybe_reference(
            root,
            guest.image,
            manifest,
            prepared,
            record,
            peer,
            build,
            core_sha,
            reservation=Reservation(guest, reference_stack, reference_ids),
        )
    finally:
        reference_stack.close()


def reference_closed(record):
    """Require actual joins, including an unused reserved guest."""
    reserved = record.get("referenceReservation")
    return (
        (reserved is None or reserved.get("joined") is True)
        and record.get("referenceExecution", {}).get("cleanupRequired") is not True
        and all(
            item.get("cleanupRequired") is not True
            and (
                item.get("guestOwnerAttempted") is not True
                or item.get("guestJoined") is True
            )
            for item in record.get("referenceAttempts", [])
        )
    )


def attach_reference(record):
    """Retain public execution evidence before deleting private reference inputs."""
    context = record["actualExecutionContext"]
    if "referenceExecution" in record:
        context["linuxReference"] = deepcopy(
            record["referenceExecution"].get("public", {})
        )
        report = record["referenceExecution"].get("report") or {}
        if "officialMihomo" in report:
            context["linuxReference"]["officialMihomo"] = deepcopy(
                report["officialMihomo"]
            )
        if "linuxReferenceDNSOrigin" in record:
            context["linuxReference"]["dnsOrigin"] = deepcopy(
                record["linuxReferenceDNSOrigin"]
            )
    if "referenceAttemptHistory" in record:
        context["linuxReferenceAttempts"] = deepcopy(record["referenceAttemptHistory"])
        context["referenceAttemptPolicy"] = deepcopy(record["referenceAttemptPolicy"])
    if "referenceSelection" in record:
        context["referenceSelection"] = deepcopy(record["referenceSelection"])
