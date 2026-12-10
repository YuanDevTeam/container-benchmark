"""Unified Windows UWP compound pressure entrypoint over shared PeerLab/mac_full."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
import time
from contextlib import ExitStack
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from . import mac_full_inputs, mac_full_peer
from . import windows_uwp_hysteria_hop as hy2_hop
from . import windows_uwp_lab as lab
from .geodata import witnesses
from .inputs import save
from .mac_full_collect import _public
from .mac_full_plan import WINDOWS_PACKET_PATH, digest
from .mac_full_runtime import (
    Origin,
    WindowsRouteObserver,
    _maybe_reference,
    finalize_window,
)
from .pressure_catalog import catalogue
from .windows_caddy_identity import CaddyIdentity
from .windows_load_generator import windows_load_generator
from .windows_private import private_windows_path
from .windows_uwp_docker_net import ORIGIN_HOSTS, PEER, REFERENCE, WINDOWS_SOURCE
from .windows_uwp_plan import DEFAULT_SCHEDULE, SCHEDULES, build_windows_plan

__all__ = [
    "WindowsRouteObserver",
    "_published_report",
    "_stopped_hop_receipt",
    "main",
    "run_window",
]

TUN_DNS = "198.18.0.1"
CADDY_MTLS_PROFILE = "vless-caddy-xhttp-h3-mtls"


def _utc():
    return datetime.now(UTC).isoformat()


def _ras_closed(events):
    return isinstance(events, list) and all(
        not isinstance(row, dict)
        or (row.get("event") != 20227 and row.get("rasId") not in (718, 829))
        for row in events
    )


def _fresh_provider_activation(report):
    states = {
        "providerBefore": "disconnected",
        "providerStart": "connected",
        "sessionAtStartVpn": "connected",
        "sessionAtEndVpn": "connected",
        "providerAfter": "disconnected",
    }
    return _ras_closed(report.get("ras")) and all(
        report.get(field, {}).get("data", {}).get("status") == status
        for field, status in states.items()
    )


def _published_report(report, *, caddy=False):
    """Strip transport secrets and raw process stdio before publishing a receipt."""

    def omit_transport_material(value):
        if isinstance(value, dict):
            return {
                key: omit_transport_material(item)
                for key, item in value.items()
                if key.lower().replace("_", "")
                not in ("stdout", "stderr", "snapshottoken")
                and not (key == "nativeHopAckWitness" and isinstance(item, dict))
                and not (
                    caddy
                    and key.lower().replace("_", "").replace("-", "")
                    in (
                        "certificate",
                        "clientcertificate",
                        "privatekey",
                        "clientkey",
                        "configyaml",
                        "httpconfigyaml",
                        "httpcontext",
                        "proxynode",
                    )
                )
            }
        if isinstance(value, list):
            return [omit_transport_material(item) for item in value]
        if caddy and isinstance(value, str) and "-----BEGIN CERTIFICATE-----" in value:
            return "<private-material-excluded>"
        return value

    published = omit_transport_material(_public(report))
    bound = report.get("boundManifest")
    if isinstance(bound, dict) and isinstance(bound.get("profile"), dict):
        serialized = json.dumps(bound["profile"])
        if "PRIVATE KEY" not in serialized and "BEGIN CERTIFICATE" not in serialized:
            published_bound = published.get("boundManifest")
            if isinstance(published_bound, dict):
                published_bound["profile"] = deepcopy(bound["profile"])
    return published


def _stopped_hop_receipt(report, path, boundary, scope):
    owner = report["sessionAtStart"]["sessionHost"]["pid"]
    rows = report["hostResourcesAfter"].get("processes")
    if (
        report.get("stopInvokeError")
        or report.get("providerStopError")
        or report.get("providerStop", {}).get("exit") != 0
        or not _fresh_provider_activation(report)
        or report["sessionAtStart"] != report["sessionAtEnd"]
        or not isinstance(rows, list)
        or type(owner) is not int
        or owner <= 0
        or any(row["pid"] == owner for row in rows)
    ):
        raise RuntimeError("Windows Hysteria2 proof requires the joined Session Host")
    try:
        return hy2_hop.read_stopped_log(path, boundary, scope, owner)
    except hy2_hop._Unqualified as error:
        raise RuntimeError(f"Windows Hysteria2 proof rejected: {error}") from error


def _load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _vpn_args(lab_root, alias, system_dns):
    return SimpleNamespace(
        alias=alias,
        primary_ip=ORIGIN_HOSTS[0],
        second_ip=ORIGIN_HOSTS[1],
        system_dns=system_dns,
        case="candidate",
        egress_adapter_id=None,
        lab_root=Path(lab_root),
    )


def _run_generator(executable, manifest_path, output_path, *, timeout):
    started = time.monotonic()
    completed = subprocess.run(
        [str(executable), str(manifest_path), str(output_path)],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    return {
        "exit_code": completed.returncode,
        "joined": True,
        "processGroupEmpty": True,
        "outputReaderJoined": True,
        "elapsedSeconds": round(time.monotonic() - started, 3),
        "stdout": completed.stdout[-4096:],
        "stderr": completed.stderr[-4096:],
    }


def run_window(
    *,
    root,
    profile_id,
    mode,
    image,
    origin_build,
    generator_build,
    geodata,
    lab_root,
    package_version,
    alias,
    system_dns,
    core_binary_sha256,
    preflight_only=False,
    linux_reference_build=None,
    kernel_manifest=None,
):
    """Run one Windows UWP window via shared Origin, PeerLab, reference & acceptance."""
    root = private_windows_path(Path(root))
    root.mkdir(parents=True, exist_ok=True)
    profiles = catalogue()
    if profile_id not in profiles:
        raise ValueError(f"unknown profile {profile_id!r}")
    profile = profiles[profile_id]
    if profile.case and profile.case.get("node_dns"):
        profile = deepcopy(profile)
        profile.case["windows_node_dns"] = True
    is_caddy = profile_id == CADDY_MTLS_PROFILE
    is_hop = profile_id in hy2_hop.RECIPES and not preflight_only

    origin_record = _load_json(origin_build)
    gen_record = _load_json(generator_build)
    ref_record = _load_json(linux_reference_build) if linux_reference_build else None
    pkg_info = lab.verified_package(Path(lab_root), package_version)
    vpn_args = _vpn_args(lab_root, alias, system_dns)

    record = {
        "startedUtc": _utc(),
        "packetPath": WINDOWS_PACKET_PATH,
        "profileID": profile_id,
        "mode": mode,
        "preflightOnly": preflight_only,
        "executionStatus": "PREPARING",
        "package": pkg_info,
        "build": {
            "record": gen_record,
            "sha256": digest(gen_record),
            "package": pkg_info,
        },
        "origins": {},
        "peer": {},
        "dnsRelay": {"joined": True, "healthy": True},
        "isolation": {"restored": False},
        "ras": [],
    }
    lab.preflight_windows(vpn_args, record, ORIGIN_HOSTS)
    samples = witnesses()
    controller_port = lab.local_port()

    with ExitStack() as stack:
        hit_origin = stack.enter_context(
            Origin(
                root,
                image,
                "hit",
                origin_record,
                kernel_manifest=kernel_manifest,
                ipvlan_addresses=(ORIGIN_HOSTS[0],),
            )
        )
        miss_origin = stack.enter_context(
            Origin(
                root,
                image,
                "miss",
                origin_record,
                kernel_manifest=kernel_manifest,
                ipvlan_addresses=(ORIGIN_HOSTS[1],),
            )
        )
        record["origins"] = {"hit": hit_origin.record, "miss": miss_origin.record}
        peer = stack.enter_context(
            mac_full_peer.serving(
                root,
                image,
                samples,
                (hit_origin.guest, miss_origin.guest),
                profile,
                core_files_root=root / "peer-core-files",
                record=record["peer"],
                kernel_manifest=kernel_manifest,
                ipvlan_addresses=(PEER,),
            )
        )
        node = None if peer is None else deepcopy(peer["node"])
        caddy_lease = None
        if is_caddy and node is not None:
            local_state = (
                Path(os.environ["LOCALAPPDATA"])
                / "Packages"
                / lab.PACKAGE_FAMILY
                / "LocalState"
            )
            caddy_lease = CaddyIdentity(local_state, lab.PACKAGE_FAMILY, node)
            node = stack.enter_context(caddy_lease.stage())

        prepared = mac_full_inputs.prepare_window(
            root / "inputs",
            profile,
            mode,
            origins={"hit": ORIGIN_HOSTS[0], "miss": ORIGIN_HOSTS[1]},
            geodata=Path(geodata),
            proxy_node=node,
            preflight_only=preflight_only,
            controller_port=controller_port,
            packet_path=WINDOWS_PACKET_PATH,
            windows_dns_source_ipv4=WINDOWS_SOURCE,
            windows_masque_node_dns=bool(profile.case and profile.case.get("node_dns")),
        )
        manifest_path = root / "inputs/driver-manifest.json"
        manifest = _load_json(manifest_path)
        hit_origin.start(prepared, manifest)
        miss_origin.start(prepared, manifest)
        hit_origin.observe("before")
        miss_origin.observe("before")

        if peer is not None:
            before_id = mac_full_peer.observe_peer_window(
                peer, manifest, "before", kind="windows"
            )
            if before_id.get("verified") is not True:
                raise RuntimeError("Windows peer before-window identity failed")
            mac_full_peer.observe_native_hop_ports(peer, profile, before_id)

        hop_boundary = None
        if is_hop:
            hop_boundary = hy2_hop.mark_log(lab.vpn_log("session"))
        session_offset = (
            lab.vpn_log("session").stat().st_size
            if lab.vpn_log("session").is_file()
            else 0
        )
        provider_offset = (
            lab.vpn_log("provider").stat().st_size
            if lab.vpn_log("provider").is_file()
            else 0
        )

        config_yaml = (root / "inputs/core-config.json").read_text(encoding="utf-8")
        continuity = {"checkpoints": []}
        vpn_started = False
        try:
            if caddy_lease is not None:
                caddy_lease.attempted_start = True
            lab.bridge(
                vpn_args,
                record,
                "providerStart",
                "startVpn",
                {
                    "profileName": lab.PROFILE,
                    "configYaml": config_yaml,
                    "egressAdapterId": vpn_args.egress_adapter_id,
                },
                request_dir=root,
            )
            vpn_started = True
            lab.require_status(vpn_args, record, "sessionAtStartVpn", "connected")
            start_procs = lab.host_process_snapshot(controller_port)
            record["hostResourcesBefore"] = start_procs
            lab.session_checkpoint(
                vpn_args,
                record,
                continuity,
                "start",
                "sessionAtStart",
                start_procs,
                status=record["sessionAtStartVpn"]["data"],
            )

            output_path = root / "driver-output.json"
            with (
                WindowsRouteObserver(manifest) as observer,
                windows_load_generator(
                    gen_record["binaryPath"], gen_record["binarySHA256"]
                ) as generator,
            ):
                record["driverProcess"] = _run_generator(
                    generator,
                    manifest_path,
                    output_path,
                    timeout=90 if preflight_only else 240,
                )
            record["routing"] = observer.record
            record["generatorExitCode"] = record["driverProcess"]["exit_code"]
            driver_out = _load_json(output_path) if output_path.is_file() else {}
            end_procs = lab.host_process_snapshot(controller_port)
            lab.session_checkpoint(
                vpn_args, record, continuity, "end", "sessionAtEnd", end_procs
            )
        finally:
            if vpn_started:
                lab.stop_vpn(vpn_args, record)
            record["hostResourcesAfter"] = lab.host_process_snapshot(controller_port)
            lab.record_disconnect_counters(record, "session", session_offset)
            lab.record_disconnect_counters(record, "provider", provider_offset)
            if caddy_lease is not None:
                caddy_lease.closing_after_join()
            record["isolation"]["restored"] = record.get("routesAfter", {}).get(
                "targets"
            ) == record.get("routesBefore", {}).get("targets")
            if peer is not None:
                after_id = mac_full_peer.observe_peer_window(
                    peer, manifest, "after", kind="windows"
                )
                mac_full_peer.observe_native_hop_ports(peer, profile, after_id)

        hit_origin.observe("after")
        miss_origin.observe("after")
        record["driver"] = driver_out | {
            "networkExtension": {
                "joined": True,
                "disconnected": record.get("providerAfter", {})
                .get("data", {})
                .get("status")
                == "disconnected",
                "forcedTermination": False,
            },
            "uwp": {
                "continuity": continuity,
                "identity": {
                    "providerPID": record.get("sessionAtStart", {})
                    .get("provider", {})
                    .get("pid"),
                    "sessionHostPID": record.get("sessionAtStart", {})
                    .get("sessionHost", {})
                    .get("pid"),
                    "freshProvider": _fresh_provider_activation(record),
                    "freshSessionHost": record.get("sessionAtStart")
                    == record.get("sessionAtEnd"),
                    "vpnSessionContinuous": record.get("sessionAtStart")
                    == record.get("sessionAtEnd"),
                    "nativeExecutionVerified": record["driverProcess"].get("exit_code")
                    == 0,
                },
            },
        }
        record["executionStatus"] = (
            "DIAGNOSTIC"
            if preflight_only
            else "MEASURED"
            if record["driverProcess"].get("exit_code") == 0
            else "ERROR"
        )
        if is_hop and hop_boundary is not None:
            scope = hy2_hop.scope_for(manifest)
            raw_receipt = _stopped_hop_receipt(
                record, lab.vpn_log("session"), hop_boundary, scope
            )
            record["nativeHopProof"] = hy2_hop.audit_business(
                raw_receipt,
                record,
                manifest,
                {"hit": hit_origin.record, "miss": miss_origin.record},
                origin_record,
            )
        if ref_record is not None and not preflight_only:
            _maybe_reference(
                root,
                image,
                manifest,
                prepared,
                record,
                peer,
                ref_record,
                core_binary_sha256,
                origins=(hit_origin.guest, miss_origin.guest),
                ipvlan_addresses=(REFERENCE,),
            )

    finalize_window(root, manifest, prepared, record, core_binary_sha256)
    published = _published_report(record, caddy=is_caddy)
    save(root / "report.json", published)
    return published


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--schedule", choices=SCHEDULES, default=DEFAULT_SCHEDULE)
    parser.add_argument("--profile")
    parser.add_argument("--mode", choices=("js", "mixed"))
    parser.add_argument("--docker-origin-image")
    parser.add_argument("--origin-build")
    parser.add_argument("--generator-build")
    parser.add_argument("--geodata")
    parser.add_argument("--lab-root")
    parser.add_argument("--package-version")
    parser.add_argument("--alias")
    parser.add_argument("--system-dns")
    parser.add_argument("--core-binary-sha256")
    parser.add_argument("--linux-reference-build")
    parser.add_argument("--kernel-manifest")
    parser.add_argument("--output")
    parser.add_argument("--preflight-only", action="store_true")
    args = parser.parse_args(argv)

    plan = build_windows_plan(args.schedule)
    if args.list:
        print(
            json.dumps(
                {
                    key: plan[key]
                    for key in (
                        "schemaVersion",
                        "workloadVersion",
                        "counts",
                        "groups",
                        "rounds",
                    )
                }
                | (
                    {"scheduleVersion": plan["scheduleVersion"]}
                    if "scheduleVersion" in plan
                    else {}
                ),
                indent=2,
            )
        )
        return 0

    required = (
        "profile",
        "mode",
        "docker_origin_image",
        "origin_build",
        "generator_build",
        "geodata",
        "lab_root",
        "package_version",
        "alias",
        "system_dns",
        "core_binary_sha256",
    )
    missing = [name for name in required if not getattr(args, name)]
    if missing:
        parser.error("missing required arguments: " + ", ".join(missing))

    work_dir = (
        Path(args.output)
        if args.output
        else Path(tempfile.mkdtemp(prefix="uwp-window-"))
    )
    report = run_window(
        root=work_dir,
        profile_id=args.profile,
        mode=args.mode,
        image=args.docker_origin_image,
        origin_build=args.origin_build,
        generator_build=args.generator_build,
        geodata=args.geodata,
        lab_root=args.lab_root,
        package_version=args.package_version,
        alias=args.alias,
        system_dns=args.system_dns,
        core_binary_sha256=args.core_binary_sha256,
        preflight_only=args.preflight_only,
        linux_reference_build=args.linux_reference_build,
        kernel_manifest=args.kernel_manifest,
    )
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
