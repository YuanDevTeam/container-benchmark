"""Unified Windows UWP compound pressure entrypoint over shared PeerLab/mac_full."""

from __future__ import annotations

import argparse
import json
from contextlib import ExitStack
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

from . import (
    device_window,
    mac_full_inputs,
    mac_full_peer,
    macos_ne_proxy,
    windows_uwp_host,
)
from . import windows_uwp_hysteria_hop as hy2_hop
from . import windows_uwp_lab as lab
from .geodata import witnesses
from .mac_driver import _json
from .mac_full_collect import _origins, _public
from .mac_full_plan import WINDOWS_PACKET_PATH, build_plan, digest
from .mac_full_runtime import (
    Origin,
    WindowsRouteObserver,
    finalize_window,
    stage_peer_artifacts,
    valid_windows_stage,
    windows_stage_matches,
)
from .pressure_catalog import catalogue
from .windows_caddy_identity import CaddyIdentity
from .windows_load_generator import _lock
from .windows_private import private_windows_path, private_windows_root
from .windows_uwp_docker_net import ORIGIN_HOSTS, PEER, REFERENCE, WINDOWS_SOURCE

__all__ = [
    "WindowsRouteObserver",
    "_published_report",
    "_stopped_hop_receipt",
    "main",
    "run_window",
]

CADDY_MTLS_PROFILE = "vless-caddy-xhttp-h3-mtls"


def read_stage(path, window):
    stage = _json(path)
    if not valid_windows_stage(window, stage) or _public(stage) != stage:
        raise ValueError("Windows --stage requires audited, closed window receipts")
    return stage


def report_stage_digest(report):
    """A checkpoint may reuse only the stage actually audited for this run."""
    assessment = report.get("acceptance") or {}
    stage = assessment.get("stage")
    if stage is None:
        if assessment.get("status") == "PASS_RELATIVE":
            raise ValueError("relative Windows acceptance has no candidate receipts")
        return None
    bound = report.get("acceptanceManifest") or {}
    if (
        report.get("preflightOnly") is not False
        or (assessment.get("accepted") and report.get("executionStatus") != "MEASURED")
        or report.get("windowID") != bound.get("windowID")
        or assessment.get("windowID") != bound.get("windowID")
        or not windows_stage_matches(bound, stage, report.get("runID"))
        or assessment.get("scopeSHA256") != stage["scopeSHA256"]
    ):
        raise ValueError("candidate stage does not match the Windows report")
    return digest(stage)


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


def run_window(args):
    profile = catalogue()[args.profile]
    if profile.case and profile.case.get("node_dns"):
        profile = deepcopy(profile)
        profile.case["windows_node_dns"] = True
    group = device_window.selected_group(WINDOWS_PACKET_PATH, profile)
    root = private_windows_path(args.output)
    record = device_window.device_record(
        args.source, profile, args.mode, args.generator_build, args.preflight_only
    )
    build = record["build"]["record"]
    if build["kind"] != "windows-uwp-native-generator":
        raise ValueError("Windows UWP requires the shared native Windows generator")
    vpn, package = windows_uwp_host.package_args(
        args.lab_root, args.package_version, args.system_dns, build
    )
    core_sha = package["corePayloadSha256"]
    record.update(
        packetPath=WINDOWS_PACKET_PATH,
        startedUtc=_utc(),
        ras=[],
        package=package,
    )
    origin_build = _json(args.origin_build)
    root.mkdir(parents=True, exist_ok=False)
    if profile.name != "direct":
        if not args.peer_artifacts:
            raise ValueError("supply --peer-artifacts for the selected proxy")
        inventory = macos_ne_proxy.artifact_inventory(args.peer_artifacts)
        executables = macos_ne_proxy.required_executables(profile, inventory)
        stage_peer_artifacts(
            args.peer_artifacts,
            root / "artifacts",
            expected_inventory=inventory,
            selected_names={Path(file).name for file in executables},
        )
    inputs = root / "inputs"
    addresses = dict(zip(("hit", "miss"), ORIGIN_HOSTS, strict=True))
    is_hop = profile.name in hy2_hop.RECIPES and not args.preflight_only
    raw_hop = None
    with ExitStack() as stack:
        stack.enter_context(_lock(private_windows_root() / "matrix-session.lock"))
        lab.preflight_windows(vpn, record, ORIGIN_HOSTS)
        origins = {
            branch: stack.enter_context(
                Origin(
                    root,
                    args.image,
                    branch,
                    origin_build,
                    kernel_manifest=args.kernel_manifest,
                    ipvlan_addresses=(ip,),
                )
            )
            for branch, ip in addresses.items()
        }
        if any(o.guest.ipv4 != addresses[branch] for branch, o in origins.items()):
            raise RuntimeError("Docker did not attach the reserved origin targets")
        record["origins"] = {
            branch: origin.record for branch, origin in origins.items()
        }
        peer = stack.enter_context(
            mac_full_peer.serving(
                root,
                args.image,
                witnesses(args.geodata, positive="www.qq.com"),
                tuple(o.guest for o in origins.values()),
                profile,
                core_files_root=root / "peer-core-files",
                record=record["peer"],
                kernel_manifest=args.kernel_manifest,
                ipvlan_addresses=(PEER,),
            )
        )
        if peer and (peer["source"] != PEER or peer["endpoint"] != PEER):
            raise RuntimeError("Docker did not attach the reserved protocol peer")
        node = deepcopy(peer["node"]) if peer else None
        caddy = None
        if profile.name == CADDY_MTLS_PROFILE:
            caddy = CaddyIdentity(vpn.local_state, lab.PACKAGE_FAMILY, node)
            node = stack.enter_context(caddy.stage())
        reservation = receipt = None
        if args.linux_reference_build and not args.preflight_only:
            reservation, receipt = device_window.reserve_reference(
                stack, root, args.image, args.kernel_manifest, ipvlan=(REFERENCE,)
            )
        prepared = record["preparation"] = mac_full_inputs.prepare(
            inputs,
            args.source,
            profile,
            args.mode,
            assets=args.geodata,
            revision=args.revision,
            origin_ipv4=addresses,
            proxy_node=node,
            proxy_endpoint_ipv4=PEER if peer else None,
            expected_origin_source_ipv4=PEER if peer else WINDOWS_SOURCE,
            preflight_only=args.preflight_only,
            controller_port=lab.local_port(),
            packet_path=WINDOWS_PACKET_PATH,
            group_id=group["groupID"],
            execution_round=group["executionRound"],
            native_hop_ack_witness=is_hop,
            dns_upstream=(ORIGIN_HOSTS[0], mac_full_inputs.DEFAULT_PORTS["dns"]),
            windows_dns_source_ipv4=WINDOWS_SOURCE,
            reference_pressure_receipt=receipt,
            windows_masque_node_dns=bool((profile.case or {}).get("node_dns")),
        )
        manifest = _json(inputs / "manifest.json")
        for origin in origins.values():
            origin.start(prepared, manifest)
        device_window.boundary(root, profile, peer, manifest, origins, record, "before")
        if is_hop:
            marker = hy2_hop.mark_log(lab.vpn_log("session"))
        with windows_uwp_host.geodata(vpn.local_state, inputs):
            windows_uwp_host.run_session(vpn, root, manifest, record, caddy)
        if is_hop:
            raw_hop = _stopped_hop_receipt(
                record, lab.vpn_log("session"), marker, hy2_hop.scope_for(manifest)
            )
        fresh = _fresh_provider_activation(record)
        record["windowsUwp"]["identity"].update(
            freshProvider=fresh, freshSessionHost=fresh
        )
        device_window.boundary(root, profile, peer, manifest, origins, record, "after")
        if package != lab.verified_package(args.lab_root, args.package_version):
            raise RuntimeError("installed test package changed during measurement")
        record["executionStatus"] = (
            "DIAGNOSTIC"
            if args.preflight_only
            else "MEASURED"
            if record["driver"]["executionOK"] and record["generatorExitCode"] == 0
            else "ERROR"
        )
        device_window.compare(
            root,
            args.image,
            record,
            manifest,
            origins,
            peer,
            reservation,
            args.linux_reference_build,
            core_sha,
        )
    if raw_hop is not None:
        receipts, valid = _origins(record["driver"]["client"], manifest)
        record["peer"]["hopBusiness"] = hy2_hop.audit_business(
            raw_hop, record, manifest, receipts, valid
        )
    device_window.attach_device(root, manifest, record)
    finalize_window(
        root, manifest, prepared, record, core_sha, stage=getattr(args, "stage", None)
    )
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--list", action="store_true")
    action.add_argument("--build-generator", action="store_true")
    parser.add_argument("--source", type=device_window.core_source)
    parser.add_argument("--profile")
    parser.add_argument("--mode", choices=("js", "mixed"))
    parser.add_argument("--image")
    parser.add_argument("--revision")
    parser.add_argument("--package-version")
    parser.add_argument("--system-dns")
    for key in (
        "origin-build",
        "generator-build",
        "geodata",
        "peer-artifacts",
        "lab-root",
        "linux-reference-build",
        "kernel-manifest",
        "output",
    ):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--stage", type=Path)
    args = parser.parse_args(argv)
    plan = build_plan(packet_path=WINDOWS_PACKET_PATH)
    if args.stage is not None and (
        args.list or args.build_generator or args.preflight_only
    ):
        parser.error("--stage requires a measured Windows window")
    if args.list:
        print(
            json.dumps(
                {
                    k: plan[k]
                    for k in (
                        "schemaVersion",
                        "workloadVersion",
                        "counts",
                        "groups",
                        "rounds",
                    )
                },
                indent=2,
            )
        )
        return 0
    if args.build_generator:
        from .native_load_generator_build import build

        if not args.source or not args.output:
            parser.error("supply --source vole=PATH and --output")
        build(args.output, args.source, windows=True)
        return 0
    if args.profile and args.mode:
        identifier = f"{args.profile}::{args.mode}"
        if any(
            r["readiness"] == "platform-unsupported" and identifier in r["windowIDs"]
            for r in plan["rounds"]
        ):
            if args.stage is not None:
                parser.error("--stage requires a supported Windows profile")
            print(
                json.dumps({"windowID": identifier, "status": "PLATFORM_UNSUPPORTED"})
            )
            return 2
    for field in (
        "source",
        "profile",
        "mode",
        "image",
        "origin_build",
        "generator_build",
        "geodata",
        "revision",
        "lab_root",
        "package_version",
        "system_dns",
        "output",
    ):
        if not getattr(args, field):
            parser.error("missing --" + field.replace("_", "-"))
    if args.stage is not None:
        window = next((w for w in plan["windows"] if w["windowID"] == identifier), None)
        if window is None:
            parser.error("--stage requires one exact Windows window")
        args.stage = read_stage(args.stage, window)
    record = run_window(args)
    print(json.dumps(device_window.device_summary(record), indent=2))
    passed = (
        record["diagnosticCheck"]["passed"]
        if args.preflight_only
        else record["formalGatePassed"]
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
