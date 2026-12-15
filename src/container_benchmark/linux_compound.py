"""Run the common strict MITM/JS workload on a native Linux Vole CLI."""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
from contextlib import ExitStack
from pathlib import Path

from . import (
    core_vole_adapter,
    device_window,
    linux_matrix_tcp,
    linux_reference_pair,
    mac_full_inputs,
    mac_full_runtime,
    macos_ne_proxy,
    ownership,
)
from .guest_architecture import architecture, rust_target
from .inputs import redact, save, sha256, source_identity
from .linux_builder import LinuxGuest, install_tools
from .linux_compound_guest import CLEANUP_REQUIREMENTS
from .mac_container_peer import _process_cleanup
from .mac_driver import _json as _bounded_json
from .mac_driver import _save_private, verify_inputs
from .mac_full_acceptance import assess_window, valid_stage_receipts
from .mac_full_collect import (
    _linux_tun_verified,
    _origins,
    bind_window,
    collect,
    public_record,
)
from .mac_full_linux_reference import (
    LOAD_GENERATOR_ARTIFACT,
    _json,
    _native_reference_paths,
    build_reference,
    new_reference_ids,
    reference_dns_nonce,
    shared_sources,
)
from .mac_full_peer import observe_native_hop_ports, observe_peer_window
from .mac_full_plan import (
    HTTP_FAMILIES,
    LINUX_PACKET_PATH,
    OPENWRT_PACKET_PATH,
    digest,
)
from .mac_native_hop import PROFILES as HOP_PROFILES
from .mac_native_hop import verify_native_hop_business
from .paths import BENCHMARK_ROOT, FIXTURE_ROOT
from .peer_binary_cache import source_files
from .port_budget import validate_profile_ports
from .pressure_catalog import catalogue


def read_stage(path, window):
    stage = _json(path)
    if not valid_stage_receipts(window, stage):
        raise ValueError("Linux --stage requires audited, closed window receipts")
    return stage


def report_stage_digest(report):
    """A checkpoint may reuse only the stage actually audited for this run."""
    assessment = report.get("acceptance") or {}
    stage = assessment.get("stage")
    if stage is None:
        if assessment.get("status") == "PASS_RELATIVE":
            raise ValueError("relative Linux acceptance has no candidate receipts")
        return None
    bound = report.get("acceptanceManifest") or {}
    if (
        report.get("preflightOnly") is not False
        or (assessment.get("accepted") and report.get("executionStatus") != "MEASURED")
        or report.get("windowID") != bound.get("windowID")
        or assessment.get("windowID") != bound.get("windowID")
        or not valid_stage_receipts(bound, stage)
        or stage.get("scopeSHA256") != assessment.get("scopeSHA256")
    ):
        raise ValueError("candidate stage does not match the Linux report")
    return digest(stage)


def build_core(root, image, source):
    identity = source_identity(source)
    (root / "artifacts").mkdir(mode=0o700, parents=True)
    with LinuxGuest(
        root,
        image,
        sources={"vole": source},
        extra_mounts=core_vole_adapter.source_mounts(source),
        network="default",
        role="builder",
    ) as guest:
        install_tools(guest)
        build = core_vole_adapter.build(guest, root)
    if guest.record.get("joined") is not True or source_identity(source) != identity:
        raise ValueError("Linux Core build changed source or left its builder running")
    binary = root / "artifacts/vole"
    save(
        root / "build.json",
        {
            "schemaVersion": 1,
            "kind": "linux-compound-vole-cli",
            "target": rust_target(),
            "binaryPath": str(binary),
            "binarySHA256": sha256(binary),
            "source": identity,
            "image": image,
            "builderJoinedBeforeLoad": True,
            "builder": guest.record,
            "build": build,
        },
    )


def _artifact(record):
    binary = Path(record["binaryPath"]).resolve(strict=True)
    if record.get("builderJoinedBeforeLoad") is not True or sha256(
        binary
    ) != record.get("binarySHA256"):
        raise ValueError("an executable does not match its joined build record")
    return binary


def _stage_client(window, manifest, core_binary, driver_binary):
    job = window / "linux-client"
    job.mkdir(mode=0o700)
    mount = "/run/benchmark/linux-client"
    paths = {
        "coreInputSHA256": (window / "inputs/core-config.json", "core-input.json"),
        "voleSHA256": (core_binary, "artifacts/vole"),
        "driverSHA256": (driver_binary, LOAD_GENERATOR_ARTIFACT),
        "caCertSHA256": (window / "inputs/tls/mitm-ca.pem", "ca/ca-cert.pem"),
        "caKeySHA256": (window / "inputs/tls/mitm-ca.key", "ca/ca-key.pem"),
        "geoSiteSHA256": (window / "inputs/geodata/geosite.dat", "geodata/geosite.dat"),
        "geoIPSHA256": (window / "inputs/geodata/geoip.dat", "geodata/geoip.dat"),
    }
    receipt = {}
    for field, (source, name) in paths.items():
        target = job / name
        target.parent.mkdir(mode=0o700, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o700 if name.startswith("artifacts/") else 0o600)
        receipt[field] = sha256(target)
        if receipt[field] != sha256(source):
            raise ValueError("owned Linux client input changed while staging")
    _, output, barrier = _native_reference_paths(manifest)
    guest_manifest = manifest | {
        "caFile": mount + "/ca/ca-cert.pem",
        "caCertFile": mount + "/ca/ca-cert.pem",
        "coreConfigFile": mount + "/core-input.json",
        "acceptanceManifestFile": "/run/benchmark/inputs/acceptance-manifest.json",
        "outputFile": str(output),
        "measurementBarrierFile": str(barrier),
    }
    path = job / "guest-manifest.json"
    _save_private(path, guest_manifest)
    _save_private(
        job / "linux-guest-request.json",
        {"manifestSHA256": sha256(path), **receipt},
    )
    return job, mount


def _dns_observation(record, manifest):
    guest = record["linuxGuest"]
    driver = guest.get("driver") or {}
    route = guest.get("dnsRouteObservation") or {}
    receipt = record.get("linuxDNSOrigin") or {}
    origin = record["origins"]["hit"]
    carrier = record["preparation"]["dnsCarrier"]
    cleanup = origin.get("serverCleanup") or {}
    dns = driver.get("dns") or {}
    sent = dns.get("sent")
    if (
        manifest.get("preflightOnly") is True
        and dns.get("preflightOnly") is True
        and dns.get("formalDNSMeasured") is False
    ):
        # The separate preparation query has sequence 60000 and its own counters.
        sent = 0
    prepared = driver.get("preparation", {}).get("pressureDNS", {}).get("prepared")
    expected = sent if prepared is True and type(sent) is int else None
    conserved = expected is not None and all(
        type(receipt.get(name)) is int and receipt[name] == expected
        for name in (
            "pressureReceived",
            "pressureUnique",
            "pressureReplied",
        )
    )
    valid = (
        receipt.get("schemaVersion") == 1
        and receipt.get("kind") == "linux-owned-dns-origin-v1"
        and receipt.get("runID") == manifest["runID"]
        and receipt.get("nonce") == manifest["compound"]["dnsNonce"]
        and receipt.get("sourceIPv4") == carrier["sourceIPv4"]
        and receipt.get("listenIPv4") == carrier["frontAddress"][0]
        and receipt.get("listenPort") == manifest["compound"]["dnsServerPort"]
        and receipt.get("stoppedByOwner") is True
        and receipt.get("normalExit") is True
        and origin.get("joined") is True
        and cleanup.get("joined") is True
        and cleanup.get("status") == "STOPPED"
        and all(
            receipt.get(key) == 0
            for key in (
                "duplicatePressureQueries",
                "wrongSourceQueries",
                "invalidQueries",
                "socketErrors",
                "shortSends",
            )
        )
    )
    return {
        "throughCore": route.get("throughCore") is True,
        "directSelected": conserved
        and valid
        and route.get("directConfigured") is True
        and receipt.get("pressurePreflightReceived") == 1
        and receipt.get("pressurePreflightReplied") == 1,
        "pressureNamesOnly": conserved and valid,
        "expectedCarrierQueries": expected,
        "method": "real TUN and nonce/source-verified CN origin receipt",
    }


def _finalize_window(root, args, record, prepared, manifest, core_sha):
    conclusion = args.conclusions / (root.name + ".json")
    guest = record.get("linuxGuest") or {}
    origins = record.get("origins", {})
    clean = (
        record["linuxGuestJoined"]
        and set(origins) == {"hit", "miss"}
        and all(
            owner.get("joined") is True
            and (owner.get("serverCleanup") or {}).get("joined") is True
            for owner in origins.values()
        )
        and record["peer"].get("joined") is True
        and linux_reference_pair.reference_closed(record)
    )
    record["cleanup"] = cleanup = {
        "conclusionPersisted": False,
        "exactResourcesClosed": clean,
        "privateMaterialsRemoved": False,
    }
    if manifest is None or not guest:
        _save_private(root / "run-report.json", record)
        save(conclusion, public_record(record))
        return
    record["runID"] = manifest["runID"]
    record["windowID"] = prepared["acceptanceManifest"]["windowID"]
    record["dnsRouteObservation"] = _dns_observation(record, manifest)
    bound = bind_window(
        prepared["acceptanceManifest"], prepared, record["build"], core_sha, record
    )
    record["acceptanceManifest"] = bound
    if manifest.get("nativeHopAckWitness"):
        client = guest.get("driver") or {}
        record["peer"]["hopBusiness"] = verify_native_hop_business(
            root / "linux-client", record, manifest, bound, *_origins(client, manifest)
        )
        client.pop("nativeHopAckWitness", None)
        ((guest.get("workload") or {}).get("driver") or {}).pop(
            "nativeHopAckWitness", None
        )
    record["actualExecutionContext"] = context = bound["actualExecutionContext"]
    linux_reference_pair.attach_reference(record)
    environment = record["environment"]["linuxGuest"]
    context.update(
        serverBackend=manifest["serverBackend"],
        clientGuest={
            key: environment[key]
            for key in (
                "name",
                "architecture",
                "kernel_release",
                "kernelPreflight",
                "kernelEnvironment",
                "preparedImage",
                "openwrt",
                "cpus",
                "memory_bytes",
                "mtu",
                "joined",
            )
            if key in environment
        },
        clientImage=record["environment"]["image"],
        generatorSHA256=record["linuxGeneratorSHA256"],
        expectedOriginSources=manifest["expectedOriginSourceIPv4ByBranch"],
        dnsOrigin=record.get("linuxDNSOrigin"),
        dnsRouteObservation=record["dnsRouteObservation"],
        routingChecks=guest.get("routingChecks"),
        actualRouteWitnesses=(guest.get("routing") or {}).get("actualWitnesses"),
        tun={
            key: value
            for key, value in (guest.get("tun") or {}).items()
            if key
            in (
                "kind",
                "packet_deltas",
                "traffic_seen",
                "routes_preserved",
                "cleanup",
                "verification",
                "lan",
                "lanRoutes",
                "routerPID",
                "tunFDs",
                "tunFlags",
                "autoRoute",
                "autoDetectInterface",
                "queueLengths",
                "nftSHA256",
                "fw4SHA256",
                "fwForwardPackets",
            )
        },
        originKernelEvidence={
            branch: {
                key: owner["container"].get(key)
                for key in ("kernelPreflight", "kernelEnvironment", "preparedImage")
            }
            for branch, owner in origins.items()
        },
    )
    if "systemMemory" in guest:
        context["systemMemory"] = guest["systemMemory"]
    option = linux_matrix_tcp.option_for(manifest["path"], manifest["profileID"])
    if option:
        context["tcpOptions"] = linux_matrix_tcp.collect(manifest, record)
    if guest.get("errorKind"):
        context["guestError"] = {
            "kind": guest["errorKind"],
            "stage": guest.get("errorStage"),
        }

    def diagnose():
        driver = guest.get("driver") or {}
        rows = [row for row in driver.get("httpFlows", []) if row.get("requests", 0)]
        cells = {
            (family, direction, branch)
            for family in HTTP_FAMILIES
            for direction in ("up", "down")
            for branch in ("hit", "miss")
        }
        dns = record["dnsRouteObservation"]
        route = guest.get("routingChecks") or {}
        tun = guest.get("tun") or {}
        execution = guest.get("execution") or {}
        checks = {
            "nativePreflight": guest.get("status") == "GUEST_PREFLIGHT_PASSED"
            and record["executionStatus"] != "ERROR"
            and guest.get("runID") == manifest["runID"]
            and guest.get("windowID") == manifest["windowID"]
            and driver.get("status") == "PREFLIGHT_PASSED"
            and driver.get("formalWindow") is False
            and not record.get("linuxGuestExitCode")
            and "errorKind" not in record,
            "actualAllHTTPCells": len(rows) == len(cells)
            and {
                (row.get("family"), row.get("direction"), row.get("cnBranch"))
                for row in rows
            }
            == cells,
            "actualHTTPBodyStagesSourceAndURL": bool(rows)
            and all(
                row.get(key) is True
                for row in rows
                for key in (
                    "payloadValid",
                    "stageValid",
                    "sourceValid",
                    "originalURLSelectionVerified",
                )
            ),
            "actualRouteWitnesses": route.get("actualCNAndOtherRouting") is True,
            "controllerIdleDuringActive": route.get("controllerIdleBeforeActive")
            is True,
            "dnsCarrierActualDirect": dns["directSelected"] and dns["throughCore"],
            "nativeTunVerified": execution.get("packetPath") == manifest["path"]
            and _linux_tun_verified(
                tun,
                execution,
                (guest.get("memory") or {}).get("pid"),
                manifest["profileID"],
            )
            is True,
            "sourceInputsVerified": record["inputVerification"]
            == {"before": True, "after": True}
            and execution.get("inputsVerified") is True
            and execution.get("coreSHA256") == core_sha
            and execution.get("driverSHA256") == record["linuxGeneratorSHA256"],
            "peerHealthy": record["peer"].get("status")
            == ("NOT_APPLICABLE" if record["profileID"] == "direct" else "PASS")
            and record["peer"].get("identityVerified") is True,
            "originOwnersJoined": all(
                _process_cleanup(owner.get("serverCleanup"), allow_truncated_logs=True)
                is True
                for owner in origins.values()
            ),
            "nativeOwnersJoined": all(
                guest.get("cleanup", {}).get(key) is True
                for key in CLEANUP_REQUIREMENTS
            ),
            "windowClosed": all(cleanup.values()),
        }
        if option:
            checks["negotiatedTCPOptions"] = linux_matrix_tcp.verified(
                context["tcpOptions"], option
            )
        passed = all(checks.values())
        record["diagnosticCheck"] = {
            "status": "PASS" if passed else "FAIL",
            "passed": passed,
            "checks": checks,
            "scope": "finite route, rewrite, DNS and lifecycle checks only",
        }
        if record["executionStatus"] != "ERROR":
            record["executionStatus"] = (
                "PREFLIGHT_PASSED" if passed else "PREFLIGHT_FAILED"
            )
        return passed

    def assess():
        if record["preflightOnly"]:
            return diagnose()
        record["evidence"] = collect(bound, manifest, record)
        record["acceptance"] = assess_window(
            bound,
            record["evidence"],
            reference=record.get("reference"),
            stage=getattr(args, "stage", None),
        )
        return (
            record["executionStatus"] == "MEASURED" and record["acceptance"]["accepted"]
        )

    # First persist the actual observations with cleanup pending. Only the
    # second verdict may claim that the conclusion and private cleanup exist.
    assess()
    save(conclusion, public_record(record))
    cleanup["conclusionPersisted"] = True
    if clean:
        # Private inputs must go before the final verdict. Preserve bounded
        # process diagnostics for a failed run and remove them with a PASS.
        if (root / "linux-client").is_symlink():
            raise ValueError("private Linux client path changed into a symlink")
        for log in ("linux-compound-client.log", "vole-process"):
            source = root / "linux-client" / log
            if source.exists() and not source.is_symlink():
                source.rename(root / log)
        for name in (
            "inputs",
            "linux-client",
            "peer-core-files",
            "proxy-owner",
            mac_full_runtime.REFERENCE_DIRECTORY,
        ):
            path = root / name
            if path.is_symlink():
                raise ValueError("private Linux cleanup target changed into a symlink")
            if path.exists():
                shutil.rmtree(path)
        cleanup["privateMaterialsRemoved"] = True
    passed = assess()
    record["formalGatePassed"] = not record["preflightOnly"] and passed
    save(conclusion, public_record(record))
    if passed:
        shutil.rmtree(root)
    else:
        _save_private(root / "run-report.json", record)


def run_window(root, args, profile, mode, *, core, driver, origin):
    ports = list(validate_profile_ports(profile))
    core_binary, driver_binary = _artifact(core), _artifact(driver)
    router_image = getattr(args, "router_image", None)
    packet_path = OPENWRT_PACKET_PATH if router_image else LINUX_PACKET_PATH
    preflight = getattr(args, "preflight_only", False)
    hop = bool(router_image and not preflight and profile.name in HOP_PROFILES)
    reference_build = (
        None if preflight else getattr(args, "reference_build_record", None)
    )
    root.mkdir(mode=0o700)
    record = {
        "schemaVersion": 1,
        "profileID": profile.name,
        "processingMode": mode,
        "preflightOnly": preflight,
        "networkExecuted": False,
        "executionStatus": "ERROR",
        "candidatePorts": ports,
        "portPreflightBeforeResources": True,
        "linuxGeneratorSHA256": driver["binarySHA256"],
        "linuxGuestJoined": False,
        "inputVerification": {"before": False, "after": False},
        "peer": {"status": "NOT_APPLICABLE", "joined": True}
        if profile.name == "direct"
        else {},
        "build": {
            "verified": True,
            "diagnosticOnly": preflight,
            "recordSHA256": sha256(args.core_build),
            "record": core
            | {
                "joined": core["builderJoinedBeforeLoad"]
                and driver["builderJoinedBeforeLoad"],
                "httpDiagnostics": False,
                "diagnosticSymbols": False,
                "h2Source": driver["h2Source"],
                "sharedSources": driver["sharedSources"],
                "fixtureSources": driver["fixtureSources"],
            },
        },
    }
    prepared = manifest = None
    guest = None
    try:
        with ExitStack() as stack:
            origins = tuple(
                stack.enter_context(
                    mac_full_runtime.Origin(root, args.image, branch, origin)
                )
                for branch in ("hit", "miss")
            )
            record["origins"] = {item.branch: item.record for item in origins}
            addresses = {item.branch: item.guest.ipv4 for item in origins}
            peer = None
            if profile.name != "direct":
                executables = macos_ne_proxy.required_executables(
                    profile, args.peer_inventory
                )
                peer = stack.enter_context(
                    macos_ne_proxy.serving(
                        root,
                        profile,
                        tuple(item.guest for item in origins),
                        container_image=args.image,
                        peer_artifacts=args.peer_artifacts,
                        peer_artifact_inventory=args.peer_inventory,
                        peer_executables=executables,
                        assets=args.assets,
                        core_files_root=root / "peer-core-files",
                        record=record["peer"],
                    )
                )
            # Reserve a source before freezing DNS. The reference remains idle
            # unless the primary guest joins with a sealed performance failure.
            reference_receipt = None
            if reference_build is not None:
                reference_stack = stack.enter_context(ExitStack())
                reference_guest = LinuxGuest(root, args.image, role="full-reference")
                record["referenceReservation"] = reference_guest.record
                reference_stack.enter_context(reference_guest)
                reference_ids = new_reference_ids()
                reference_receipt = {
                    "run_id": reference_ids[0],
                    "nonce": reference_dns_nonce(*reference_ids),
                    "source_ipv4": reference_guest.ipv4,
                    "result_path": "/run/benchmark/dns-reference-result.json",
                }
            guest = LinuxGuest(
                root,
                router_image or args.image,
                role="openwrt-client" if router_image else "full-vole-compound",
            )
            with guest:
                if not router_image:
                    install_tools(guest, toolchain=False)
                expected = (
                    peer["originSources"]
                    if peer
                    else dict.fromkeys(addresses, guest.ipv4)
                )
                prepared = mac_full_inputs.prepare(
                    root / "inputs",
                    args.source,
                    profile,
                    mode,
                    assets=args.assets,
                    revision=args.revision,
                    origin_ipv4=addresses,
                    expected_origin_source_ipv4=expected,
                    proxy_node=peer["node"] if peer else None,
                    proxy_endpoint_ipv4=peer["peerIPv4"] if peer else None,
                    dns_upstream=(
                        addresses["hit"],
                        mac_full_inputs.DEFAULT_PORTS["dns"],
                    ),
                    packet_path=packet_path,
                    linux_dns_source_ipv4=guest.ipv4,
                    reference_pressure_receipt=reference_receipt,
                    group_id=getattr(args, "group_id", 1),
                    execution_round=getattr(args, "execution_round", None),
                    preflight_only=preflight,
                    native_hop_ack_witness=hop,
                )
                record["preparation"] = prepared
                record["workloadVersion"] = prepared["workloadVersion"]
                manifest = _json(root / "inputs/manifest.json")
                for item in origins:
                    item.start(prepared, manifest)
                    item.observe("before")
                job, mount = _stage_client(root, manifest, core_binary, driver_binary)
                verify_inputs(root / "inputs", prepared)
                record["inputVerification"]["before"] = True
                before = observe_peer_window(peer, manifest, "before", kind="linux")
                if before["verified"] is not True:
                    raise ValueError(
                        "proxy owner identity changed before Vole measurement"
                    )
                if hop:
                    observe_native_hop_ports(peer, profile, before)
                record["networkExecuted"] = True
                try:
                    guest.python(
                        "--guest-job",
                        mount,
                        root / "guest-run.log",
                        module="container_benchmark.linux_compound_guest",
                        timeout=220,
                    )
                except subprocess.CalledProcessError as error:
                    record["linuxGuestExitCode"] = error.returncode
                finally:
                    report_path = job / "linux-guest-report.json"
                    if report_path.is_file():
                        record["linuxGuest"] = _json(report_path)
                    after = observe_peer_window(peer, manifest, "after", kind="linux")
                    if hop:
                        observe_native_hop_ports(peer, profile, after)
                    record["peer"]["identityVerified"] = after["verified"]
                for item in origins:
                    item.observe("after")
            record["linuxGuestJoined"] = guest.record.get("joined") is True
            record["environment"] = {
                "architecture": "x86_64" if architecture() == "amd64" else "arm64",
                "hostIdentity": digest(platform.node()),
                "image": guest.image,
                "queueIdentity": {
                    "client": "isolated-lan",
                    "mtu": guest.record.get("mtu"),
                    "txqueuelen": 4096,
                },
                "environmentIdentity": digest(
                    {
                        "image": guest.image,
                        "servers": args.image,
                        "kernel": guest.record.get("kernel_release"),
                    }
                ),
                "linuxGuest": guest.record,
            }
            if after["verified"] is not True:
                raise ValueError("proxy owner identity changed during Vole measurement")
            verify_inputs(root / "inputs", prepared)
            execution = record["linuxGuest"]["execution"]
            if execution.get("pluginSHA256") != prepared["httpPluginSHA256"]:
                if record["linuxGuest"].get("errorKind"):
                    raise RuntimeError(
                        f"guest failed at {record['linuxGuest'].get('errorStage')}"
                    )
                raise ValueError("Vole did not receive the frozen shared plugin")
            record["inputVerification"]["after"] = True
            if reference_build is not None:
                linux_reference_pair.maybe_run_reference(
                    root,
                    manifest,
                    prepared,
                    record,
                    peer,
                    guest=reference_guest,
                    reference_stack=reference_stack,
                    reference_ids=reference_ids,
                    build=reference_build,
                    core_sha=core["binarySHA256"],
                )
            elif preflight:
                record["referenceStatus"] = "NOT_RUN_FINITE_PREFLIGHT_NOT_ELIGIBLE"
            else:
                record["referenceStatus"] = "NOT_RUN_REFERENCE_BUILD_UNAVAILABLE"
        for name, key in (
            ("dns-origin-result.json", "linuxDNSOrigin"),
            ("dns-reference-result.json", "linuxReferenceDNSOrigin"),
        ):
            if (root / name).is_file():
                record[key] = _bounded_json(root / name, limit=16384)
        verify_inputs(root / "inputs", prepared)
        if preflight:
            record["executionStatus"] = "PREFLIGHT_FAILED"
        elif record["linuxGuest"].get("status") == "GUEST_MEASURED" and not record.get(
            "linuxGuestExitCode"
        ):
            record["executionStatus"] = "MEASURED"
    except (
        OSError,
        ValueError,
        RuntimeError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        record["inputVerification"]["after"] = False
        record["errorKind"] = type(error).__name__
        record["errorMessage"] = redact(str(error))[:512]
    finally:
        if guest is not None:
            record["linuxGuestJoined"] = guest.record.get("joined") is True
            record.setdefault(
                "environment", {"image": guest.image, "linuxGuest": guest.record}
            )
        _finalize_window(root, args, record, prepared, manifest, core["binarySHA256"])
    return record


def execute(args, plan, rows, options):
    from .linux_lan_probe import probe
    from .matrix import execute_queue
    from .openwrt_build import build_musl, check_hop_build

    router = args.platform == "openwrt-25"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", metavar="vole=PATH", required=True)
    parser.add_argument(
        "--build", choices=("core", "hop-core", "driver", "origin", "reference", "all")
    )
    parser.add_argument("--image", required=True)
    parser.add_argument("--router-image")
    parser.add_argument("--check-link", action="store_true")
    parser.add_argument("--check-egress", action="store_true")
    parser.add_argument("--revision")
    parser.add_argument("--impact-review", type=Path)
    for flag in (
        "assets",
        "core-build",
        "hop-core-build",
        "driver-build",
        "origin-build",
        "reference-build",
        "peer-artifacts",
        "musl-toolchain",
    ):
        parser.add_argument("--" + flag, type=Path)
    args = parser.parse_args(options, namespace=args)
    if not args.source.startswith("vole=") or not args.root:
        parser.error("supply --source vole=PATH and --root")
    if bool(args.router_image) != router and not (router and args.build):
        parser.error("use --router-image only with OpenWrt")
    if not router and (args.build == "hop-core" or args.hop_core_build):
        parser.error("the HY2 witness CLI requires OpenWrt")
    if args.check_egress and (
        not router
        or not args.core_build
        or args.build
        or args.check_link
        or args.profile
        or args.group
        or args.round
        or args.all_rounds
        or args.mode
        or args.stage
        or args.resume
        or args.preflight_only
    ):
        parser.error("select only --check-egress with OpenWrt and --core-build")
    if (
        not args.build
        and not args.check_link
        and not args.check_egress
        and not (args.profile or args.group or args.round or args.all_rounds)
    ):
        parser.error("select a profile, group, round or --all-rounds")
    args.source = Path(args.source.removeprefix("vole=")).resolve(strict=True)
    root = mac_full_runtime._run_root(args.root)
    source = source_identity(args.source)
    benchmark = source_identity(BENCHMARK_ROOT)
    if source["dirty"] or benchmark["dirty"]:
        raise ValueError("formal runs require clean, frozen Core and benchmark sources")
    root.mkdir(mode=0o700, parents=True)
    (root / ".owned-session").write_text(str(os.getpid()))
    ownership.initialize(root)
    env = {
        "BENCHMARK_SESSION_ACTIVE": "1",
        "BENCHMARK_WORK_DIR": str(root),
        "BENCHMARK_CACHE_FREEZE": "0" if args.build else "1",
    }
    previous = {key: os.environ.get(key) for key in env}
    os.environ.update(env)
    try:
        if args.build:
            if args.build in ("core", "hop-core", "all"):
                if router:
                    if not args.musl_toolchain:
                        parser.error(
                            "supply an ARM64 rust:1-alpine OCI --musl-toolchain"
                        )
                    hop = args.build == "hop-core"
                    build_musl(
                        root / ("hop-core" if hop else "core"),
                        args.image,
                        args.source,
                        args.musl_toolchain,
                        hop=hop,
                    )
                else:
                    build_core(root / "core", args.image, args.source)
            if args.build in ("driver", "all"):
                build_reference(
                    root / "driver",
                    args.image,
                    source=args.source,
                    driver_feature="linux-vole",
                )
            if args.build in ("reference", "all"):
                build_reference(root / "reference", args.image, source=args.source)
            if args.build in ("origin", "all"):
                mac_full_runtime.build_origin(root / "origin", args.image)
            return 0
        if args.check_link:
            rates = probe(root / "lan", args.image, args.router_image)
            print(json.dumps({k: rates[k] for k in ("upMbps", "downMbps")}))
            return 0
        if args.check_egress:
            from .openwrt_egress import check

            core = _json(args.core_build)
            if (
                core.get("kind") != "openwrt-musl-vole-cli"
                or core.get("source") != source
                or core.get("image") != args.image
                or core.get("hy2HopWitnessFeature")
            ):
                raise ValueError("supply the matching ordinary OpenWrt release")
            check(
                root / "egress",
                args.image,
                args.router_image,
                _artifact(core),
                core,
                benchmark,
            )
            print(root / "egress/result.json")
            return 0
        if not all(
            (
                args.assets,
                args.revision,
                args.core_build,
                args.driver_build,
                args.origin_build,
                args.preflight_only or args.reference_build,
            )
        ):
            parser.error(
                "supply frozen GeoData, Core, driver, origin and reference builds"
            )
        args.assets = args.assets.resolve(strict=True)
        geo = device_window.geo_digests(args.assets)
        core, driver, origin = map(
            _json, (args.core_build, args.driver_build, args.origin_build)
        )
        if (
            core.get("kind")
            != ("openwrt-musl-vole-cli" if router else "linux-compound-vole-cli")
            or core.get("source") != source
            or core.get("image") != args.image
            or core.get("hy2HopWitnessFeature")
            or driver.get("source") != source
            or driver.get("executionDriver") != "linux-vole"
            or shared_sources(FIXTURE_ROOT / "native_load_generator/src")
            != driver.get("sharedSources")
            or source_files(FIXTURE_ROOT / "native_load_generator")
            != driver.get("fixtureSources")
            or source_files(FIXTURE_ROOT / "mac_full_origin") != origin.get("sources")
        ):
            raise ValueError("Core, driver or origin has changed since the build")
        for record in (core, driver, origin):
            _artifact(record)
        hop_core = None
        if args.hop_core_build:
            hop_core = _json(args.hop_core_build)
            check_hop_build(core, hop_core)
            _artifact(hop_core)
        args.reference_build_record = (
            _json(args.reference_build) if args.reference_build else None
        )
        if args.reference_build_record:
            _artifact(args.reference_build_record)
        args.stage_digest = None
        if args.stage:
            if len(rows) != 1 or args.preflight_only:
                parser.error("select one measured window for a production candidate")
            args.stage = read_stage(args.stage, rows[0])
            args.stage_digest = digest(args.stage)
        profiles = catalogue()
        args.peer_inventory = (
            macos_ne_proxy.artifact_inventory(args.peer_artifacts)
            if args.peer_artifacts
            else {}
        )
        args.conclusions = BENCHMARK_ROOT / "conclusions" / root.name
        args.conclusions.mkdir(mode=0o700, parents=True, exist_ok=False)
        frozen = {
            "driver": driver["binarySHA256"],
            "origin": origin["binarySHA256"],
            "image": args.image,
            "router": args.router_image,
            "revision": args.revision,
            "geo": geo,
            "reference": (args.reference_build_record or {}).get("binarySHA256"),
        }

        def selected_core(w):
            if not router or w["profileID"] not in HOP_PROFILES or args.preflight_only:
                return core
            if not hop_core:
                raise ValueError(
                    "OpenWrt native HY2 hop windows require --hop-core-build"
                )
            return hop_core

        def bind(w):
            profile = profiles[w["profileID"]]
            peers = (
                macos_ne_proxy.required_executables(profile, args.peer_inventory)
                if profile.name != "direct"
                else {}
            )
            return {
                "inputs": digest(frozen | {"peers": peers}),
                "coreCommit": source["commit"],
                "coreSHA256": selected_core(w)["binarySHA256"],
                "benchmarkCommit": benchmark["commit"],
            }

        def run(w, name, preflight):
            if (
                source_identity(args.source) != source
                or source_identity(BENCHMARK_ROOT) != benchmark
            ):
                raise ValueError("frozen sources changed between windows")
            launch = argparse.Namespace(**vars(args))
            launch.preflight_only = preflight
            if preflight:
                launch.stage = None
            selected = selected_core(w)
            if selected is hop_core:
                launch.core_build = args.hop_core_build
            launch.group_id = w["groupID"]
            launch.execution_round = w["executionRound"]
            record = run_window(
                root / name,
                launch,
                profiles[w["profileID"]],
                w["processingMode"],
                core=selected,
                driver=driver,
                origin=origin,
            )
            return record, args.conclusions / (name + ".json")

        return execute_queue(args, plan, rows, run, bind)
    finally:
        try:
            if ownership.cleanup(root):
                raise RuntimeError("owned resource cleanup incomplete")
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
