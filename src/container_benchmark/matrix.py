"""One inventory, selection and evidence-backed resume policy for all clients."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .inputs import save, sha256
from .mac_full_plan import (
    ANDROID_PACKET_PATH,
    LINUX_PACKET_PATH,
    OPENWRT_PACKET_PATH,
    PACKET_PATH,
    PROCESSING_MODES,
    WINDOWS_PACKET_PATH,
    build_plan,
    digest,
)
from .paths import BENCHMARK_ROOT

PLATFORMS = {
    "linux": LINUX_PACKET_PATH,
    "openwrt-25": OPENWRT_PACKET_PATH,
    "macos": PACKET_PATH,
    "android": ANDROID_PACKET_PATH,
    "windows-uwp": WINDOWS_PACKET_PATH,
}
POLICY = "compound-actual-sent-10-candidates-v1"


def selected(plan, args):
    rows = [
        w
        for w in plan["windows"]
        if all(
            choice is None or w[field] == choice
            for field, choice in (
                ("profileID", args.profile),
                ("groupID", args.group),
                ("executionRound", args.round),
                ("processingMode", args.mode),
            )
        )
    ]
    if not rows:
        raise ValueError("selection is outside this matrix")
    return rows


def _load(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 32 * 1024**2:
        raise ValueError("invalid matrix checkpoint or evidence")
    return json.loads(path.read_text())


STAGE_PLATFORMS = ("windows-uwp", "linux", "openwrt-25")


def _report_stage_digest(platform, report):
    if platform == "windows-uwp":
        from .windows_uwp_compound import report_stage_digest

        return report_stage_digest(report)
    if platform in ("linux", "openwrt-25"):
        from .linux_compound import report_stage_digest

        return report_stage_digest(report)
    return None


def _checkpoint(args, plan):
    identity = {
        "policy": POLICY,
        "platform": args.platform,
        "version": plan["workloadVersion"],
        "schedule": plan["scheduleVersion"],
        "plan": digest(plan),
    }
    if not args.resume:
        return {"identity": identity, "windows": {}, "preflight": {}}
    previous = _load(args.resume)
    if previous["identity"] != identity:
        raise ValueError(
            "cannot mix platforms, workloads, schedules or acceptance versions"
        )
    for row in [*previous["windows"].values(), *previous["preflight"].values()]:
        if not row["passed"]:
            continue
        path = Path(row["report"])
        report = _load(path)
        if sha256(path) != row["sha256"] or report.get("windowID") != row["id"]:
            raise ValueError("missing or changed checkpoint evidence")
        if row["preflight"]:
            valid = (report.get("diagnosticCheck") or {}).get("passed")
        else:
            valid = (report.get("acceptance") or {}).get("accepted")

        if valid is not True or report.get("preflightOnly") != row["preflight"]:
            raise ValueError("resume requires independently passed evidence")
        if args.platform in STAGE_PLATFORMS and _report_stage_digest(
            args.platform, report
        ) != row.get("stageSHA256"):
            raise ValueError("checkpoint candidate stage differs from the report")
    return previous


def _result(record, path, window, preflight, binding):
    diagnostic = record.get("diagnosticCheck") or {}
    acceptance = record.get("acceptance") or {}
    passed = (
        diagnostic.get("passed")
        if preflight
        else acceptance.get("accepted", record.get("formalGatePassed"))
    )
    client = (
        (record.get("linuxGuest") or {}).get("driver")
        or (record.get("driver") or {}).get("client")
        or {}
    )
    http = sum(
        row.get("terminalErrorCount") or 0
        for row in client.get("httpFlows", [])
        if (row.get("lastTerminalObservation") or {}).get("protocolComplete") is False
    )
    return {
        "id": window["windowID"],
        "group": window["groupID"],
        "round": window["executionRound"],
        "preflight": preflight,
        "passed": passed is True,
        "binding": binding,
        "execution": record["executionStatus"],
        "status": acceptance.get("status", record["executionStatus"]),
        "report": str(path),
        "sha256": sha256(path),
        "httpEarlyClose": http,
        "failed": [
            name
            for name, item in acceptance.get("gates", {}).items()
            if item.get("status") not in ("PASS", "NOT_APPLICABLE")
        ],
        "metrics": acceptance.get("metrics"),
        "memory": (record.get("evidence") or {}).get("memory"),
    }


def _apply_review(args, plan, state, bind):
    """Credit only explicitly reviewed, unchanged workloads on a new build."""
    review = _load(args.impact_review)
    reason = review.get("reason")
    ids = review.get("unaffectedWindowIDs")
    if (
        not args.resume
        or review.get("checkpointSHA256") != sha256(args.resume)
        or not isinstance(reason, str)
        or not reason.strip()
        or not isinstance(ids, list)
        or not ids
        or not all(isinstance(key, str) for key in ids)
        or len(set(ids)) != len(ids)
    ):
        raise ValueError(
            "impact review requires an exact checkpoint, reason and windows"
        )
    catalogue = {w["windowID"]: w for w in plan["windows"]}
    for key in ids:
        row = state["windows"].get(key, {})
        if key not in catalogue or row.get("id") != key or not row.get("passed"):
            raise ValueError("only previously accepted windows can be carried forward")
        current = bind(catalogue[key])
        original = row["binding"]
        if (
            not isinstance(original, dict)
            or original["inputs"] != current["inputs"]
            or review.get("coreCommit") != current["coreCommit"]
            or review.get("benchmarkCommit") != current["benchmarkCommit"]
            or (
                args.platform in STAGE_PLATFORMS
                and row.get("stageSHA256") != getattr(args, "stage_digest", None)
            )
        ):
            raise ValueError("impact review cannot change test inputs, peers or target")
        row["impactReview"] = {
            "target": current,
            "reason": reason,
            "checkpointSHA256": review["checkpointSHA256"],
        }


def execute_queue(args, plan, rows, run, bind):
    """Run uncredited windows and retain each original receipt."""
    state = _checkpoint(args, plan)
    if getattr(args, "impact_review", None):
        _apply_review(args, plan, state, bind)
    checkpoint = args.conclusions / "checkpoint.json"
    seen = set()

    def attempt(w, preflight, binding, retry=False):
        name = (
            f"r{w['executionRound']:02d}-g{w['groupID']:02d}-"
            f"{w['profileID']}-{w['processingMode']}"
        )
        name += "-check" if preflight else "-retry" if retry else ""
        print(f"{name} starting", flush=True)
        record, path = run(w, name, preflight)
        result = _result(record, path, w, preflight, binding)
        if args.platform in STAGE_PLATFORMS and not (
            result["execution"] == "ERROR" and not result["passed"]
        ):
            expected = None if preflight else getattr(args, "stage_digest", None)
            if _report_stage_digest(args.platform, record) != expected:
                raise ValueError("report differs from the requested candidate stage")
            if expected is not None:
                result["stageSHA256"] = expected
        if preflight:
            state["preflight"][str(w["groupID"])] = result
        else:
            state["windows"][w["windowID"]] = result
        save(checkpoint, state)
        print(json.dumps(result, ensure_ascii=False), flush=True)
        return result

    unsupported = {
        r["executionRound"]
        for r in plan["rounds"]
        if r["readiness"] == "platform-unsupported"
    }
    failed_round = None
    for w in rows:
        key = w["windowID"]
        group = str(w["groupID"])
        if w["executionRound"] in unsupported:
            state["windows"][key] = {
                "passed": False,
                "status": "UNSUPPORTED",
                "id": key,
            }
            save(checkpoint, state)
            continue
        if failed_round and w["executionRound"] != failed_round:
            break
        binding = bind(w)
        passed = state["windows"].get(key, {})
        if (
            passed.get("passed")
            and (
                args.platform not in STAGE_PLATFORMS
                or passed.get("stageSHA256") == getattr(args, "stage_digest", None)
            )
            and (
                passed.get("binding") == binding
                or passed.get("impactReview", {}).get("target") == binding
            )
            and not args.retest_passed
        ):
            continue
        previous = state["preflight"].get(group, {})
        if group not in seen and not args.weak:
            if (
                not previous.get("passed")
                or previous.get("binding") != binding
                or args.preflight_only
            ):
                result = attempt(w, True, binding)
                if not result["passed"]:
                    return 1
            seen.add(group)
        if args.preflight_only:
            continue
        result = attempt(w, False, binding)
        if result["execution"] == "ERROR":
            return 1
        if not args.weak and not result["passed"] and result["httpEarlyClose"]:
            result = attempt(w, False, binding, True)
            if result["httpEarlyClose"] or result["execution"] == "ERROR":
                return 1
        if not result["passed"]:
            failed_round = w["executionRound"]
            if w["profileID"] in ("direct", "vless-xhttp-reality"):
                break
    save(checkpoint, state)
    return int(failed_round is not None)


def main(argv=None):
    raw = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--platform", choices=PLATFORMS, required=True)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--weak", action="store_true", help="macOS weak-memory only")
    parser.add_argument("--mode", choices=PROCESSING_MODES)
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument("--profile")
    selector.add_argument("--group", type=int)
    selector.add_argument("--round", type=int)
    selector.add_argument("--all-rounds", action="store_true")
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument("--resume", type=Path, metavar="CHECKPOINT")
    parser.add_argument("--retest-passed", action="store_true")
    parser.add_argument("--root", type=Path, help="fresh run directory under .work")
    parser.add_argument(
        "--stage", type=Path, help="audited candidate policy for one window"
    )
    args, options = parser.parse_known_args(raw)
    if args.weak and args.platform != "macos":
        parser.error("only macOS has a weak-network scenario")
    plan = build_plan(packet_path=PLATFORMS[args.platform], weak_network=args.weak)
    rows = selected(plan, args)
    if args.stage is not None and args.platform not in STAGE_PLATFORMS:
        parser.error("--stage is supported only on linux, openwrt-25 and windows-uwp")
    if args.platform == "windows-uwp" and args.stage is not None:
        if (
            len(rows) != 1
            or args.list
            or args.preflight_only
            or "--build-generator" in options
            or "--checkpoint-action" in options
            or any(
                r["readiness"] == "platform-unsupported"
                and rows[0]["windowID"] in r["windowIDs"]
                for r in plan["rounds"]
            )
        ):
            parser.error("--stage requires one runnable Windows measurement")
        from .windows_uwp_compound import read_stage

        args.stage_digest = digest(read_stage(args.stage, rows[0]))
    if args.list:
        if options:
            parser.error("unknown list arguments: " + " ".join(options))
        print(
            json.dumps(
                {k: v for k, v in plan.items() if k != "windows"}
                | {"selection": [w["windowID"] for w in rows]},
                indent=2,
            )
        )
        return 0
    if args.platform == "android" and any(
        flag in options for flag in ("--build", "--install")
    ):
        from .android_matrix import main as android_action

        return android_action(options)
    if args.platform == "windows-uwp" and "--build-generator" in options:
        from .windows_uwp_compound import main as windows_action

        return windows_action(options)
    if "--checkpoint-action" in options:
        from .mac_full_campaign import main as action

        return action(["--packet-path", PLATFORMS[args.platform], *options])
    if args.platform in ("linux", "openwrt-25"):
        from .linux_compound import execute

        return execute(args, plan, rows, options)
    return device(args, plan, rows, options)


def device(args, plan, rows, options):
    from . import device_window, mac_full_runtime

    if args.platform == "macos":
        from .macos_ne_direct import main as run
    elif args.platform == "android":
        from .android_matrix import main as run
    else:
        from .windows_uwp_compound import main as run
    if not args.root:
        raise ValueError("use --root for the owned campaign")
    bind = device_window.device_binding(
        args.platform,
        options,
        weak=args.weak,
        preflight_only=args.preflight_only,
    )
    if args.platform == "windows-uwp":
        from .windows_private import private_windows_path

        root = private_windows_path(args.root)
    else:
        root = mac_full_runtime._run_root(args.root)
    root.mkdir(mode=0o700, parents=True)
    args.conclusions = BENCHMARK_ROOT / "conclusions" / root.name
    args.conclusions.mkdir(mode=0o700, parents=True, exist_ok=False)

    def execute(w, name, preflight):
        path = root / name
        launch = [*options, "--profile", w["profileID"], "--mode", w["processingMode"]]
        launch += ["--root" if args.platform == "macos" else "--output", str(path)]
        if preflight:
            launch.append("--preflight-only")
        elif args.platform == "windows-uwp" and args.stage is not None:
            launch += ["--stage", str(args.stage)]
        weak_dir = args.conclusions / "weak" / name if args.weak else None
        if args.platform == "macos":
            run(launch, scheduled=w, weak_conclusions=weak_dir)
        else:
            run(launch)
        files = sorted(
            path.rglob("public-report.json"), key=lambda p: p.stat().st_mtime_ns
        )[-1:]
        if weak_dir is not None and not files:
            files = [p for p in weak_dir.glob("*.json") if p.name != "summary.json"]
        if len(files) != 1:
            raise ValueError("missing independent device report")
        record = _load(files[0])
        out = args.conclusions / (name + ".json")
        save(out, record)
        return record, out

    return execute_queue(args, plan, rows, execute, bind)
