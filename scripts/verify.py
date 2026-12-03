#!/usr/bin/env python3
"""
Single reproducible verification entry point for Ridge-Lab/moonmls.

Records a deterministic SHA-256 fingerprint of tracked source files, runs all checks
for the requested profile (`quick`, `full`, `release`), writes per-step logs and a
machine-readable `summary.json` into a fresh directory under `work/verification/`,
and propagates any step failure with a non-zero exit code.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def compute_source_fingerprint(repo_root: Path) -> str:
    h = hashlib.sha256()
    include_exts = {".mbt", ".pkg", ".json", ".mjs", ".py", ".html", ".css"}
    files: list[Path] = []
    for p in repo_root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(repo_root)
        parts = set(rel.parts)
        if parts & {".git", "_build", ".mooncakes", "work", "node_modules"}:
            continue
        if rel.as_posix() == "web/engine.js" or rel.as_posix().startswith("web/licenses/"):
            continue
        if p.suffix in include_exts or p.name in {"moon.mod", "moon.pkg", "LICENSE", "THIRD_PARTY.md"}:
            files.append(p)
    for p in sorted(files, key=lambda x: x.relative_to(repo_root).as_posix()):
        rel_str = p.relative_to(repo_root).as_posix()
        h.update(rel_str.encode("utf-8"))
        h.update(b"\0")
        h.update(p.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def display_path(p: Path) -> str:
    try:
        return p.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return p.as_posix()


def resolve_cmd(cmd: list[str]) -> list[str]:
    if not cmd:
        return cmd
    resolved = shutil.which(cmd[0])
    if resolved:
        return [resolved, *cmd[1:]]
    return cmd


def run_step(name: str, cmd: list[str], log_dir: Path, cwd: Path = REPO_ROOT) -> dict:
    log_path = log_dir / f"{name}.log"
    t0 = time.monotonic()
    proc = subprocess.run(
        resolve_cmd(cmd),
        cwd=str(cwd),
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    log_path.write_text(proc.stdout or "", encoding="utf-8")
    passed = proc.returncode == 0
    status = "PASS" if passed else "FAIL"
    print(f"[{status}] {name:<36} ({elapsed_ms} ms) -> {display_path(log_path)}")
    if not passed:
        tail = "\n".join((proc.stdout or "").splitlines()[-25:])
        print(f"--- tail of {name} ---\n{tail}\n--- end ---")
    return {
        "name": name,
        "command": cmd,
        "passed": passed,
        "exit_code": proc.returncode,
        "duration_ms": elapsed_ms,
        "log": display_path(log_path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Unified verification harness for Ridge-Lab/moonmls")
    parser.add_argument("--profile", choices=["quick", "full", "release"], default="quick")
    parser.add_argument("--targets", nargs="+", default=["js", "wasm", "wasm-gc"])
    parser.add_argument("--ietf-dir", default=None, help="Local directory containing the 16 IETF JSON vector files")
    parser.add_argument("--fetch-ietf", action="store_true", help="Auto-fetch pinned IETF vectors if missing")
    parser.add_argument("--treekem-suites", default="1,3", help="CipherSuite IDs for treekem.json (default 1,3; use 1,2,3,4,6 for all)")
    parser.add_argument("--version", default=None, help="Published mooncakes.io version for --profile release")
    parser.add_argument("--out-dir", default=None, help="Override verification artifact directory")
    parser.add_argument("--inject-fail-command", default=None, help=argparse.SUPPRESS)
    args = parser.parse_args()

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = Path(args.out_dir) if args.out_dir else (REPO_ROOT / "work" / "verification" / f"{ts}-{args.profile}")
    run_dir.mkdir(parents=True, exist_ok=True)

    fingerprint = compute_source_fingerprint(REPO_ROOT)
    print(f"=== moonmls verification profile={args.profile} targets={args.targets} ===")
    print(f"Source SHA-256 : {fingerprint[:16]}...")
    print(f"Artifact dir   : {run_dir}\n")

    steps: list[dict] = []

    if args.inject_fail_command:
        steps.append(run_step("injected_failure", [sys.executable, "-c", args.inject_fail_command], run_dir))
    elif args.profile == "release":
        if not args.version:
            print("Error: --version is required with --profile release", file=sys.stderr)
            return 2
        steps.append(
            run_step(
                "release_consumer",
                [sys.executable, "scripts/verify_release.py", "--version", args.version, "--targets", *args.targets],
                run_dir,
            )
        )
    else:
        steps.append(run_step("moon_fmt_check", ["moon", "fmt", "--check"], run_dir))
        steps.append(run_step("moon_check_all", ["moon", "check", "--target", "all", "--deny-warn"], run_dir))
        for target in args.targets:
            steps.append(run_step(f"moon_test_{target}", ["moon", "test", "--target", target, "--deny-warn"], run_dir))

        # Run all 4 cross-backend examples on the first non-js target (or js).
        example_target = "wasm-gc" if "wasm-gc" in args.targets else args.targets[0]
        for ex in ["examples/basic", "examples/group_lifecycle", "examples/ciphersuites", "examples/join_validation"]:
            ex_name = ex.replace("/", "_")
            steps.append(run_step(f"run_{ex_name}", ["moon", "run", "--target", example_target, ex], run_dir))

        # Build JS bridge and verify CLI + fault injection.
        steps.append(run_step("moon_build_js_release", ["moon", "build", "--target", "js", "--release"], run_dir))
        steps.append(run_step("cli_demo", ["node", "scripts/moonmls.mjs", "demo", "--suite", "1"], run_dir))
        steps.append(
            run_step(
                "fault_injection",
                ["node", "scripts/verify_faults.mjs", "--output", str(run_dir / "faults.json")],
                run_dir,
            )
        )

        # Build web studio and verify notice integrity + Studio unit tests (if present).
        if (REPO_ROOT / "THIRD_PARTY.md").exists():
            steps.append(run_step("web_build", ["node", "scripts/build_web.mjs", "--skip-moon-build"], run_dir))
        if (REPO_ROOT / "web" / "studio.test.mjs").exists():
            steps.append(run_step("web_studio_tests", ["node", "--test", "web/studio.test.mjs"], run_dir))

        if args.profile == "full":
            ietf_cmd = [
                "node",
                "scripts/verify_ietf_vectors.mjs",
                "--treekem-suites",
                args.treekem_suites,
                "--output",
                str(run_dir / "ietf_vectors.json"),
            ]
            if args.ietf_dir:
                ietf_cmd.extend(["--dir", args.ietf_dir])
            if args.fetch_ietf:
                ietf_cmd.append("--fetch")
            steps.append(run_step("ietf_rfc9420_vectors", ietf_cmd, run_dir))
            steps.append(
                run_step(
                    "benchmark",
                    ["node", "scripts/benchmark.mjs", "--output", str(run_dir / "benchmark.json")],
                    run_dir,
                )
            )
            steps.append(run_step("moon_package_list", ["moon", "package", "--list"], run_dir))

    all_passed = all(s["passed"] for s in steps)
    summary = {
        "profile": args.profile,
        "targets": args.targets,
        "timestamp_utc": ts,
        "source_sha256": fingerprint,
        "passed": all_passed,
        "steps_passed": sum(1 for s in steps if s["passed"]),
        "steps_total": len(steps),
        "steps": steps,
    }
    summary_path = run_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"\nSUMMARY: {'PASS' if all_passed else 'FAIL'} ({summary['steps_passed']}/{summary['steps_total']} steps) -> {summary_path}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
