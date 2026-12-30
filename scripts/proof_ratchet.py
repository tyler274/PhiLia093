#!/usr/bin/env python3
"""Monotonic proof-hygiene and formal-verification ratchet for PhiLia093.

Enforces ``formal/proof-ratchet.json`` (schema ``philia093-proof-ratchet/v2``):
- Floors (must never decrease):
  - ``verus_proof_fns``
  - ``kani_harnesses``
  - ``loom_tests``
  - ``lean_theorems``
  - ``host_tests``
  - ``min_pure_safe_pct``
- Ceilings (must never increase):
  - ``max_verus_escapes`` (``assume``, ``admit``, ``external_body``, ``unsafe``,
    ``axiom`` outside Rust comments/strings in ``formal/verus/*.rs``)
  - ``max_kani_assumes`` (``kani::assume`` outside Rust comments/strings in
    ``crates/**/*.rs``)
  - ``max_lean_escapes`` (``sorry``, ``admit``, ``axiom``, ``unsafe``,
    ``implemented_by``, ``extern``, ``sorryAx``, ``ofReduceBool``,
    ``trustCompiler`` outside Lean comments in ``formal/lean/**/*.lean``)
  - ``max_loom_ungated_files`` (``crates/**/*.rs`` files referencing ``loom::``
    without ``cfg(all(test, loom))``)
  - ``max_tcb_pct`` (``100.0 - pure_safe_pct`` from ``hack/tcb-unsafe-audit.sh``)
  - ``max_uefi_unsafe_tokens`` (from ``hack/tcb-unsafe-audit.sh``)
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

SCHEMA_V2 = "philia093-proof-ratchet/v2"

VERUS_PROOF_FN_RE = re.compile(r"^\s*(?:pub\s+)?proof\s+fn\s+", re.MULTILINE)
VERUS_ESCAPE_RE = re.compile(r"\b(?:assume|admit|external_body|unsafe|axiom)\b")
KANI_PROOF_RE = re.compile(r"#\[kani::proof\]")
KANI_ASSUME_RE = re.compile(r"\bkani::assume\b")
LOOM_MODEL_RE = re.compile(r"\bloom::model\b")
LOOM_REF_RE = re.compile(r"\bloom::")
LOOM_CFG_GATE_RE = re.compile(r"cfg\s*\(\s*all\s*\(\s*test\s*,\s*loom\s*\)\s*\)")
LEAN_THEOREM_RE = re.compile(r"^theorem\s+", re.MULTILINE)
LEAN_ESCAPE_RE = re.compile(
    r"\b(?:sorry|admit|axiom|unsafe|implemented_by|extern|sorryAx|ofReduceBool|trustCompiler)\b"
)
HOST_TEST_RE = re.compile(r"#\[test\]")
TCB_SUMMARY_RE = re.compile(
    r"Summary:\s+pure-safe=(\d+)\s+LOC\s+\(([0-9]+(?:\.[0-9]+)?)%\),\s+"
    r"hardware-uefi=(\d+)\s+LOC\s+\((\d+)\s+unsafe tokens\)"
)

FLOORS = (
    "verus_proof_fns",
    "kani_harnesses",
    "loom_tests",
    "lean_theorems",
    "host_tests",
)
CEILINGS = (
    ("verus_escapes", "max_verus_escapes"),
    ("kani_assumes", "max_kani_assumes"),
    ("lean_escapes", "max_lean_escapes"),
    ("loom_ungated_files", "max_loom_ungated_files"),
    ("uefi_unsafe_tokens", "max_uefi_unsafe_tokens"),
)


def strip_rust_comments_and_strings(text: str) -> str:
    """Strip Rust ``//``/``/* */`` comments and string/char literals, keeping newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue
        # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#.
        if ch in ("r", "b", "c") and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            j = i
            if ch in ("b", "c") and j + 1 < n and text[j + 1] == "r":
                j += 1
            if text[j] == "r":
                k = j + 1
                while k < n and text[k] == "#":
                    k += 1
                if k < n and text[k] == '"':
                    hashes = k - (j + 1)
                    end_delim = '"' + ("#" * hashes)
                    i = k + 1
                    end_idx = text.find(end_delim, i)
                    if end_idx == -1:
                        out.extend("\n" for c in text[i:] if c == "\n")
                        break
                    out.extend("\n" for c in text[i:end_idx] if c == "\n")
                    out.append(" ")
                    i = end_idx + len(end_delim)
                    continue
        # Char literals (skip lifetimes like 'a by requiring a closing quote).
        if ch == "'":
            if i + 2 < n and text[i + 1] != "\\" and text[i + 2] == "'":
                out.append(" ")
                i += 3
                continue
            if i + 1 < n and text[i + 1] == "\\":
                end_q = text.find("'", i + 2)
                if end_q != -1 and end_q - i <= 10 and "\n" not in text[i:end_q]:
                    out.append(" ")
                    i = end_q + 1
                    continue
        if ch == '"':
            i += 1
            while i < n:
                sc = text[i]
                if sc == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if sc == "\n":
                    out.append("\n")
                if sc == '"':
                    i += 1
                    break
                i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def strip_lean_comments(text: str) -> str:
    """Strip Lean ``--`` line comments and nested ``/- -/`` block comments."""
    out: list[str] = []
    i = 0
    n = len(text)
    block_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                i += 1
            continue
        if ch == "-" and nxt == "-":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "-":
            block_depth = 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_tcb_summary(output: str) -> dict[str, int | float]:
    """Parse ``hack/tcb-unsafe-audit.sh`` summary output."""
    match = TCB_SUMMARY_RE.search(output)
    if not match:
        raise ValueError(f"could not parse TCB summary line from:\n{output}")
    pure_safe_pct = float(match.group(2))
    tcb_pct = round(100.0 - pure_safe_pct, 1)
    return {
        "pure_safe_loc": int(match.group(1)),
        "pure_safe_pct": pure_safe_pct,
        "uefi_loc": int(match.group(3)),
        "tcb_pct": tcb_pct,
        "uefi_unsafe_tokens": int(match.group(4)),
    }


def collect_tcb_metrics(repo_root: Path) -> dict[str, int | float]:
    """Run ``hack/tcb-unsafe-audit.sh`` and return parsed TCB metrics."""
    script = repo_root / "hack" / "tcb-unsafe-audit.sh"
    if not script.is_file():
        raise FileNotFoundError(f"missing TCB audit script: {script}")
    proc = subprocess.run(
        ["bash", str(script)],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"tcb-unsafe-audit.sh failed (exit {proc.returncode}): {proc.stderr or proc.stdout}"
        )
    return parse_tcb_summary(proc.stdout)


def iter_rs_files(root: Path, exclude_xtask: bool = False) -> list[Path]:
    if not root.is_dir():
        return []
    out: list[Path] = []
    for p in root.rglob("*.rs"):
        if not p.is_file() or "target" in p.parts:
            continue
        if exclude_xtask and "xtask" in p.relative_to(root).parts[:1]:
            continue
        out.append(p)
    return sorted(out)


def iter_verus_files(repo_root: Path) -> list[Path]:
    found: set[Path] = set()
    legacy = repo_root / "formal" / "verus"
    if legacy.is_dir():
        for p in iter_rs_files(legacy):
            found.add(p)
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for p in crates_dir.glob("*/proofs/verus/*.rs"):
            if p.is_file() and p.parts[len(crates_dir.parts)] != "xtask":
                found.add(p)
    return sorted(found)


def iter_lean_files(repo_root: Path) -> list[Path]:
    found: set[Path] = set()
    legacy = repo_root / "formal" / "lean"
    if legacy.is_dir():
        for p in legacy.rglob("*.lean"):
            if p.is_file():
                found.add(p)
    crates_dir = repo_root / "crates"
    if crates_dir.is_dir():
        for p in crates_dir.glob("*/proofs/lean/**/*.lean"):
            if p.is_file() and p.parts[len(crates_dir.parts)] != "xtask":
                found.add(p)
    return sorted(found)


def collect_metrics(
    repo_root: Path,
    tcb_metrics: dict[str, int | float] | None = None,
) -> dict[str, int | float]:
    """Collect all formal-verification, hygiene, and TCB metrics for ``repo_root``."""
    crates_dir = repo_root / "crates"

    kani_harnesses = 0
    kani_assumes = 0
    loom_tests = 0
    loom_ungated_files = 0
    host_tests = 0

    for path in iter_rs_files(crates_dir, exclude_xtask=True):
        rel_parts = path.relative_to(crates_dir).parts
        if len(rel_parts) >= 2 and rel_parts[1] == "proofs":
            continue
        cleaned = strip_rust_comments_and_strings(path.read_text(encoding="utf-8", errors="replace"))
        kani_harnesses += len(KANI_PROOF_RE.findall(cleaned))
        kani_assumes += len(KANI_ASSUME_RE.findall(cleaned))
        loom_tests += len(LOOM_MODEL_RE.findall(cleaned))
        host_tests += len(HOST_TEST_RE.findall(cleaned))
        if LOOM_REF_RE.search(cleaned) and not LOOM_CFG_GATE_RE.search(cleaned):
            loom_ungated_files += 1

    verus_proof_fns = 0
    verus_escapes = 0
    for path in iter_verus_files(repo_root):
        cleaned = strip_rust_comments_and_strings(path.read_text(encoding="utf-8", errors="replace"))
        verus_proof_fns += len(VERUS_PROOF_FN_RE.findall(cleaned))
        verus_escapes += len(VERUS_ESCAPE_RE.findall(cleaned))

    lean_theorems = 0
    lean_escapes = 0
    for path in iter_lean_files(repo_root):
        cleaned = strip_lean_comments(path.read_text(encoding="utf-8", errors="replace"))
        lean_theorems += len(LEAN_THEOREM_RE.findall(cleaned))
        lean_escapes += len(LEAN_ESCAPE_RE.findall(cleaned))

    tcb = tcb_metrics if tcb_metrics is not None else collect_tcb_metrics(repo_root)
    return {
        "verus_proof_fns": verus_proof_fns,
        "kani_harnesses": kani_harnesses,
        "loom_tests": loom_tests,
        "lean_theorems": lean_theorems,
        "host_tests": host_tests,
        "verus_escapes": verus_escapes,
        "kani_assumes": kani_assumes,
        "lean_escapes": lean_escapes,
        "loom_ungated_files": loom_ungated_files,
        "pure_safe_pct": float(tcb["pure_safe_pct"]),
        "tcb_pct": float(tcb["tcb_pct"]),
        "uefi_unsafe_tokens": int(tcb["uefi_unsafe_tokens"]),
    }


def evaluate_ratchet(
    metrics: dict[str, int | float],
    baseline: dict[str, object],
) -> tuple[list[str], list[str]]:
    """Compare ``metrics`` against ``baseline``. Returns ``(errors, notes)``."""
    errors: list[str] = []
    notes: list[str] = []

    schema = baseline.get("schema")
    if schema != SCHEMA_V2:
        errors.append(f"unexpected ratchet schema {schema!r} (expected {SCHEMA_V2!r})")

    for key in FLOORS:
        floor = baseline.get(key)
        if not isinstance(floor, int) or isinstance(floor, bool) or floor < 0:
            errors.append(f"baseline {key} must be a non-negative integer")
            continue
        now = int(metrics[key])
        if now < floor:
            errors.append(f"{key} regressed: {now} < {floor}")
        elif now > floor:
            notes.append(f"{key} rose: {floor} -> {now}")

    min_safe = baseline.get("min_pure_safe_pct")
    if not isinstance(min_safe, (int, float)) or isinstance(min_safe, bool):
        errors.append("baseline min_pure_safe_pct must be a number")
    else:
        now_safe = float(metrics["pure_safe_pct"])
        if now_safe < float(min_safe):
            errors.append(f"pure_safe_pct regressed: {now_safe:.1f}% < {float(min_safe):.1f}%")
        elif now_safe > float(min_safe):
            notes.append(f"pure_safe_pct rose: {float(min_safe):.1f}% -> {now_safe:.1f}%")

    for metric_key, cap_key in CEILINGS:
        cap = baseline.get(cap_key)
        if not isinstance(cap, int) or isinstance(cap, bool) or cap < 0:
            errors.append(f"baseline {cap_key} must be a non-negative integer")
            continue
        now = int(metrics[metric_key])
        if now > cap:
            errors.append(f"{metric_key} exceeded {cap_key}: {now} > {cap}")
        elif now < cap:
            notes.append(f"{metric_key} improved below {cap_key}: {now} < {cap}")

    max_tcb = baseline.get("max_tcb_pct")
    if not isinstance(max_tcb, (int, float)) or isinstance(max_tcb, bool):
        errors.append("baseline max_tcb_pct must be a number")
    else:
        now_tcb = float(metrics["tcb_pct"])
        if now_tcb > float(max_tcb):
            errors.append(f"tcb_pct exceeded max_tcb_pct: {now_tcb:.1f}% > {float(max_tcb):.1f}%")
        elif now_tcb < float(max_tcb):
            notes.append(f"tcb_pct improved below max_tcb_pct: {now_tcb:.1f}% < {float(max_tcb):.1f}%")

    return errors, notes


def build_updated_baseline(metrics: dict[str, int | float]) -> dict[str, object]:
    """Build a schema v2 baseline dictionary from collected ``metrics``."""
    return {
        "schema": SCHEMA_V2,
        "verus_proof_fns": int(metrics["verus_proof_fns"]),
        "kani_harnesses": int(metrics["kani_harnesses"]),
        "loom_tests": int(metrics["loom_tests"]),
        "lean_theorems": int(metrics["lean_theorems"]),
        "host_tests": int(metrics["host_tests"]),
        "max_verus_escapes": int(metrics["verus_escapes"]),
        "max_kani_assumes": int(metrics["kani_assumes"]),
        "max_lean_escapes": int(metrics["lean_escapes"]),
        "max_loom_ungated_files": int(metrics["loom_ungated_files"]),
        "min_pure_safe_pct": round(float(metrics["pure_safe_pct"]), 1),
        "max_tcb_pct": round(float(metrics["tcb_pct"]), 1),
        "max_uefi_unsafe_tokens": int(metrics["uefi_unsafe_tokens"]),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check or update PhiLia093 monotonic proof-hygiene ratchet."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory.",
    )
    parser.add_argument(
        "--ratchet",
        type=Path,
        default=None,
        help="Path to proof-ratchet.json (default: <repo-root>/formal/proof-ratchet.json).",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Write measured metrics to proof-ratchet.json (refuses regressions unless --allow-relax).",
    )
    parser.add_argument(
        "--allow-relax",
        action="store_true",
        help="Allow --update to relax floors or ceilings.",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    ratchet_path = (args.ratchet or (repo_root / "formal" / "proof-ratchet.json")).resolve()

    try:
        metrics = collect_metrics(repo_root)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"proof-ratchet: ERROR: {exc}", file=sys.stderr)
        return 1

    if args.update:
        if ratchet_path.is_file() and not args.allow_relax:
            existing = json.loads(ratchet_path.read_text(encoding="utf-8"))
            if existing.get("schema") == SCHEMA_V2:
                errors, _ = evaluate_ratchet(metrics, existing)
                if errors:
                    for err in errors:
                        print(f"FAIL  {err}", file=sys.stderr)
                    print(
                        "proof-ratchet: refusing non-monotonic --update (pass --allow-relax to override)",
                        file=sys.stderr,
                    )
                    return 1
        updated = build_updated_baseline(metrics)
        ratchet_path.write_text(json.dumps(updated, indent=2) + "\n", encoding="utf-8")
        print(f"proof-ratchet: updated {ratchet_path}")
        return 0

    if not ratchet_path.is_file():
        print(f"proof-ratchet: missing {ratchet_path}", file=sys.stderr)
        return 1

    try:
        baseline = json.loads(ratchet_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"proof-ratchet: invalid JSON in {ratchet_path}: {exc}", file=sys.stderr)
        return 1

    errors, notes = evaluate_ratchet(metrics, baseline)

    print("=== PhiLia093 Proof & Hygiene Ratchet ===")
    print(f"  verus_proof_fns:    {metrics['verus_proof_fns']} (floor {baseline.get('verus_proof_fns')})")
    print(f"  kani_harnesses:     {metrics['kani_harnesses']} (floor {baseline.get('kani_harnesses')})")
    print(f"  loom_tests:         {metrics['loom_tests']} (floor {baseline.get('loom_tests')})")
    print(f"  lean_theorems:      {metrics['lean_theorems']} (floor {baseline.get('lean_theorems')})")
    print(f"  host_tests:         {metrics['host_tests']} (floor {baseline.get('host_tests')})")
    print(f"  verus_escapes:      {metrics['verus_escapes']} (max {baseline.get('max_verus_escapes')})")
    print(f"  kani_assumes:       {metrics['kani_assumes']} (max {baseline.get('max_kani_assumes')})")
    print(f"  lean_escapes:       {metrics['lean_escapes']} (max {baseline.get('max_lean_escapes')})")
    print(
        f"  loom_ungated_files: {metrics['loom_ungated_files']} "
        f"(max {baseline.get('max_loom_ungated_files')})"
    )
    print(f"  pure_safe_pct:      {metrics['pure_safe_pct']:.1f}% (min {baseline.get('min_pure_safe_pct')}%)")
    print(f"  tcb_pct:            {metrics['tcb_pct']:.1f}% (max {baseline.get('max_tcb_pct')}%)")
    print(
        f"  uefi_unsafe_tokens: {metrics['uefi_unsafe_tokens']} "
        f"(max {baseline.get('max_uefi_unsafe_tokens')})"
    )

    for note in notes:
        print(f"NOTE  {note}")
    for err in errors:
        print(f"FAIL  {err}", file=sys.stderr)

    if errors:
        return 1
    print("proof-ratchet: PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
