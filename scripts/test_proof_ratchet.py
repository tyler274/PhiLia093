#!/usr/bin/env python3
"""Unit tests for scripts/proof_ratchet.py."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "proof_ratchet.py"
SPEC = importlib.util.spec_from_file_location("proof_ratchet", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def write(root: Path, rel: str, content: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


FAKE_TCB = {
    "pure_safe_loc": 9000,
    "pure_safe_pct": 90.0,
    "uefi_loc": 1000,
    "tcb_pct": 10.0,
    "uefi_unsafe_tokens": 50,
}


class ProofRatchetTests(unittest.TestCase):
    def _build_clean_repo(self, root: Path) -> dict[str, object]:
        write(
            root,
            "crates/demo/src/lib.rs",
            """//! Zero `kani::assume` docs; zero `loom::model` prose.
#[test]
fn t() {}
#[kani::proof]
fn k() {}
#[cfg(all(test, loom))]
mod loom_tests {
    fn check() {
        loom::model(|| {});
    }
}
""",
        )
        write(
            root,
            "formal/verus/demo.rs",
            """// Zero assume / admit / external_body / unsafe / axiom.
pub proof fn lemma_ok() {}
""",
        )
        write(
            root,
            "formal/lean/Demo.lean",
            """-- comment mentioning sorry and axiom
/- nested /- sorry -/ block -/
theorem demo_ok : True := by trivial
""",
        )
        return {
            "schema": MOD.SCHEMA_V2,
            "verus_proof_fns": 1,
            "kani_harnesses": 1,
            "loom_tests": 1,
            "lean_theorems": 1,
            "host_tests": 1,
            "max_verus_escapes": 0,
            "max_kani_assumes": 0,
            "max_lean_escapes": 0,
            "max_loom_ungated_files": 0,
            "min_pure_safe_pct": 90.0,
            "max_tcb_pct": 10.0,
            "max_uefi_unsafe_tokens": 50,
        }

    def test_clean_repo_passes_ignoring_comments_and_docs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._build_clean_repo(root)
            metrics = MOD.collect_metrics(root, tcb_metrics=FAKE_TCB)
            errors, _ = MOD.evaluate_ratchet(metrics, baseline)
            self.assertEqual(errors, [])

    def test_verus_assume_and_external_body_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._build_clean_repo(root)
            write(
                root,
                "formal/verus/demo.rs",
                "#[verifier::external_body]\npub proof fn lemma_ok() { assume(true); }\n",
            )
            metrics = MOD.collect_metrics(root, tcb_metrics=FAKE_TCB)
            errors, _ = MOD.evaluate_ratchet(metrics, baseline)
            self.assertTrue(any("verus_escapes" in e for e in errors))
            self.assertGreaterEqual(metrics["verus_escapes"], 2)

    def test_kani_assume_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._build_clean_repo(root)
            write(
                root,
                "crates/demo/src/lib.rs",
                "#[kani::proof]\nfn k() { let x: u8 = kani::any(); kani::assume(x < 3); }\n#[test]\nfn t() {}\n",
            )
            metrics = MOD.collect_metrics(root, tcb_metrics=FAKE_TCB)
            errors, _ = MOD.evaluate_ratchet(metrics, baseline)
            self.assertTrue(any("kani_assumes" in e for e in errors))

    def test_lean_sorry_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._build_clean_repo(root)
            write(root, "formal/lean/Demo.lean", "theorem demo_ok : False := by sorry\n")
            metrics = MOD.collect_metrics(root, tcb_metrics=FAKE_TCB)
            errors, _ = MOD.evaluate_ratchet(metrics, baseline)
            self.assertTrue(any("lean_escapes" in e for e in errors))

    def test_loom_ungated_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._build_clean_repo(root)
            write(
                root,
                "crates/demo/src/bad_loom.rs",
                "#[cfg(loom)]\nuse loom::sync::atomic::AtomicU8;\n",
            )
            metrics = MOD.collect_metrics(root, tcb_metrics=FAKE_TCB)
            errors, _ = MOD.evaluate_ratchet(metrics, baseline)
            self.assertTrue(any("loom_ungated_files" in e for e in errors))

    def test_tcb_and_unsafe_ceiling_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._build_clean_repo(root)
            worse_tcb = {
                "pure_safe_loc": 8500,
                "pure_safe_pct": 85.0,
                "uefi_loc": 1500,
                "tcb_pct": 15.0,
                "uefi_unsafe_tokens": 55,
            }
            metrics = MOD.collect_metrics(root, tcb_metrics=worse_tcb)
            errors, _ = MOD.evaluate_ratchet(metrics, baseline)
            self.assertTrue(any("pure_safe_pct" in e for e in errors))
            self.assertTrue(any("tcb_pct" in e for e in errors))
            self.assertTrue(any("uefi_unsafe_tokens" in e for e in errors))

    def test_floor_regression_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._build_clean_repo(root)
            write(root, "formal/verus/demo.rs", "// empty\n")
            metrics = MOD.collect_metrics(root, tcb_metrics=FAKE_TCB)
            errors, _ = MOD.evaluate_ratchet(metrics, baseline)
            self.assertTrue(any("verus_proof_fns regressed" in e for e in errors))

    def test_parse_tcb_summary_matches_audit_output(self) -> None:
        sample = "Summary: pure-safe=30767 LOC (90.1%), hardware-uefi=3395 LOC (111 unsafe tokens)\n"
        parsed = MOD.parse_tcb_summary(sample)
        self.assertEqual(parsed["pure_safe_loc"], 30767)
        self.assertEqual(parsed["pure_safe_pct"], 90.1)
        self.assertEqual(parsed["tcb_pct"], 9.9)
        self.assertEqual(parsed["uefi_unsafe_tokens"], 111)

    def test_update_refuses_regression_without_allow_relax(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline = self._build_clean_repo(root)
            write(
                root,
                "hack/tcb-unsafe-audit.sh",
                '#!/usr/bin/env bash\necho "Summary: pure-safe=9000 LOC (90.0%), hardware-uefi=1000 LOC (50 unsafe tokens)"\n',
            )
            ratchet_path = write(root, "formal/proof-ratchet.json", json.dumps(baseline))
            write(root, "formal/verus/demo.rs", "// dropped proof\n")
            rc = MOD.main(["--repo-root", str(root), "--ratchet", str(ratchet_path), "--update"])
            self.assertEqual(rc, 1)

    def test_raw_string_and_char_quote_do_not_hide_real_code(self) -> None:
        src = (
            'let s = r#"{ "k": "v" }"#;\n'
            "let q = '\"';\n"
            "#[test]\n"
            "fn after() {}\n"
            "kani::assume(true);\n"
        )
        cleaned = MOD.strip_rust_comments_and_strings(src)
        self.assertEqual(len(MOD.HOST_TEST_RE.findall(cleaned)), 1)
        self.assertEqual(len(MOD.KANI_ASSUME_RE.findall(cleaned)), 1)

    def test_colocated_proofs_counted_and_xtask_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_clean_repo(root)
            write(
                root,
                "crates/demo/proofs/verus/coloc.rs",
                "proof fn coloc_ok() {}\n",
            )
            write(
                root,
                "crates/demo/proofs/lean/Coloc.lean",
                "theorem coloc_thm : True := trivial\n",
            )
            write(
                root,
                "crates/xtask/src/lib.rs",
                "#[test]\nfn xtask_only() {}\nkani::assume(false);\n",
            )
            metrics = MOD.collect_metrics(root, tcb_metrics=FAKE_TCB)
            self.assertEqual(metrics["verus_proof_fns"], 2)
            self.assertEqual(metrics["lean_theorems"], 2)
            self.assertEqual(metrics["kani_assumes"], 0)
            self.assertEqual(metrics["verus_escapes"], 0)
            self.assertEqual(metrics["lean_escapes"], 0)


if __name__ == "__main__":
    unittest.main()
