"""
pipeline.py — PdfCDR Full Pipeline Orchestrator
================================================
Chains all stages together into a single call:

    Stage 1: Validate  (pdf_validator.py)
    Stage 2: YARA scan pre-CDR  (yara_scanner.py)
    Stage 3: Disarm  (pdf_disarm.py)
    Stage 4: Reconstruct  (pdf_reconstruct.py)
    Stage 5: YARA scan post-CDR  (yara_scanner.py)

Produces:
  - A clean output PDF  (or quarantine ZIP if processing fails)
  - A full JSON report  recording every action taken

Paper reference: Fig. 2 (PdfCDR general architecture overview).
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List

from core.pdf_validator   import validate_pdf, ValidationStatus
from core.pdf_disarm      import disarm_pdf, DisarmResult
from core.pdf_reconstruct import reconstruct_pdf, ReconstructResult
from yara_engine.yara_scanner import YaraScanner, YaraRuleParser, ScanResult


# ---------------------------------------------------------------------------
# Pipeline result
# ---------------------------------------------------------------------------

@dataclass
class PipelineResult:
    input_path: str
    output_path: Optional[str]
    quarantine_path: Optional[str]
    status: str                  # "clean", "quarantine", "error"
    total_duration_ms: float

    validation: dict = field(default_factory=dict)
    yara_pre:   dict = field(default_factory=dict)
    disarm:     dict = field(default_factory=dict)
    reconstruct: dict = field(default_factory=dict)
    yara_post:  dict = field(default_factory=dict)

    # Delta summary (for evaluation tables like Table 5/6 in the paper)
    yara_rules_before: int = 0
    yara_rules_after:  int = 0
    yara_rules_removed: int = 0

    def to_dict(self) -> dict:
        return {
            "input_path":        self.input_path,
            "output_path":       self.output_path,
            "quarantine_path":   self.quarantine_path,
            "status":            self.status,
            "total_duration_ms": round(self.total_duration_ms, 2),
            "yara_rules_before": self.yara_rules_before,
            "yara_rules_after":  self.yara_rules_after,
            "yara_rules_removed":self.yara_rules_removed,
            "validation":        self.validation,
            "yara_pre":          self.yara_pre,
            "disarm":            self.disarm,
            "reconstruct":       self.reconstruct,
            "yara_post":         self.yara_post,
        }


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------

class PDFCDRPipeline:
    """
    The complete PdfCDR pipeline.

    Usage:
        pipeline = PDFCDRPipeline(rules_path="yara_rules.txt")
        result = pipeline.run(
            input_path="malicious.pdf",
            output_path="clean.pdf",
            report_path="report.json",
        )
    """

    def __init__(self, rules_path: str):
        self.rules_path = rules_path
        self._scanner: Optional[YaraScanner] = None

    def _get_scanner(self) -> YaraScanner:
        if self._scanner is None:
            parser = YaraRuleParser()
            rules = parser.parse_file(self.rules_path)
            self._scanner = YaraScanner(rules)
        return self._scanner

    def run(
        self,
        input_path: str,
        output_path: str,
        report_path: Optional[str] = None,
        quarantine_dir: Optional[str] = None,
    ) -> PipelineResult:

        t_start = time.perf_counter()
        in_path = Path(input_path)

        result = PipelineResult(
            input_path=input_path,
            output_path=output_path,
            quarantine_path=None,
            status="error",
            total_duration_ms=0.0,
        )

        scanner = self._get_scanner()

        # ── Stage 1: Validate ────────────────────────────────────────────────
        print(f"[1/5] Validating: {in_path.name}")
        val = validate_pdf(input_path)
        result.validation = val.to_dict()

        if val.status == ValidationStatus.ENCRYPTED:
            result.status = "quarantine"
            result.quarantine_path = self._quarantine_file(
                input_path, quarantine_dir or str(in_path.parent / "quarantine"),
                "encrypted"
            )
            result.output_path = None
            result.total_duration_ms = (time.perf_counter() - t_start) * 1000
            print(f"  → QUARANTINED (encrypted): {result.quarantine_path}")
            self._save_report(result, report_path)
            return result

        if val.status == ValidationStatus.MALFORMED:
            result.status = "quarantine"
            result.quarantine_path = self._quarantine_file(
                input_path, quarantine_dir or str(in_path.parent / "quarantine"),
                "malformed"
            )
            result.output_path = None
            result.total_duration_ms = (time.perf_counter() - t_start) * 1000
            print(f"  → QUARANTINED (malformed): {result.quarantine_path}")
            self._save_report(result, report_path)
            return result

        print(f"  → VALID  v{val.pdf_version}  "
              f"{val.inventory.page_count}p  "
              f"{val.inventory.total_objects}obj  "
              f"{val.validation_duration_ms:.0f}ms")

        # ── Stage 2: YARA pre-CDR scan ───────────────────────────────────────
        print(f"[2/5] YARA scan (pre-CDR)...")
        raw_bytes = in_path.read_bytes()
        pre_scan: ScanResult = scanner.scan_bytes(raw_bytes, input_path)
        result.yara_pre = pre_scan.to_dict()
        result.yara_rules_before = pre_scan.match_count
        print(f"  → {pre_scan.match_count} rules matched  "
              f"({pre_scan.scan_duration_ms:.0f}ms)")
        if pre_scan.match_count > 0:
            by_cat = pre_scan.by_category()
            for cat, matches in sorted(by_cat.items()):
                names = ", ".join(m.rule_name for m in matches[:3])
                extra = f" (+{len(matches)-3} more)" if len(matches) > 3 else ""
                print(f"    [{cat}] {names}{extra}")

        # ── Stage 3: Disarm ──────────────────────────────────────────────────
        print(f"[3/5] Disarming (12 attack vectors)...")
        pdf = val._pdf  # Already-open pikepdf.Pdf from validation stage
        disarm_res: DisarmResult = disarm_pdf(pdf, input_path)
        result.disarm = disarm_res.to_dict()
        print(f"  → {disarm_res.total_items_removed} objects removed, "
              f"{disarm_res.total_items_sanitized} sanitized  "
              f"({disarm_res.total_duration_ms:.0f}ms)")
        for step in disarm_res.active_steps:
            print(f"    Step {step.step_id:2d} [{step.attack_vector:<35}] "
                  f"−{step.items_removed} removed, ~{step.items_sanitized} sanitized")

        # ── Stage 4: Reconstruct ─────────────────────────────────────────────
        print(f"[4/5] Reconstructing clean PDF...")
        recon_res: ReconstructResult = reconstruct_pdf(
            pdf=pdf,
            output_path=output_path,
            input_size_bytes=val.file_size,
            quarantine_dir=quarantine_dir or str(in_path.parent / "quarantine"),
        )
        result.reconstruct = recon_res.to_dict()

        if pdf:
            pdf.close()

        if not recon_res.success:
            result.status = "quarantine"
            result.quarantine_path = recon_res.quarantine_path
            result.output_path = None
            result.total_duration_ms = (time.perf_counter() - t_start) * 1000
            print(f"  → RECONSTRUCTION FAILED — quarantined.")
            self._save_report(result, report_path)
            return result

        print(f"  → {recon_res.output_size_bytes:,} bytes "
              f"({recon_res.size_reduction_pct:+.1f}%)  "
              f"({recon_res.duration_ms:.0f}ms)")

        # ── Stage 5: YARA post-CDR scan ──────────────────────────────────────
        print(f"[5/5] YARA scan (post-CDR)...")
        clean_bytes = Path(output_path).read_bytes()
        post_scan: ScanResult = scanner.scan_bytes(clean_bytes, output_path)
        result.yara_post = post_scan.to_dict()
        result.yara_rules_after = post_scan.match_count
        result.yara_rules_removed = result.yara_rules_before - result.yara_rules_after

        reduction_pct = (
            (result.yara_rules_removed / result.yara_rules_before * 100)
            if result.yara_rules_before > 0 else 0.0
        )
        print(f"  → {post_scan.match_count} rules matched after CDR  "
              f"({result.yara_rules_removed} removed, {reduction_pct:.0f}% reduction)")

        # ── Finalise ──────────────────────────────────────────────────────────
        result.status = "clean"
        result.total_duration_ms = (time.perf_counter() - t_start) * 1000

        print(f"\n{'─'*56}")
        print(f"  Status:  {result.status.upper()}")
        print(f"  Output:  {output_path}")
        print(f"  YARA:    {result.yara_rules_before} → {result.yara_rules_after} "
              f"({result.yara_rules_removed} rules neutralised)")
        print(f"  Time:    {result.total_duration_ms:.0f}ms total")
        print(f"{'─'*56}\n")

        self._save_report(result, report_path)
        return result

    # ── Helpers ──────────────────────────────────────────────────────────────

    def _quarantine_file(self, src: str, q_dir: str, reason: str) -> str:
        import zipfile
        q_path = Path(q_dir)
        q_path.mkdir(parents=True, exist_ok=True)
        name = Path(src).name
        zip_path = q_path / f"QUARANTINE_{reason}_{name}.zip"
        with zipfile.ZipFile(str(zip_path), "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(src, arcname=name)
        return str(zip_path)

    def _save_report(self, result: PipelineResult, report_path: Optional[str]) -> None:
        if report_path is None:
            return
        Path(report_path).parent.mkdir(parents=True, exist_ok=True)
        with open(report_path, "w") as f:
            json.dump(result.to_dict(), f, indent=2)
        print(f"  Report:  {report_path}")


def run_pipeline(
    input_path: str,
    output_path: str,
    rules_path: str,
    report_path: Optional[str] = None,
    quarantine_dir: Optional[str] = None,
) -> PipelineResult:
    """Module-level shortcut."""
    return PDFCDRPipeline(rules_path).run(
        input_path, output_path, report_path, quarantine_dir
    )
