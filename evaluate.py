"""
evaluate.py — Step 4: Batch Evaluation Harness + CLI
=====================================================
Runs the full CDR pipeline on a folder of PDFs and produces:
  1. Per-file JSON report (validation + YARA before/after + similarity)
  2. Aggregate CSV table   (replicates Tables 5 & 6 from the paper)
  3. Similarity CSV table  (replicates Tables 9 & 10 from the paper)
  4. Matplotlib histogram plots (replicates Figs. 5, 6, 10, 11)
  5. YARA explainability JSON  (academic documentation)

Usage (CLI):
  # Single file:
  python evaluate.py --input malicious.pdf --output clean.pdf

  # Batch folder:
  python evaluate.py --batch-dir ./malicious_pdfs/ --output-dir ./cleaned/

  # Generate YARA explainability doc:
  python evaluate.py --explain-yara

Paper reference:
  Results section (Section VII) — Tables 5, 6, 9, 10, Figs. 5–13.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
from pathlib import Path
from typing import List, Optional, Tuple

import matplotlib
matplotlib.use("Agg")   # non-interactive backend
import matplotlib.pyplot as plt
import numpy as np

# Project imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from pipeline import PDFCDRPipeline, PipelineResult
from evaluation.similarity import SimilarityEvaluator, BatchSimilarityReport
from evaluation.yara_explainer import YaraExplainer
from yara_engine.yara_scanner import YaraRuleParser


RULES_PATH = "/mnt/user-data/uploads/yara_rules.txt"


# ---------------------------------------------------------------------------
# Batch runner
# ---------------------------------------------------------------------------

def run_batch(
    input_dir:    str,
    output_dir:   str,
    rules_path:   str = RULES_PATH,
    report_dir:   Optional[str] = None,
    quarantine_dir: Optional[str] = None,
    max_files:    Optional[int] = None,
    verbose:      bool = True,
) -> Tuple[List[PipelineResult], BatchSimilarityReport]:
    """
    Process every PDF in input_dir through the full pipeline.
    Returns pipeline results and visual similarity report.
    """
    in_path  = Path(input_dir)
    out_path = Path(output_dir)
    rpt_path = Path(report_dir) if report_dir else out_path / "reports"
    q_path   = Path(quarantine_dir) if quarantine_dir else out_path / "quarantine"

    out_path.mkdir(parents=True, exist_ok=True)
    rpt_path.mkdir(parents=True, exist_ok=True)
    q_path.mkdir(parents=True, exist_ok=True)

    pdf_files = sorted(in_path.glob("*.pdf"))
    if max_files:
        pdf_files = pdf_files[:max_files]

    if not pdf_files:
        print(f"No PDF files found in {input_dir}")
        return [], BatchSimilarityReport()

    print(f"\n{'='*60}")
    print(f"  Batch CDR Evaluation")
    print(f"  Input:    {input_dir}  ({len(pdf_files)} files)")
    print(f"  Output:   {output_dir}")
    print(f"  YARA:     {rules_path}")
    print(f"{'='*60}\n")

    pipeline = PDFCDRPipeline(rules_path)
    similarity_eval = SimilarityEvaluator()

    pipeline_results: List[PipelineResult] = []
    sim_pairs: List[Tuple[str, str]] = []

    t_batch_start = time.perf_counter()

    for i, pdf_file in enumerate(pdf_files, 1):
        out_file = out_path / pdf_file.name
        rpt_file = rpt_path / (pdf_file.stem + "_report.json")

        if verbose:
            print(f"[{i:4d}/{len(pdf_files)}] {pdf_file.name}")

        result = pipeline.run(
            input_path=str(pdf_file),
            output_path=str(out_file),
            report_path=str(rpt_file),
            quarantine_dir=str(q_path),
        )
        pipeline_results.append(result)

        if result.status == "clean" and out_file.exists():
            sim_pairs.append((str(pdf_file), str(out_file)))

    batch_elapsed = (time.perf_counter() - t_batch_start) * 1000

    # Visual similarity batch
    print(f"\nComputing visual similarity for {len(sim_pairs)} clean files...")
    sim_report = similarity_eval.compare_batch(sim_pairs)

    # Print batch summary
    _print_batch_summary(pipeline_results, sim_report, batch_elapsed)

    return pipeline_results, sim_report


def _print_batch_summary(
    results: List[PipelineResult],
    sim_report: BatchSimilarityReport,
    elapsed_ms: float,
) -> None:
    clean     = [r for r in results if r.status == "clean"]
    quarantine = [r for r in results if r.status == "quarantine"]
    errors    = [r for r in results if r.status == "error"]

    print(f"\n{'='*60}")
    print(f"  BATCH SUMMARY")
    print(f"{'='*60}")
    print(f"  Total:       {len(results)}")
    print(f"  CDR clean:   {len(clean)}  ({len(clean)/len(results)*100:.1f}%)")
    print(f"  Quarantined: {len(quarantine)}")
    print(f"  Errors:      {len(errors)}")
    print(f"  Total time:  {elapsed_ms/1000:.1f}s  "
          f"({elapsed_ms/len(results):.0f}ms avg)")

    if clean:
        before_vals = [r.yara_rules_before for r in clean]
        after_vals  = [r.yara_rules_after  for r in clean]
        print(f"\n  YARA detection (replicating Tables 5 & 6):")
        print(f"  Before CDR — mean: {np.mean(before_vals):.1f}  "
              f"max: {max(before_vals)}")
        print(f"  After CDR  — mean: {np.mean(after_vals):.1f}  "
              f"max: {max(after_vals)}")
        removed = [b-a for b,a in zip(before_vals, after_vals)]
        print(f"  Removed    — mean: {np.mean(removed):.1f}  "
              f"pct: {np.mean(removed)/max(np.mean(before_vals),1)*100:.0f}%")

    if sim_report.results:
        s = sim_report.summary()
        print(f"\n  Visual similarity (replicating Tables 9 & 10):")
        print(f"  SSIM — mean: {s['SSIM']['mean']:.4f}  "
              f"min: {s['SSIM']['min']:.4f}  std: {s['SSIM']['std']:.4f}")
        mse_mean = s['MSE']['mean']
        print(f"  MSE  — mean: {mse_mean:.2f}  max: {s['MSE']['max']}")
    print()


# ---------------------------------------------------------------------------
# Report writers
# ---------------------------------------------------------------------------

def write_yara_csv(
    results: List[PipelineResult],
    out_path: str,
) -> None:
    """
    Write YARA before/after table — replicates Tables 5 & 6 of the paper.
    Columns: file, status, yara_before, yara_after, removed, pct_reduction,
             duration_ms, page_count
    """
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow([
            "file", "status", "pdf_version", "pages",
            "yara_before", "yara_after", "yara_removed", "pct_reduction",
            "objects_removed", "duration_ms",
        ])
        for r in results:
            pct = (r.yara_rules_removed / r.yara_rules_before * 100
                   if r.yara_rules_before > 0 else 0.0)
            pages   = r.validation.get("page_count", 0)
            version = r.validation.get("pdf_version", "?")
            removed = r.disarm.get("total_removed", 0) if r.disarm else 0
            w.writerow([
                Path(r.input_path).name,
                r.status,
                version,
                pages,
                r.yara_rules_before,
                r.yara_rules_after,
                r.yara_rules_removed,
                round(pct, 1),
                removed,
                round(r.total_duration_ms, 1),
            ])
    print(f"  YARA CSV saved → {out_path}")


def write_similarity_csv(
    sim_report: BatchSimilarityReport,
    out_path: str,
) -> None:
    """
    Write similarity table — replicates Tables 9 & 10 of the paper.
    Columns: file, mse, psnr, ssim, pages_original, pages_cdr, duration_ms
    """
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow([
            "original_file", "mse", "psnr_dB", "ssim",
            "pages_original", "pages_cdr",
            "is_identical", "similarity_label", "duration_ms",
        ])
        for r in sim_report.results:
            psnr_str = "inf" if r.psnr == float("inf") else f"{r.psnr:.2f}"
            w.writerow([
                Path(r.original_path).name,
                round(r.mse, 4),
                psnr_str,
                round(r.ssim, 6),
                r.pages_original,
                r.pages_cdr,
                r.is_identical,
                r.similarity_label,
                round(r.duration_ms, 1),
            ])
        # Append aggregate statistics (mirror Table 9/10 format)
        s = sim_report.summary()
        w.writerow([])
        w.writerow(["=== AGGREGATE STATISTICS (replicates Tables 9 & 10) ==="])
        w.writerow(["metric", "mean", "std", "min", "max", "p25", "p50", "p75", "n"])
        for metric in ["MSE", "PSNR", "SSIM"]:
            stat = s[metric]
            w.writerow([
                metric,
                f"{stat['mean']:.4f}"  if stat['mean']  is not None else "N/A",
                f"{stat['std']:.4f}"   if stat['std']   is not None else "N/A",
                f"{stat['min']:.4f}"   if stat['min']   is not None else "N/A",
                stat['max'] if stat['max'] != float('inf') else "inf",
                f"{stat['p25']:.4f}"   if stat['p25']   is not None else "N/A",
                f"{stat['p50']:.4f}"   if stat['p50']   is not None else "N/A",
                f"{stat['p75']:.4f}"   if stat['p75']   is not None else "N/A",
                stat['n'],
            ])
    print(f"  Similarity CSV saved → {out_path}")


# ---------------------------------------------------------------------------
# Plot generators (replicating paper Figures)
# ---------------------------------------------------------------------------

def plot_yara_histograms(
    results: List[PipelineResult],
    out_dir: str,
) -> None:
    """
    Replicate Figs. 5 & 6 from the paper:
    Histogram of YARA detection engine count before and after CDR.
    """
    clean = [r for r in results if r.status == "clean"]
    if not clean:
        return

    before = [r.yara_rules_before for r in clean]
    after  = [r.yara_rules_after  for r in clean]

    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    fig.suptitle("YARA Rule Detection Before and After CDR\n"
                 "(Replicates Figs. 5 & 6 from paper)", fontsize=13)

    # Fig. 5 equivalent — before CDR
    max_val = max(before) if before else 20
    bins = range(0, max_val + 2, max(1, max_val // 20))
    axes[0].hist(before, bins=bins, color="#E24B4A", edgecolor="white", linewidth=0.5)
    axes[0].set_title("Before CDR")
    axes[0].set_xlabel("YARA rules matched")
    axes[0].set_ylabel("Number of files")
    axes[0].axvline(np.mean(before), color="black", linestyle="--",
                    linewidth=1, label=f"mean={np.mean(before):.1f}")
    axes[0].legend(fontsize=9)

    # Fig. 6 equivalent — after CDR
    max_val2 = max(after) if after else 20
    bins2 = range(0, max_val2 + 2, max(1, max_val2 // 20))
    axes[1].hist(after, bins=bins2, color="#1D9E75", edgecolor="white", linewidth=0.5)
    axes[1].set_title("After CDR")
    axes[1].set_xlabel("YARA rules matched")
    axes[1].set_ylabel("Number of files")
    axes[1].axvline(np.mean(after), color="black", linestyle="--",
                    linewidth=1, label=f"mean={np.mean(after):.1f}")
    axes[1].legend(fontsize=9)

    plt.tight_layout()
    save_path = Path(out_dir) / "fig_yara_histograms.png"
    plt.savefig(save_path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  YARA histogram plot → {save_path}")


def plot_similarity_distributions(
    sim_report: BatchSimilarityReport,
    out_dir: str,
) -> None:
    """
    Plot MSE, PSNR, SSIM distributions — for Tables 9 & 10 visualisation.
    """
    valid = [r for r in sim_report.results if r.error is None]
    if not valid:
        return

    mse_vals  = [r.mse  for r in valid]
    ssim_vals = [r.ssim for r in valid]
    psnr_vals = [r.psnr for r in valid if np.isfinite(r.psnr)]

    fig, axes = plt.subplots(1, 3, figsize=(15, 5))
    fig.suptitle("Visual Similarity Metrics: Original vs CDR Output\n"
                 "(Replicates Tables 9 & 10 from paper)", fontsize=13)

    # MSE
    axes[0].hist(mse_vals, bins=20, color="#378ADD", edgecolor="white", linewidth=0.5)
    axes[0].set_title(f"MSE  (mean={np.mean(mse_vals):.2f})")
    axes[0].set_xlabel("MSE (lower = more similar)")
    axes[0].set_ylabel("Number of files")

    # PSNR
    if psnr_vals:
        axes[1].hist(psnr_vals, bins=20, color="#EF9F27", edgecolor="white", linewidth=0.5)
        inf_count = sum(1 for r in valid if r.psnr == float('inf'))
        axes[1].set_title(f"PSNR  (mean={np.mean(psnr_vals):.1f} dB, {inf_count}×inf)")
        axes[1].set_xlabel("PSNR in dB (higher = more similar)")
        axes[1].set_ylabel("Number of files")

    # SSIM
    axes[2].hist(ssim_vals, bins=20, color="#1D9E75", edgecolor="white", linewidth=0.5)
    axes[2].set_title(f"SSIM  (mean={np.mean(ssim_vals):.4f})")
    axes[2].set_xlabel("SSIM (1.0 = identical)")
    axes[2].set_ylabel("Number of files")
    axes[2].set_xlim(0, 1.05)

    plt.tight_layout()
    save_path = Path(out_dir) / "fig_similarity_distributions.png"
    plt.savefig(save_path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Similarity plot → {save_path}")


def plot_duration_vs_complexity(
    results: List[PipelineResult],
    out_dir: str,
) -> None:
    """
    Replicate Figs. 10 & 11 — CDR duration vs pages and objects.
    """
    clean = [r for r in results if r.status == "clean"]
    if not clean:
        return

    pages   = [r.validation.get("page_count", 0) for r in clean]
    objects = [r.validation.get("total_objects", 0) for r in clean]
    durations = [r.total_duration_ms / 1000 for r in clean]  # seconds

    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    fig.suptitle("CDR Processing Time vs File Complexity\n"
                 "(Replicates Figs. 10 & 11 from paper)", fontsize=13)

    axes[0].scatter(durations, pages, alpha=0.6, s=20, color="#7F77DD")
    axes[0].set_xlabel("Duration (seconds)")
    axes[0].set_ylabel("Number of pages")
    axes[0].set_title("Duration vs Pages")

    axes[1].scatter(durations, objects, alpha=0.6, s=20, color="#D85A30")
    axes[1].set_xlabel("Duration (seconds)")
    axes[1].set_ylabel("Number of objects")
    axes[1].set_title("Duration vs Objects")

    plt.tight_layout()
    save_path = Path(out_dir) / "fig_duration_complexity.png"
    plt.savefig(save_path, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Duration plot → {save_path}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="evaluate.py",
        description="PdfCDR — PDF Content Disarm and Reconstruction Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Single file:
  python evaluate.py --input evil.pdf --output clean.pdf

  # Batch folder:
  python evaluate.py --batch-dir ./malicious/ --output-dir ./cleaned/

  # Only generate YARA explainability document:
  python evaluate.py --explain-yara --report-dir ./reports/

  # Full batch with all reports:
  python evaluate.py --batch-dir ./malicious/ --output-dir ./cleaned/ \\
      --report-dir ./reports/ --plots
        """,
    )
    p.add_argument("--input",       help="Single input PDF path")
    p.add_argument("--output",      help="Single output (clean) PDF path")
    p.add_argument("--batch-dir",   help="Input directory for batch processing")
    p.add_argument("--output-dir",  help="Output directory for batch results")
    p.add_argument("--report-dir",  help="Directory for CSV/JSON reports")
    p.add_argument("--quarantine-dir", help="Quarantine directory")
    p.add_argument("--rules",       default=RULES_PATH, help="Path to YARA rules file")
    p.add_argument("--explain-yara",action="store_true",
                   help="Generate YARA rule explainability document")
    p.add_argument("--plots",       action="store_true",
                   help="Generate matplotlib evaluation plots")
    p.add_argument("--max-files",   type=int, help="Limit batch to N files")
    p.add_argument("--quiet",       action="store_true", help="Suppress per-file output")
    return p


def main(argv=None) -> int:
    parser = build_cli()
    args = parser.parse_args(argv)

    rules_path = args.rules

    # ── YARA explainability ──────────────────────────────────────────────────
    if args.explain_yara:
        print("Generating YARA explainability document...")
        explainer = YaraExplainer.from_file(rules_path)
        explainer.print_summary()
        report = explainer.generate_report()

        rpt_dir = Path(args.report_dir or ".")
        rpt_dir.mkdir(parents=True, exist_ok=True)
        out = rpt_dir / "yara_explainability.json"
        out.write_text(json.dumps(report, indent=2))
        print(f"\n  Full explainability report → {out}")

        if not args.input and not args.batch_dir:
            return 0

    # ── Single file mode ──────────────────────────────────────────────────────
    if args.input:
        if not args.output:
            stem = Path(args.input).stem
            args.output = str(Path(args.input).parent / f"{stem}_clean.pdf")

        rpt_dir = Path(args.report_dir or Path(args.output).parent)
        rpt_dir.mkdir(parents=True, exist_ok=True)
        report_path = str(rpt_dir / (Path(args.input).stem + "_report.json"))

        pipeline = PDFCDRPipeline(rules_path)
        result = pipeline.run(
            input_path=args.input,
            output_path=args.output,
            report_path=report_path,
            quarantine_dir=args.quarantine_dir,
        )

        # Visual similarity
        if result.status == "clean":
            print("Computing visual similarity...")
            sim = SimilarityEvaluator().compare(args.input, args.output)
            print(f"  MSE:  {sim.mse:.4f}")
            print(f"  PSNR: {sim.psnr_display}")
            print(f"  SSIM: {sim.ssim:.6f}  ({sim.similarity_label})")
            # Append similarity to report
            report_data = json.loads(Path(report_path).read_text())
            report_data["similarity"] = sim.to_dict()
            Path(report_path).write_text(json.dumps(report_data, indent=2))

        return 0 if result.status in ("clean", "quarantine") else 1

    # ── Batch mode ────────────────────────────────────────────────────────────
    if args.batch_dir:
        if not args.output_dir:
            args.output_dir = str(Path(args.batch_dir) / "cdr_output")

        rpt_dir = args.report_dir or str(Path(args.output_dir) / "reports")

        pipeline_results, sim_report = run_batch(
            input_dir=args.batch_dir,
            output_dir=args.output_dir,
            rules_path=rules_path,
            report_dir=rpt_dir,
            quarantine_dir=args.quarantine_dir,
            max_files=args.max_files,
            verbose=not args.quiet,
        )

        # Write CSV tables
        rpt_path = Path(rpt_dir)
        rpt_path.mkdir(parents=True, exist_ok=True)

        if pipeline_results:
            write_yara_csv(pipeline_results,  str(rpt_path / "yara_table.csv"))
        if sim_report.results:
            write_similarity_csv(sim_report, str(rpt_path / "similarity_table.csv"))
            # Write JSON summary
            (rpt_path / "similarity_summary.json").write_text(
                json.dumps(sim_report.to_dict(), indent=2)
            )

        # Plots
        if args.plots and pipeline_results:
            plot_dir = str(rpt_path / "plots")
            Path(plot_dir).mkdir(exist_ok=True)
            plot_yara_histograms(pipeline_results, plot_dir)
            if sim_report.results:
                plot_similarity_distributions(sim_report, plot_dir)
            plot_duration_vs_complexity(pipeline_results, plot_dir)

        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
