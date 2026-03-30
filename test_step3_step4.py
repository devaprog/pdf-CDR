"""
test_step3_step4.py — Tests for similarity evaluation and full evaluation pipeline
"""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pathlib import Path
from evaluation.similarity   import SimilarityEvaluator
from evaluation.yara_explainer import YaraExplainer
from evaluate import (
    write_yara_csv, write_similarity_csv,
    plot_yara_histograms, plot_similarity_distributions,
    plot_duration_vs_complexity, main as eval_main,
)
from pipeline import PDFCDRPipeline

SAMPLES_DIR = Path(__file__).parent.parent / "samples"
OUTPUT_DIR  = Path(__file__).parent.parent / "outputs"
REPORTS_DIR = OUTPUT_DIR / "reports"
RULES_PATH  = "/mnt/user-data/uploads/yara_rules.txt"


def run_tests():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    all_ok = True

    print(f"\n{'='*60}")
    print("Steps 3 & 4 — Similarity Evaluation + Full Evaluation Harness")
    print(f"{'='*60}\n")

    # ── Test A: Similarity metrics on known pairs ────────────────────────────
    print("─── Test A: Visual similarity metrics ───\n")

    evaluator = SimilarityEvaluator()

    pairs = [
        ("full_threat.pdf",  "clean_full_threat.pdf",  "high threat → clean"),
        ("suspicious.pdf",   "clean_suspicious.pdf",   "suspicious → clean"),
        ("clean.pdf",        "clean_clean.pdf",         "benign → clean (baseline)"),
    ]

    sim_results = []
    for orig_name, cdr_name, label in pairs:
        orig = SAMPLES_DIR / orig_name
        cdr  = OUTPUT_DIR  / cdr_name
        if not orig.exists() or not cdr.exists():
            print(f"  SKIP {label} — files not found (run test_step2.py first)")
            continue

        result = evaluator.compare(str(orig), str(cdr))
        sim_results.append(result)

        icon = "✓" if result.error is None else "✗"
        if result.error:
            all_ok = False
        print(f"  {icon} {label}")
        print(f"     MSE:  {result.mse:.4f}")
        print(f"     PSNR: {result.psnr_display}")
        print(f"     SSIM: {result.ssim:.6f}  → '{result.similarity_label}'")
        print(f"     Size: {result.image_size[0]}×{result.image_size[1]}px @ {result.render_dpi}dpi")
        print(f"     Time: {result.duration_ms:.0f}ms")
        if result.error:
            print(f"     ERROR: {result.error}")
        print()

        # Verify SSIM is in valid range
        if result.error is None:
            assert 0.0 <= result.ssim <= 1.0, f"SSIM out of range: {result.ssim}"
            assert result.mse >= 0.0, f"MSE negative: {result.mse}"

    # ── Test B: Aggregate statistics ─────────────────────────────────────────
    print("─── Test B: Aggregate statistics (replicates Tables 9 & 10) ───\n")
    from evaluation.similarity import BatchSimilarityReport
    batch = BatchSimilarityReport(results=sim_results)
    summary = batch.summary()

    print(f"  {'Metric':<8} {'Mean':>10} {'Std':>10} {'Min':>10} {'Max':>10} {'P50':>10}")
    print(f"  {'-'*8} {'-'*10} {'-'*10} {'-'*10} {'-'*10} {'-'*10}")
    for metric in ["MSE", "PSNR", "SSIM"]:
        s = summary[metric]
        if s["mean"] is None:
            continue
        mean_s = f"{s['mean']:.4f}"
        std_s  = f"{s['std']:.4f}"
        min_s  = f"{s['min']:.4f}" if s['min'] is not None else "N/A"
        max_s  = str(s['max']) if s['max'] == "inf" else f"{float(s['max']):.4f}"
        p50_s  = f"{s['p50']:.4f}" if s['p50'] is not None else "N/A"
        print(f"  {metric:<8} {mean_s:>10} {std_s:>10} {min_s:>10} {max_s:>10} {p50_s:>10}")
    print()

    # Save similarity JSON
    sim_json = REPORTS_DIR / "similarity_summary.json"
    sim_json.write_text(json.dumps(batch.to_dict(), indent=2))
    print(f"  Similarity report → {sim_json}")

    # ── Test C: YARA explainability document ──────────────────────────────────
    print("\n─── Test C: YARA rule explainability document ───\n")

    explainer = YaraExplainer.from_file(RULES_PATH)
    explainer.print_summary()

    report = explainer.generate_report()
    expl_path = REPORTS_DIR / "yara_explainability.json"
    expl_path.write_text(json.dumps(report, indent=2))
    print(f"\n  Full explainability report → {expl_path}")

    # Verify all rules have disarm mapping
    for rule_exp in report["rules"]:
        if rule_exp["category"] != "UNKNOWN":
            assert len(rule_exp["disarm_steps"]) > 0 or \
                   rule_exp["category"] == "D_structural_anomaly", \
                f"Rule {rule_exp['rule_name']} has no disarm steps!"
    print("  ✓ All categorised rules have disarm step mappings")

    # ── Test D: CSV reports ───────────────────────────────────────────────────
    print("\n─── Test D: CSV report generation ───\n")

    # Load pipeline results from Step 2
    step2_summary = OUTPUT_DIR / "step2_summary.json"
    if step2_summary.exists():
        from pipeline import PipelineResult
        import dataclasses

        raw = json.loads(step2_summary.read_text())

        # Reconstruct minimal PipelineResult objects for CSV writing
        class MinimalResult:
            def __init__(self, d):
                self.input_path = d.get("input_path", "")
                self.status = d.get("status", "")
                self.yara_rules_before = d.get("yara_rules_before", 0)
                self.yara_rules_after  = d.get("yara_rules_after", 0)
                self.yara_rules_removed = d.get("yara_rules_removed", 0)
                self.total_duration_ms = d.get("total_duration_ms", 0)
                self.validation = d.get("validation", {})
                self.disarm = d.get("disarm", {})

        pipeline_results = [MinimalResult(r) for r in raw]

        yara_csv = REPORTS_DIR / "yara_table.csv"
        write_yara_csv(pipeline_results, str(yara_csv))

        sim_csv = REPORTS_DIR / "similarity_table.csv"
        write_similarity_csv(batch, str(sim_csv))

        print(f"  ✓ YARA CSV: {yara_csv}")
        print(f"  ✓ Similarity CSV: {sim_csv}")

        # Verify CSV files exist and have content
        assert yara_csv.stat().st_size > 0, "YARA CSV is empty!"
        assert sim_csv.stat().st_size > 0, "Similarity CSV is empty!"

    # ── Test E: Plot generation ────────────────────────────────────────────────
    print("\n─── Test E: Plot generation ───\n")

    plot_dir = REPORTS_DIR / "plots"
    plot_dir.mkdir(exist_ok=True)

    if sim_results:
        from evaluation.similarity import BatchSimilarityReport as BSR
        br = BSR(results=sim_results)
        plot_similarity_distributions(br, str(plot_dir))
        print("  ✓ Similarity distribution plots generated")

    if step2_summary.exists():
        plot_yara_histograms(pipeline_results, str(plot_dir))
        plot_duration_vs_complexity(pipeline_results, str(plot_dir))
        print("  ✓ YARA histogram plots generated")
        print("  ✓ Duration complexity plots generated")

    # ── Test F: CLI single-file mode ──────────────────────────────────────────
    print("\n─── Test F: CLI single-file mode ───\n")

    threat_pdf = SAMPLES_DIR / "full_threat.pdf"
    cli_output = OUTPUT_DIR  / "cli_test_clean.pdf"
    cli_report = REPORTS_DIR / "cli_test_report.json"

    if threat_pdf.exists():
        ret = eval_main([
            "--input",      str(threat_pdf),
            "--output",     str(cli_output),
            "--report-dir", str(REPORTS_DIR),
            "--rules",      RULES_PATH,
        ])
        icon = "✓" if ret == 0 else "✗"
        print(f"  {icon} CLI single-file exit code: {ret}")
        if ret != 0:
            all_ok = False

        # Verify report contains similarity
        if cli_report.exists():
            rpt = json.loads(cli_report.read_text())
            has_sim = "similarity" in rpt
            print(f"  {'✓' if has_sim else '✗'} Report contains similarity metrics: {has_sim}")
            if not has_sim:
                all_ok = False

    # ── Summary ───────────────────────────────────────────────────────────────
    print(f"\n{'='*60}")
    print(f"  Output files in {REPORTS_DIR}:")
    for f in sorted(REPORTS_DIR.rglob("*")):
        if f.is_file():
            print(f"    {f.relative_to(REPORTS_DIR)}  ({f.stat().st_size:,} bytes)")
    print(f"\nSteps 3 & 4 tests: {'ALL PASSED ✓' if all_ok else 'SOME FAILED ✗'}")
    return all_ok


if __name__ == "__main__":
    ok = run_tests()
    sys.exit(0 if ok else 1)
