#!/usr/bin/env python3
"""
main.py — PdfCDR: PDF Content Disarm and Reconstruction
=========================================================
Single entrypoint for the entire project.

Usage modes
───────────
  1. Interactive menu  (no arguments)
       python main.py

  2. Single file CDR
       python main.py clean  evil.pdf  [--out clean.pdf]

  3. Batch folder CDR
       python main.py batch  ./malicious_dir/  [--out ./clean_dir/]

  4. Similarity check between two PDFs
       python main.py sim  original.pdf  cdr_output.pdf

  5. YARA scan only  (no disarm)
       python main.py scan  file.pdf

  6. YARA rule explainability document
       python main.py explain

  7. Run all test suites
       python main.py test  [--suite 1|2|3]

  8. Full evaluation on a folder  (CDR + similarity + plots + CSV)
       python main.py eval  ./malicious_dir/  [--out ./results/]

Paper: "Content Disarm and Reconstruction of PDF Files", IEEE ACCESS 2023
       Ran Dubin, Ariel University.

Project structure
─────────────────
  main.py                  ← you are here
  pipeline.py              ← 5-stage CDR orchestrator
  evaluate.py              ← batch harness + CLI helpers
  core/
    pdf_validator.py       ← Stage 1: structural validation
    pdf_disarm.py          ← Stage 3: 12 attack-vector disarm engine
    pdf_reconstruct.py     ← Stage 4: clean PDF reconstruction
  yara_engine/
    yara_scanner.py        ← Stage 2 & 5: pure-Python YARA engine
  evaluation/
    similarity.py          ← Stage 6: MSE / PSNR / SSIM metrics
    yara_explainer.py      ← Academic YARA provenance + taxonomy doc
  tests/
    test_step1.py          ← Validator + YARA scanner tests
    test_step2.py          ← Disarm engine + full pipeline tests
    test_step3_step4.py    ← Similarity + evaluation harness tests

YARA rules file
───────────────
  Pass with --rules  (default: /mnt/user-data/uploads/yara_rules.txt)
  The file is never embedded — it is loaded at runtime.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from textwrap import dedent
from typing import List, Optional

# ── Colour helpers (no external deps) ──────────────────────────────────────

_USE_COLOUR = sys.stdout.isatty()

def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOUR else text

def green(t):   return _c(t, "32")
def red(t):     return _c(t, "31")
def yellow(t):  return _c(t, "33")
def cyan(t):    return _c(t, "36")
def bold(t):    return _c(t, "1")
def dim(t):     return _c(t, "2")
def blue(t):    return _c(t, "34")
def magenta(t): return _c(t, "35")

def hr(char="─", width=62):
    return dim(char * width)

def ok(msg):   print(f"  {green('✓')} {msg}")
def fail(msg): print(f"  {red('✗')} {msg}")
def info(msg): print(f"  {cyan('ℹ')} {msg}")
def warn(msg): print(f"  {yellow('⚠')} {msg}")

# ── Default paths ───────────────────────────────────────────────────────────

DEFAULT_RULES   = "/mnt/user-data/uploads/yara_rules.txt"
PROJECT_ROOT    = Path(__file__).parent
DEFAULT_OUTDIR  = PROJECT_ROOT / "outputs"
DEFAULT_SAMPLES = PROJECT_ROOT / "samples"
DEFAULT_QDIR    = DEFAULT_OUTDIR / "quarantine"
DEFAULT_RDIR    = DEFAULT_OUTDIR / "reports"


# ═══════════════════════════════════════════════════════════════════════════
# Banner
# ═══════════════════════════════════════════════════════════════════════════

BANNER = f"""
{bold(cyan('╔══════════════════════════════════════════════════════════╗'))}
{bold(cyan('║'))}   {bold('PdfCDR')} — PDF Content Disarm and Reconstruction          {bold(cyan('║'))}
{bold(cyan('║'))}   {dim('IEEE ACCESS 2023 · Ran Dubin, Ariel University')}          {bold(cyan('║'))}
{bold(cyan('╚══════════════════════════════════════════════════════════╝'))}
"""


# ═══════════════════════════════════════════════════════════════════════════
# Command implementations
# ═══════════════════════════════════════════════════════════════════════════

def cmd_clean(args: argparse.Namespace) -> int:
    """
    Clean a single PDF — full 5-stage pipeline.
    Stages: validate → YARA pre → disarm → reconstruct → YARA post
    """
    _check_rules(args.rules)

    in_path  = Path(args.input)
    out_path = Path(args.out) if args.out else \
               in_path.parent / f"{in_path.stem}_clean.pdf"
    rpt_path = Path(args.report) if getattr(args, "report", None) else \
               DEFAULT_RDIR / f"{in_path.stem}_report.json"

    print(BANNER)
    print(bold("  MODE: Single-file CDR"))
    print(hr())
    print(f"  Input:   {in_path}")
    print(f"  Output:  {out_path}")
    print(f"  Report:  {rpt_path}")
    print(f"  YARA:    {args.rules}")
    print(hr())
    print()

    if not in_path.exists():
        fail(f"Input file not found: {in_path}")
        return 1

    sys.path.insert(0, str(PROJECT_ROOT))
    from pipeline import PDFCDRPipeline

    pipeline = PDFCDRPipeline(args.rules)
    result = pipeline.run(
        input_path  = str(in_path),
        output_path = str(out_path),
        report_path = str(rpt_path),
        quarantine_dir = str(DEFAULT_QDIR),
    )

    # Similarity check if clean
    if result.status == "clean" and out_path.exists():
        print()
        info("Computing visual similarity (MSE / PSNR / SSIM)…")
        from evaluation.similarity import SimilarityEvaluator
        sim = SimilarityEvaluator().compare(str(in_path), str(out_path))
        _print_similarity(sim)

        # Append similarity to JSON report
        if rpt_path.exists():
            data = json.loads(rpt_path.read_text())
            data["similarity"] = sim.to_dict()
            rpt_path.write_text(json.dumps(data, indent=2))

    _print_result_banner(result)
    return 0 if result.status in ("clean", "quarantine") else 1


def cmd_batch(args: argparse.Namespace) -> int:
    """
    Clean all PDFs in a folder — batch pipeline.
    Produces per-file reports, CSV tables, and optional plots.
    """
    _check_rules(args.rules)

    in_dir  = Path(args.input_dir)
    out_dir = Path(args.out) if args.out else DEFAULT_OUTDIR / "batch_output"
    rpt_dir = DEFAULT_RDIR / "batch"

    print(BANNER)
    print(bold("  MODE: Batch CDR"))
    print(hr())

    if not in_dir.exists():
        fail(f"Input directory not found: {in_dir}")
        return 1

    pdfs = sorted(in_dir.glob("*.pdf"))
    if not pdfs:
        warn(f"No .pdf files found in {in_dir}")
        return 1

    print(f"  Input:   {in_dir}  ({len(pdfs)} PDF files)")
    print(f"  Output:  {out_dir}")
    print(f"  Reports: {rpt_dir}")
    print(hr())
    print()

    sys.path.insert(0, str(PROJECT_ROOT))
    from evaluate import (
        run_batch, write_yara_csv, write_similarity_csv,
        plot_yara_histograms, plot_similarity_distributions,
        plot_duration_vs_complexity,
    )

    pipeline_results, sim_report = run_batch(
        input_dir    = str(in_dir),
        output_dir   = str(out_dir),
        rules_path   = args.rules,
        report_dir   = str(rpt_dir),
        quarantine_dir = str(DEFAULT_QDIR),
        max_files    = getattr(args, "max_files", None),
        verbose      = True,
    )

    # Write CSVs
    rpt_dir.mkdir(parents=True, exist_ok=True)
    if pipeline_results:
        write_yara_csv(pipeline_results, str(rpt_dir / "yara_table.csv"))
    if sim_report.results:
        write_similarity_csv(sim_report,  str(rpt_dir / "similarity_table.csv"))

    # Plots
    if getattr(args, "plots", False):
        plot_dir = str(rpt_dir / "plots")
        Path(plot_dir).mkdir(exist_ok=True)
        plot_yara_histograms(pipeline_results, plot_dir)
        if sim_report.results:
            plot_similarity_distributions(sim_report, plot_dir)
        plot_duration_vs_complexity(pipeline_results, plot_dir)
        ok("Evaluation plots saved.")

    return 0


def cmd_sim(args: argparse.Namespace) -> int:
    """
    Compare two PDFs visually — compute MSE / PSNR / SSIM.
    """
    sys.path.insert(0, str(PROJECT_ROOT))
    from evaluation.similarity import SimilarityEvaluator

    orig = Path(args.original)
    cdr  = Path(args.cdr)

    print(BANNER)
    print(bold("  MODE: Visual Similarity Comparison"))
    print(hr())
    print(f"  Original: {orig}")
    print(f"  CDR out:  {cdr}")
    print(hr())
    print()

    for p in (orig, cdr):
        if not p.exists():
            fail(f"File not found: {p}")
            return 1

    info("Rendering first pages and computing metrics…")
    sim = SimilarityEvaluator().compare(str(orig), str(cdr))
    _print_similarity(sim)

    if getattr(args, "save", None):
        out = Path(args.save)
        out.write_text(json.dumps(sim.to_dict(), indent=2))
        ok(f"Saved to {out}")

    return 0 if sim.error is None else 1


def cmd_scan(args: argparse.Namespace) -> int:
    """
    YARA-only scan — no disarm. Shows which rules fire and why.
    """
    _check_rules(args.rules)
    sys.path.insert(0, str(PROJECT_ROOT))
    from yara_engine.yara_scanner import YaraRuleParser, YaraScanner, CATEGORY_DESCRIPTIONS

    pdf_path = Path(args.input)
    if not pdf_path.exists():
        fail(f"File not found: {pdf_path}")
        return 1

    print(BANNER)
    print(bold("  MODE: YARA Scan (no disarm)"))
    print(hr())
    print(f"  File:  {pdf_path}  ({pdf_path.stat().st_size:,} bytes)")
    print(f"  Rules: {args.rules}")
    print(hr())
    print()

    info("Loading YARA rules…")
    rules = YaraRuleParser().parse_file(args.rules)
    scanner = YaraScanner(rules)
    info(f"{len(rules)} rules loaded.")
    print()

    info("Scanning…")
    data = pdf_path.read_bytes()
    result = scanner.scan_bytes(data, str(pdf_path))

    print()
    if result.match_count == 0:
        ok("No YARA rules matched.")
        return 0

    print(bold(f"  {result.match_count} rule(s) matched in {result.scan_duration_ms:.0f}ms"))
    print()

    by_cat = result.by_category()
    for cat in sorted(by_cat.keys()):
        matches = by_cat[cat]
        desc = CATEGORY_DESCRIPTIONS.get(cat, cat)
        print(f"  {bold(yellow(f'[{cat}]'))}  {dim(desc)}")
        for m in matches:
            cve = m.meta.get("ref", "")
            cve_str = f"  {dim(cve)}" if cve else ""
            strings_str = f"  matched: {', '.join(m.matched_strings[:3])}" \
                          if m.matched_strings else ""
            print(f"    {cyan('→')} {m.rule_name}{cve_str}{strings_str}")
        print()

    if getattr(args, "save", None):
        out = Path(args.save)
        out.write_text(json.dumps(result.to_dict(), indent=2))
        ok(f"Scan result saved to {out}")

    return 0


def cmd_explain(args: argparse.Namespace) -> int:
    """
    Generate YARA rule explainability document.
    Shows rule provenance, taxonomy, and disarm step mapping.
    """
    _check_rules(args.rules)
    sys.path.insert(0, str(PROJECT_ROOT))
    from evaluation.yara_explainer import YaraExplainer

    print(BANNER)
    print(bold("  MODE: YARA Rule Explainability"))
    print(hr())
    print(f"  Rules: {args.rules}")
    print(hr())
    print()

    explainer = YaraExplainer.from_file(args.rules)
    explainer.print_summary()

    # Save full JSON report
    out_path = Path(getattr(args, "out", None) or DEFAULT_RDIR / "yara_explainability.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    report = explainer.generate_report()
    out_path.write_text(json.dumps(report, indent=2))
    print()
    ok(f"Full explainability report saved → {out_path}")
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    """
    Run all (or a specific) test suite.
    Suite 1 = validator + YARA scanner
    Suite 2 = disarm engine + full pipeline
    Suite 3 = similarity + evaluation harness
    """
    sys.path.insert(0, str(PROJECT_ROOT))

    suite = getattr(args, "suite", None)
    suites = {
        "1": ("tests/test_step1.py", "Step 1 — Validator + YARA Scanner"),
        "2": ("tests/test_step2.py", "Step 2 — Disarm Engine + Pipeline"),
        "3": ("tests/test_step3_step4.py", "Steps 3 & 4 — Similarity + Evaluation"),
    }

    to_run = [suites[suite]] if suite and suite in suites else list(suites.values())

    print(BANNER)
    print(bold("  MODE: Test Suite"))
    print(hr())
    print()

    all_passed = True
    for script, label in to_run:
        print(bold(f"  Running: {label}"))
        print(hr("·"))
        t = time.perf_counter()
        ret = subprocess.call(
            [sys.executable, str(PROJECT_ROOT / script)],
            cwd=str(PROJECT_ROOT),
        )
        elapsed = time.perf_counter() - t
        print()
        if ret == 0:
            ok(f"{label}  ({elapsed:.1f}s)")
        else:
            fail(f"{label}  (exit code {ret})")
            all_passed = False
        print()

    print(hr())
    if all_passed:
        print(f"\n  {bold(green('ALL TEST SUITES PASSED ✓'))}\n")
    else:
        print(f"\n  {bold(red('SOME TESTS FAILED ✗'))}\n")
    return 0 if all_passed else 1


def cmd_eval(args: argparse.Namespace) -> int:
    """
    Full evaluation: CDR batch + similarity + plots + CSV tables.
    Replicates the paper's Section VII evaluation methodology.
    """
    _check_rules(args.rules)

    in_dir  = Path(args.input_dir)
    out_dir = Path(args.out) if args.out else DEFAULT_OUTDIR / "eval_output"
    rpt_dir = out_dir / "reports"

    print(BANNER)
    print(bold("  MODE: Full Evaluation (CDR + Similarity + Plots)"))
    print(hr())
    print(f"  Input dir:  {in_dir}")
    print(f"  Output dir: {out_dir}")
    print(f"  Reports:    {rpt_dir}")
    print(hr())
    print()

    if not in_dir.exists():
        fail(f"Input directory not found: {in_dir}")
        return 1

    # Delegate to evaluate.py's main() with --plots flag
    from evaluate import main as eval_main
    argv = [
        "--batch-dir",  str(in_dir),
        "--output-dir", str(out_dir),
        "--report-dir", str(rpt_dir),
        "--rules",      args.rules,
        "--plots",
    ]
    if getattr(args, "max_files", None):
        argv += ["--max-files", str(args.max_files)]

    return eval_main(argv)


def cmd_info(args: argparse.Namespace) -> int:
    """
    Print project structure, module summary, and quick-start guide.
    """
    sys.path.insert(0, str(PROJECT_ROOT))

    print(BANNER)
    print(bold("  Project Structure"))
    print(hr())

    structure = [
        ("main.py",                        "← You are here — primary entrypoint"),
        ("pipeline.py",                    "← 5-stage CDR orchestrator"),
        ("evaluate.py",                    "← Batch harness, CSV writers, plot generators"),
        ("core/pdf_validator.py",          "← Stage 1: structural validation + object inventory"),
        ("core/pdf_disarm.py",             "← Stage 3: 12 attack-vector disarm engine (Table 2)"),
        ("core/pdf_reconstruct.py",        "← Stage 4: clean PDF reconstruction + quarantine"),
        ("yara_engine/yara_scanner.py",    "← Stage 2&5: pure-Python YARA engine (187 rules)"),
        ("evaluation/similarity.py",       "← MSE / PSNR / SSIM metrics (Equations 1–4)"),
        ("evaluation/yara_explainer.py",   "← YARA provenance + taxonomy explainability"),
        ("tests/test_step1.py",            "← Validator + YARA scanner tests"),
        ("tests/test_step2.py",            "← Disarm + pipeline integration tests"),
        ("tests/test_step3_step4.py",      "← Similarity + evaluation harness tests"),
    ]

    for fname, desc in structure:
        exists = (PROJECT_ROOT / fname).exists()
        icon   = green("✓") if exists else red("✗")
        print(f"  {icon}  {fname:<42} {dim(desc)}")

    print()
    print(bold("  YARA Rules"))
    print(hr())
    rules_path = Path(args.rules)
    if rules_path.exists():
        try:
            from yara_engine.yara_scanner import YaraRuleParser, CATEGORY_DESCRIPTIONS
            from collections import Counter
            rules = YaraRuleParser().parse_file(str(rules_path))
            cat_counts = Counter(r.category for r in rules)
            ok(f"{len(rules)} rules loaded from {rules_path.name}")
            for cat, cnt in sorted(cat_counts.items()):
                desc = CATEGORY_DESCRIPTIONS.get(cat, cat)
                print(f"     {cyan(cat):<35} {cnt:>3} rules  {dim('→')} {dim(desc)}")
        except Exception as e:
            warn(f"Could not load rules: {e}")
    else:
        warn(f"Rules file not found: {rules_path}")
        info(f"Pass --rules <path> to specify your YARA rules file.")

    print()
    print(bold("  Quick-Start Commands"))
    print(hr())
    cmds = [
        ("Clean a single PDF",        "python main.py clean  evil.pdf  --out clean.pdf"),
        ("Batch clean a folder",      "python main.py batch  ./malicious/  --out ./cleaned/"),
        ("YARA scan only",            "python main.py scan   file.pdf"),
        ("Compare two PDFs visually", "python main.py sim    orig.pdf  cdr.pdf"),
        ("YARA explainability doc",   "python main.py explain"),
        ("Run all tests",             "python main.py test"),
        ("Run test suite 1 only",     "python main.py test  --suite 1"),
        ("Full evaluation + plots",   "python main.py eval  ./malicious/  --out ./results/"),
        ("Show this help",            "python main.py info"),
    ]
    for desc, cmd in cmds:
        print(f"  {dim(desc)}")
        print(f"    {yellow(cmd)}")
        print()

    return 0


# ═══════════════════════════════════════════════════════════════════════════
# Interactive menu
# ═══════════════════════════════════════════════════════════════════════════

def interactive_menu(rules: str) -> int:
    """Full-screen interactive menu when main.py is run with no arguments."""

    while True:
        print(BANNER)
        print(bold("  Choose an action:"))
        print(hr())
        menu = [
            ("1", "clean",   "Clean a single PDF         (validate → YARA → disarm → reconstruct)"),
            ("2", "batch",   "Batch clean a folder       (all PDFs in a directory)"),
            ("3", "scan",    "YARA scan only             (no disarm, shows matched rules)"),
            ("4", "sim",     "Visual similarity check    (MSE / PSNR / SSIM)"),
            ("5", "explain", "YARA explainability doc    (provenance, taxonomy, disarm mapping)"),
            ("6", "test",    "Run test suites            (validate the whole pipeline)"),
            ("7", "eval",    "Full evaluation            (CDR + similarity + plots + CSV)"),
            ("8", "info",    "Project info               (structure, YARA stats, quick-start)"),
            ("q", "quit",    "Quit"),
        ]
        for num, _, desc in menu:
            color = red if num == "q" else cyan
            print(f"  {color(f'[{num}]')}  {desc}")

        print()
        choice = input(bold("  Enter choice: ")).strip().lower()
        print()

        if choice in ("q", "quit", "exit"):
            print(dim("  Goodbye.\n"))
            return 0

        matched = next((m for m in menu if m[0] == choice), None)
        if not matched:
            warn(f"Unknown choice '{choice}'. Try again.")
            print()
            continue

        action = matched[1]

        # ── Build a minimal Namespace for each action ──────────────────────

        if action == "clean":
            inp = _prompt("  Input PDF path", required=True)
            out = _prompt("  Output PDF path (leave blank for auto)", required=False)
            ns = argparse.Namespace(
                input=inp, out=out or None, rules=rules, report=None
            )
            cmd_clean(ns)

        elif action == "batch":
            inp = _prompt("  Input folder path", required=True)
            out = _prompt("  Output folder path (blank = outputs/batch_output)", required=False)
            do_plots = _prompt("  Generate plots? [y/N]", required=False).lower() == "y"
            ns = argparse.Namespace(
                input_dir=inp, out=out or None,
                rules=rules, plots=do_plots, max_files=None,
            )
            cmd_batch(ns)

        elif action == "scan":
            inp = _prompt("  PDF to scan", required=True)
            sav = _prompt("  Save result JSON (blank to skip)", required=False)
            ns = argparse.Namespace(input=inp, rules=rules, save=sav or None)
            cmd_scan(ns)

        elif action == "sim":
            orig = _prompt("  Original PDF path", required=True)
            cdr  = _prompt("  CDR output PDF path", required=True)
            sav  = _prompt("  Save result JSON (blank to skip)", required=False)
            ns = argparse.Namespace(original=orig, cdr=cdr, save=sav or None)
            cmd_sim(ns)

        elif action == "explain":
            out = _prompt(
                f"  Output JSON path (blank = {DEFAULT_RDIR/'yara_explainability.json'})",
                required=False,
            )
            ns = argparse.Namespace(rules=rules, out=out or None)
            cmd_explain(ns)

        elif action == "test":
            suite = _prompt("  Suite number [1/2/3] or blank for all", required=False)
            ns = argparse.Namespace(suite=suite or None)
            cmd_test(ns)

        elif action == "eval":
            inp = _prompt("  Input folder path", required=True)
            out = _prompt("  Output folder path (blank = outputs/eval_output)", required=False)
            mx  = _prompt("  Max files (blank = all)", required=False)
            ns = argparse.Namespace(
                input_dir=inp, out=out or None, rules=rules,
                max_files=int(mx) if mx else None,
            )
            cmd_eval(ns)

        elif action == "info":
            ns = argparse.Namespace(rules=rules)
            cmd_info(ns)

        print()
        input(dim("  Press Enter to return to menu…"))
        print()


# ═══════════════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════════════

def _check_rules(path: str) -> None:
    if not Path(path).exists():
        warn(f"YARA rules file not found: {path}")
        warn("Pass --rules <path> to specify the rules file.")
        sys.exit(1)


def _prompt(msg: str, required: bool = True, default: str = "") -> str:
    while True:
        val = input(f"{bold(msg)}: ").strip()
        if val:
            return val
        if not required:
            return default
        warn("This field is required.")


def _print_similarity(sim) -> None:
    ssim_color = green if sim.ssim >= 0.95 else (yellow if sim.ssim >= 0.80 else red)
    mse_color  = green if sim.mse  <= 1.0  else (yellow if sim.mse  <= 20.0 else red)
    psnr_str   = "inf (identical)" if sim.psnr == float("inf") else f"{sim.psnr:.2f} dB"

    print()
    print(bold("  Visual Similarity Results"))
    print(hr("·", 50))
    print(f"  MSE:  {mse_color(f'{sim.mse:.4f}')}  {dim('(0 = pixel-identical)')}")
    print(f"  PSNR: {cyan(psnr_str)}")
    print(f"  SSIM: {ssim_color(f'{sim.ssim:.6f}')}"
          f"  {dim(f'→ {sim.similarity_label}')}")
    print(f"  Size: {sim.image_size[0]}×{sim.image_size[1]}px "
          f"@ {sim.render_dpi} DPI  "
          f"{dim(f'({sim.duration_ms:.0f}ms)')}")
    if sim.error:
        fail(f"Render error: {sim.error}")
    print()


def _print_result_banner(result) -> None:
    print()
    print(hr())
    if result.status == "clean":
        print(bold(f"  {green('STATUS: CLEAN ✓')}"))
        print(f"  Output:  {result.output_path}")
    elif result.status == "quarantine":
        print(bold(f"  {yellow('STATUS: QUARANTINED ⚠')}"))
        print(f"  Reason:  {result.validation.get('status', 'see report')}")
        print(f"  Zip:     {result.quarantine_path}")
    else:
        print(bold(f"  {red('STATUS: ERROR ✗')}"))

    print(f"  YARA:   {result.yara_rules_before} → {result.yara_rules_after} "
          f"({result.yara_rules_removed} rules neutralised)")
    print(f"  Time:   {result.total_duration_ms:.0f}ms")
    print(hr())
    print()


# ═══════════════════════════════════════════════════════════════════════════
# Argument parser
# ═══════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="main.py",
        description="PdfCDR — PDF Content Disarm and Reconstruction",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=dedent("""
        Examples:
          python main.py                              # interactive menu
          python main.py clean  evil.pdf
          python main.py clean  evil.pdf  --out clean.pdf  --report report.json
          python main.py batch  ./malicious/  --out ./cleaned/  --plots
          python main.py scan   file.pdf
          python main.py sim    original.pdf  cdr_output.pdf
          python main.py explain
          python main.py test
          python main.py test  --suite 2
          python main.py eval  ./malicious/  --out ./results/
          python main.py info
        """),
    )
    p.add_argument("--rules", default=DEFAULT_RULES,
                   help=f"Path to YARA rules file (default: {DEFAULT_RULES})")

    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    # ── clean ──
    sp = sub.add_parser("clean", help="Clean a single PDF")
    sp.add_argument("input",       help="Input PDF path")
    sp.add_argument("--out",       help="Output clean PDF path")
    sp.add_argument("--report",    help="JSON report output path")

    # ── batch ──
    sp = sub.add_parser("batch", help="Batch clean all PDFs in a folder")
    sp.add_argument("input_dir",   help="Input folder")
    sp.add_argument("--out",       help="Output folder")
    sp.add_argument("--plots",     action="store_true", help="Generate matplotlib plots")
    sp.add_argument("--max-files", type=int, dest="max_files",
                    help="Limit to first N files")

    # ── scan ──
    sp = sub.add_parser("scan", help="YARA scan only (no disarm)")
    sp.add_argument("input",       help="PDF file to scan")
    sp.add_argument("--save",      help="Save scan result as JSON")

    # ── sim ──
    sp = sub.add_parser("sim", help="Visual similarity: MSE / PSNR / SSIM")
    sp.add_argument("original",    help="Original PDF path")
    sp.add_argument("cdr",         help="CDR output PDF path")
    sp.add_argument("--save",      help="Save similarity result as JSON")

    # ── explain ──
    sp = sub.add_parser("explain", help="Generate YARA rule explainability document")
    sp.add_argument("--out",       help="Output JSON path")

    # ── test ──
    sp = sub.add_parser("test", help="Run test suites")
    sp.add_argument("--suite",     choices=["1","2","3"],
                    help="1=validator+YARA  2=disarm+pipeline  3=similarity+eval")

    # ── eval ──
    sp = sub.add_parser("eval", help="Full evaluation: CDR + similarity + plots + CSVs")
    sp.add_argument("input_dir",   help="Input folder of PDFs")
    sp.add_argument("--out",       help="Output folder")
    sp.add_argument("--max-files", type=int, dest="max_files",
                    help="Limit to first N files")

    # ── info ──
    sub.add_parser("info", help="Project info, YARA stats, quick-start guide")

    return p


# ═══════════════════════════════════════════════════════════════════════════
# Entry point
# ═══════════════════════════════════════════════════════════════════════════

def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args   = parser.parse_args(argv)

    # Ensure project root is on the path for all subcommands
    sys.path.insert(0, str(PROJECT_ROOT))

    dispatch = {
        "clean":   cmd_clean,
        "batch":   cmd_batch,
        "scan":    cmd_scan,
        "sim":     cmd_sim,
        "explain": cmd_explain,
        "test":    cmd_test,
        "eval":    cmd_eval,
        "info":    cmd_info,
    }

    if args.command in dispatch:
        return dispatch[args.command](args)

    # No subcommand → interactive menu
    return interactive_menu(args.rules)


if __name__ == "__main__":
    sys.exit(main())
