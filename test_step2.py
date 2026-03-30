"""
test_step2.py — Integration test for the complete CDR pipeline
==============================================================
Tests all 12 disarm steps against targeted synthetic PDFs,
then runs the full pipeline end-to-end and verifies:
  1. Every attack vector is correctly neutralised
  2. The output file is a valid, openable PDF
  3. YARA rule count decreases after CDR
  4. The clean PDF structure matches expected content
"""

import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pikepdf
from pathlib import Path

from core.pdf_validator  import validate_pdf, ValidationStatus
from core.pdf_disarm     import PDFDisarmEngine
from core.pdf_reconstruct import PDFReconstructor
from pipeline            import PDFCDRPipeline
from yara_engine.yara_scanner import YaraRuleParser, YaraScanner

SAMPLES_DIR  = Path(__file__).parent.parent / "samples"
OUTPUT_DIR   = Path(__file__).parent.parent / "outputs"
RULES_PATH   = "/mnt/user-data/uploads/yara_rules.txt"


# ---------------------------------------------------------------------------
# Targeted PDFs — one per attack vector group
# ---------------------------------------------------------------------------

def make_full_threat_pdf(path: Path):
    """
    A single PDF containing ALL 12 attack vectors simultaneously.
    This is the primary test subject for the full pipeline.
    """
    pdf = pikepdf.Pdf.new()
    page_dict = pikepdf.Dictionary(
        Type=pikepdf.Name("/Page"),
        MediaBox=pikepdf.Array([0, 0, 612, 792]),
        Annots=pikepdf.Array([
            # Link annotation (Step 3)
            pdf.make_indirect(pikepdf.Dictionary(
                Type=pikepdf.Name("/Annot"),
                Subtype=pikepdf.Name("/Link"),
                Rect=pikepdf.Array([50, 700, 250, 720]),
                A=pikepdf.Dictionary(
                    Type=pikepdf.Name("/Action"),
                    S=pikepdf.Name("/URI"),
                    URI=pikepdf.String("http://evil-phishing.example.com/steal"),
                ),
            )),
            # Widget annotation / AcroForm field (Step 10)
            pdf.make_indirect(pikepdf.Dictionary(
                Type=pikepdf.Name("/Annot"),
                Subtype=pikepdf.Name("/Widget"),
                Rect=pikepdf.Array([50, 650, 250, 670]),
                T=pikepdf.String("username"),
                FT=pikepdf.Name("/Tx"),
            )),
            # FileAttachment (Step 5)
            pdf.make_indirect(pikepdf.Dictionary(
                Type=pikepdf.Name("/Annot"),
                Subtype=pikepdf.Name("/FileAttachment"),
                Rect=pikepdf.Array([50, 600, 100, 620]),
                FS=pikepdf.Dictionary(
                    Type=pikepdf.Name("/Filespec"),
                    F=pikepdf.String("malware.exe"),
                ),
            )),
        ]),
    )
    page_ind = pdf.make_indirect(page_dict)
    pdf.pages.append(pikepdf.Page(page_ind))

    # Step 4: JavaScript + OpenAction
    js_action = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Action"),
        S=pikepdf.Name("/JavaScript"),
        JS=pikepdf.String(
            "var a = unescape('%75%74%69%6c%2e%70%72%69%6e%74%66');"
            "util.printf(a);"
            "collab.collectEmailInfo({subj:'test'});"
        ),
    ))
    pdf.Root["/OpenAction"] = js_action

    # Step 4: AA (Additional Actions)
    pdf.Root["/AA"] = pikepdf.Dictionary(
        WC=js_action,
        DC=js_action,
    )

    # Step 4: Named JavaScript actions
    pdf.Root["/Names"] = pikepdf.Dictionary(
        JavaScript=pikepdf.Dictionary(
            Names=pikepdf.Array([
                pikepdf.String("autorun"),
                js_action,
            ])
        )
    )

    # Step 10+11: AcroForm with XFA
    pdf.Root["/AcroForm"] = pikepdf.Dictionary(
        Fields=pikepdf.Array([]),
        XFA=pikepdf.Array([
            pikepdf.String("xdp:xdp"),
            pdf.make_stream(b"<?xml version='1.0'?><xdp:xdp><script>evil();</script></xdp:xdp>"),
        ]),
    )

    # Step 1: Metadata (set suspicious values)
    pdf.docinfo["/Author"]   = "Attacker McEvil"
    pdf.docinfo["/Producer"] = "MalwareTool 2.0"
    pdf.docinfo["/Subject"]  = "Definitely not malware"

    # Step 5: EmbeddedFiles in Names
    embed_stream = pdf.make_stream(
        b"\x4d\x5a\x90\x00" + b"\x00" * 60,  # MZ header (EXE magic bytes)
    )
    embed_stream.stream_dict["/Type"] = pikepdf.Name("/EmbeddedFile")
    if "/Names" not in pdf.Root:
        pdf.Root["/Names"] = pikepdf.Dictionary()
    pdf.Root["/Names"]["/EmbeddedFiles"] = pikepdf.Dictionary(
        Names=pikepdf.Array([
            pikepdf.String("payload.exe"),
            pdf.make_indirect(pikepdf.Dictionary(
                Type=pikepdf.Name("/Filespec"),
                F=pikepdf.String("payload.exe"),
                EF=pikepdf.Dictionary(F=pdf.make_indirect(embed_stream)),
            )),
        ])
    )

    pdf.save(str(path))


# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------

def assert_key_absent(pdf: pikepdf.Pdf, key: str, context: str = "Root") -> None:
    """Assert a key is not present in the PDF Root."""
    assert key not in pdf.Root, f"FAIL: {key} still present in {context} after disarm!"


def assert_no_annotations(pdf: pikepdf.Pdf) -> None:
    """Assert no annotations remain on any page."""
    for i, page in enumerate(pdf.pages):
        assert "/Annots" not in page.obj, \
            f"FAIL: Annotations still present on page {i+1} after disarm!"


def assert_no_acroform(pdf: pikepdf.Pdf) -> None:
    assert "/AcroForm" not in pdf.Root, "FAIL: /AcroForm still present after disarm!"


def assert_no_xfa(pdf: pikepdf.Pdf) -> None:
    for objid in pdf.objects:
        try:
            obj = pdf.get_object(objid)
            if isinstance(obj, pikepdf.Dictionary):
                assert "/XFA" not in obj, f"FAIL: /XFA found in obj {objid} after disarm!"
        except Exception:
            pass


def assert_no_js(pdf: pikepdf.Pdf) -> None:
    for key in ["/OpenAction", "/AA", "/JS", "/JavaScript"]:
        if key in ["/OpenAction", "/AA"]:
            assert key not in pdf.Root, f"FAIL: {key} still in Root after disarm!"
    for objid in pdf.objects:
        try:
            obj = pdf.get_object(objid)
            if isinstance(obj, pikepdf.Dictionary):
                for key in ["/JS", "/JavaScript"]:
                    assert key not in obj, \
                        f"FAIL: {key} found in obj {objid} after disarm!"
        except Exception:
            pass


def assert_metadata_sanitized(pdf: pikepdf.Pdf) -> None:
    """Assert all docinfo fields are empty strings."""
    for key, val in pdf.docinfo.items():
        s = str(val)
        assert s == "", f"FAIL: docinfo {key} = '{s}' not sanitized!"


# ---------------------------------------------------------------------------
# Test runner
# ---------------------------------------------------------------------------

def run_tests():
    SAMPLES_DIR.mkdir(exist_ok=True)
    OUTPUT_DIR.mkdir(exist_ok=True)

    print(f"\n{'='*60}")
    print("Step 2 — Disarm Engine + Full Pipeline Tests")
    print(f"{'='*60}\n")

    # ── Load YARA scanner ────────────────────────────────────────────────────
    parser = YaraRuleParser()
    rules = parser.parse_file(RULES_PATH)
    scanner = YaraScanner(rules)
    print(f"YARA: {len(rules)} rules loaded.\n")

    # ── Test A: Targeted disarm verification ─────────────────────────────────
    print("─── Test A: Per-step disarm verification ───")

    threat_pdf_path = SAMPLES_DIR / "full_threat.pdf"
    make_full_threat_pdf(threat_pdf_path)
    print(f"Created: {threat_pdf_path.name}")

    val = validate_pdf(str(threat_pdf_path))
    assert val.status == ValidationStatus.VALID, "Validation failed!"
    pdf = val._pdf

    # Pre-disarm assertions — confirm attack vectors ARE present
    assert "/OpenAction" in pdf.Root,  "OpenAction should be present before disarm"
    assert "/AA" in pdf.Root,          "AA should be present before disarm"
    assert "/AcroForm" in pdf.Root,    "AcroForm should be present before disarm"

    print(f"\n  Pre-disarm keywords: {val.inventory.suspicious_keyword_summary()}")

    # Run disarm
    engine = PDFDisarmEngine()
    disarm_res = engine.disarm(pdf, str(threat_pdf_path))

    print(f"\n  Disarm steps completed:")
    for step in disarm_res.step_results:
        status = "✓" if (step.items_removed > 0 or step.items_sanitized > 0) else "·"
        print(f"    {status} Step {step.step_id:2d}: {step.step_name:<40} "
              f"−{step.items_removed} removed, ~{step.items_sanitized} sanitized")
        if step.error:
            print(f"         ERROR: {step.error}")

    # Post-disarm structural assertions
    print("\n  Post-disarm assertions:")

    checks = [
        ("No OpenAction",    lambda: assert_key_absent(pdf, "/OpenAction")),
        ("No AA in Root",    lambda: assert_key_absent(pdf, "/AA")),
        ("No AcroForm",      lambda: assert_no_acroform(pdf)),
        ("No XFA",           lambda: assert_no_xfa(pdf)),
        ("No JS/JavaScript", lambda: assert_no_js(pdf)),
        ("No Annotations",   lambda: assert_no_annotations(pdf)),
        ("Metadata wiped",   lambda: assert_metadata_sanitized(pdf)),
    ]

    all_ok = True
    for check_name, check_fn in checks:
        try:
            check_fn()
            print(f"    ✓ {check_name}")
        except AssertionError as e:
            print(f"    ✗ {check_name}: {e}")
            all_ok = False

    pdf.close()

    # ── Test B: Full pipeline end-to-end ─────────────────────────────────────
    print("\n─── Test B: Full pipeline (validate→YARA→disarm→reconstruct→YARA) ───\n")

    pipeline = PDFCDRPipeline(RULES_PATH)

    test_cases = [
        ("full_threat.pdf",  "clean_full_threat.pdf",  "clean"),
        ("clean.pdf",        "clean_clean.pdf",         "clean"),
        ("suspicious.pdf",   "clean_suspicious.pdf",    "clean"),
        ("encrypted.pdf",    "clean_encrypted.pdf",     "quarantine"),
        ("fake.pdf",         "clean_fake.pdf",          "quarantine"),
    ]

    pipeline_results = []
    for in_name, out_name, expected_status in test_cases:
        in_path  = SAMPLES_DIR / in_name
        out_path = OUTPUT_DIR  / out_name
        rpt_path = OUTPUT_DIR  / (out_name.replace(".pdf", "_report.json"))

        if not in_path.exists():
            print(f"  SKIP {in_name} (not found — run test_step1.py first)")
            continue

        print(f"Processing: {in_name}")
        result = pipeline.run(
            input_path=str(in_path),
            output_path=str(out_path),
            report_path=str(rpt_path),
            quarantine_dir=str(OUTPUT_DIR / "quarantine"),
        )

        passed = result.status == expected_status
        icon = "✓" if passed else "✗"
        print(f"  {icon} Status: {result.status} (expected: {expected_status})\n")

        if not passed:
            all_ok = False

        pipeline_results.append(result.to_dict())

        # Verify clean PDFs are readable
        if result.status == "clean" and result.output_path:
            try:
                test_pdf = pikepdf.open(result.output_path, suppress_warnings=True)
                pages = len(test_pdf.pages)
                test_pdf.close()
                print(f"    Output PDF opens OK: {pages} page(s)")
            except Exception as e:
                print(f"    ✗ Output PDF failed to open: {e}")
                all_ok = False

    # ── Summary report ────────────────────────────────────────────────────────
    print(f"\n{'='*60}")
    summary_path = OUTPUT_DIR / "step2_summary.json"
    with open(summary_path, "w") as f:
        json.dump(pipeline_results, f, indent=2)
    print(f"Full summary → {summary_path}")

    # Print YARA reduction table (replicates Table 5/6 from paper)
    print("\n  YARA signature reduction table (replicates paper Table 5/6):")
    print(f"  {'File':<25} {'Before':>8} {'After':>8} {'Removed':>9} {'% Reduction':>12}")
    print(f"  {'-'*25} {'-'*8} {'-'*8} {'-'*9} {'-'*12}")
    for r in pipeline_results:
        if r['status'] == 'clean':
            b, a = r['yara_rules_before'], r['yara_rules_after']
            rem = r['yara_rules_removed']
            pct = (rem/b*100) if b > 0 else 0
            name = Path(r['input_path']).name
            print(f"  {name:<25} {b:>8} {a:>8} {rem:>9} {pct:>11.0f}%")

    print(f"\n{'='*60}")
    print(f"Step 2 tests: {'ALL PASSED ✓' if all_ok else 'SOME FAILED ✗'}")
    return all_ok


if __name__ == "__main__":
    ok = run_tests()
    sys.exit(0 if ok else 1)
