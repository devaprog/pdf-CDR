"""
test_step1.py — Integration test for Step 1 (Validator + YARA scanner)
=======================================================================
Creates several synthetic PDF files:
  1. A clean, minimal benign PDF
  2. A PDF with /JavaScript and /OpenAction (suspicious keywords)
  3. A simulated malicious PDF with JS, embedded content, URI
  4. An encrypted PDF (should be quarantined)
  5. A non-PDF file (should be rejected)

Then validates each with PDFValidator and scans with YaraScanner,
printing a human-readable report.
"""

import sys
import os
import json

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pikepdf
from pathlib import Path

from core.pdf_validator import validate_pdf, ValidationStatus
from yara_engine.yara_scanner import YaraScanner, YaraRuleParser


SAMPLES_DIR = Path(__file__).parent.parent / "samples"
RULES_PATH  = "/mnt/user-data/uploads/yara_rules.txt"


# ---------------------------------------------------------------------------
# Sample PDF creators
# ---------------------------------------------------------------------------

def make_clean_pdf(path: Path):
    """Minimal benign PDF — one page with text."""
    pdf = pikepdf.Pdf.new()
    page_dict = pikepdf.Dictionary(
        Type=pikepdf.Name("/Page"),
        MediaBox=pikepdf.Array([0, 0, 612, 792]),
        Resources=pikepdf.Dictionary(
            Font=pikepdf.Dictionary(
                F1=pikepdf.Dictionary(
                    Type=pikepdf.Name("/Font"),
                    Subtype=pikepdf.Name("/Type1"),
                    BaseFont=pikepdf.Name("/Helvetica"),
                )
            )
        ),
        Contents=pdf.make_stream(b"BT /F1 12 Tf 100 700 Td (Hello, clean world!) Tj ET"),
    )
    pdf.pages.append(pikepdf.Page(pdf.make_indirect(page_dict)))
    pdf.save(str(path))


def make_suspicious_pdf(path: Path):
    """PDF with JavaScript and OpenAction — suspicious but not necessarily malicious."""
    pdf = pikepdf.Pdf.new()
    page_dict = pikepdf.Dictionary(
        Type=pikepdf.Name("/Page"),
        MediaBox=pikepdf.Array([0, 0, 612, 792]),
    )
    pdf.pages.append(pikepdf.Page(pdf.make_indirect(page_dict)))

    # Add JavaScript action to catalog
    js_action = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Action"),
        S=pikepdf.Name("/JavaScript"),
        JS=pikepdf.String("app.alert('Hello from JS!');"),
    ))
    pdf.Root["/OpenAction"] = js_action
    pdf.Root["/AA"] = pikepdf.Dictionary(
        WC=js_action,
    )
    pdf.save(str(path))


def make_malicious_like_pdf(path: Path):
    """
    PDF simulating common attack patterns:
    - JavaScript with obfuscation-like string
    - URI link (phishing vector)
    - AcroForm
    - Embedded file reference
    This file is NOT actually malicious but contains all suspicious keywords.
    """
    pdf = pikepdf.Pdf.new()
    page_dict = pikepdf.Dictionary(
        Type=pikepdf.Name("/Page"),
        MediaBox=pikepdf.Array([0, 0, 612, 792]),
        Annots=pikepdf.Array([
            pdf.make_indirect(pikepdf.Dictionary(
                Type=pikepdf.Name("/Annot"),
                Subtype=pikepdf.Name("/Link"),
                Rect=pikepdf.Array([100, 600, 300, 620]),
                A=pikepdf.Dictionary(
                    Type=pikepdf.Name("/Action"),
                    S=pikepdf.Name("/URI"),
                    URI=pikepdf.String("http://evil.example.com/payload"),
                ),
            ))
        ]),
    )
    pdf.pages.append(pikepdf.Page(pdf.make_indirect(page_dict)))

    # JavaScript with CVE-like pattern
    js_action = pdf.make_indirect(pikepdf.Dictionary(
        Type=pikepdf.Name("/Action"),
        S=pikepdf.Name("/JavaScript"),
        JS=pikepdf.String(
            "var a = unescape('%75%74%69%6c%2e%70%72%69%6e%74%66'); "
            "util.printf('%s'.replace('%s', String.fromCharCode(65,66,67)));"
        ),
    ))
    pdf.Root["/OpenAction"] = js_action

    # AcroForm
    pdf.Root["/AcroForm"] = pikepdf.Dictionary(
        Fields=pikepdf.Array([]),
        XFA=pikepdf.String("<xfa:datasets/>"),
    )

    pdf.save(str(path))


def make_encrypted_pdf(path: Path):
    """Encrypted PDF — should be quarantined."""
    pdf = pikepdf.Pdf.new()
    page_dict = pikepdf.Dictionary(
        Type=pikepdf.Name("/Page"),
        MediaBox=pikepdf.Array([0, 0, 612, 792]),
    )
    pdf.pages.append(pikepdf.Page(pdf.make_indirect(page_dict)))
    pdf.save(
        str(path),
        encryption=pikepdf.Encryption(owner="secret123", user="", R=4),
    )


def make_fake_pdf(path: Path):
    """Not a PDF at all — just a text file with .pdf extension."""
    path.write_bytes(b"This is not a PDF file. No magic bytes here.")


# ---------------------------------------------------------------------------
# Test runner
# ---------------------------------------------------------------------------

def run_tests():
    SAMPLES_DIR.mkdir(exist_ok=True)

    test_files = {
        "clean.pdf":      (make_clean_pdf,          "VALID",     ValidationStatus.VALID),
        "suspicious.pdf": (make_suspicious_pdf,      "VALID",     ValidationStatus.VALID),
        "malicious_like.pdf": (make_malicious_like_pdf, "VALID",  ValidationStatus.VALID),
        "encrypted.pdf":  (make_encrypted_pdf,       "ENCRYPTED", ValidationStatus.ENCRYPTED),
        "fake.pdf":       (make_fake_pdf,             "MALFORMED", ValidationStatus.MALFORMED),
    }

    # Build YARA scanner
    print(f"\n{'='*60}")
    print("Loading YARA rules...")
    parser = YaraRuleParser()
    rules = parser.parse_file(RULES_PATH)
    scanner = YaraScanner(rules)
    print(f"Loaded {len(rules)} YARA rules.")

    # Count rules by category
    from collections import Counter
    cat_counts = Counter(r.category for r in rules)
    print("\nRules by category:")
    for cat, count in sorted(cat_counts.items()):
        from yara_engine.yara_scanner import CATEGORY_DESCRIPTIONS
        desc = CATEGORY_DESCRIPTIONS.get(cat, cat)
        print(f"  {cat:<30} {count:>3} rules  — {desc}")

    print(f"\n{'='*60}")
    print("Running Step 1 tests...\n")

    all_passed = True
    results_summary = []

    for fname, (creator, expected_status, expected_enum) in test_files.items():
        fpath = SAMPLES_DIR / fname
        creator(fpath)

        # Validate
        result = validate_pdf(str(fpath))

        # YARA scan
        data = fpath.read_bytes()
        scan = scanner.scan_bytes(data, str(fpath))

        passed = result.status == expected_enum
        if not passed:
            all_passed = False

        status_icon = "✓" if passed else "✗"

        print(f"{status_icon} {fname}")
        print(f"   Status:    {result.status.value}  (expected: {expected_status})")
        print(f"   PDF ver:   {result.pdf_version}")
        print(f"   Pages:     {result.inventory.page_count}")
        print(f"   Objects:   {result.inventory.total_objects}")
        print(f"   Encrypted: {result.is_encrypted}")

        kw = result.inventory.suspicious_keyword_summary()
        if kw:
            print(f"   Keywords:  {kw}")

        if result.inventory.structure_anomalies:
            print(f"   Anomalies: {result.inventory.structure_anomalies}")

        print(f"   YARA hits: {scan.match_count} rules matched")
        if scan.match_count > 0:
            by_cat = scan.by_category()
            for cat, matches in by_cat.items():
                from yara_engine.yara_scanner import CATEGORY_DESCRIPTIONS
                names = [m.rule_name for m in matches]
                print(f"     [{cat}] {names}")

        print(f"   Time:      {result.validation_duration_ms:.1f}ms validate + "
              f"{scan.scan_duration_ms:.1f}ms scan")
        print()

        results_summary.append(result.to_dict())

        # Close pikepdf handle
        if result._pdf:
            result._pdf.close()

    # Save report
    report_path = SAMPLES_DIR / "step1_report.json"
    with open(report_path, "w") as f:
        json.dump(results_summary, f, indent=2)
    print(f"Report saved → {report_path}")

    print(f"\n{'='*60}")
    print(f"Step 1 tests: {'ALL PASSED ✓' if all_passed else 'SOME FAILED ✗'}")
    return all_passed


if __name__ == "__main__":
    ok = run_tests()
    sys.exit(0 if ok else 1)
