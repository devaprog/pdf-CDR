"""
pdf_validator.py — Step 1: PDF structural parser and validator
==============================================================
Implements the "File Detector" stage from PdfCDR (Fig. 2 / Fig. 3).

Responsibilities:
  1. Verify the file is actually a PDF (magic bytes + header).
  2. Open with pikepdf and extract a structural inventory:
       - PDF version, object count, page count
       - All suspicious keyword objects (JS, OpenAction, AA, Launch,
         EmbeddedFile, XFA, AcroForm, RichMedia, URI, Encrypt, ObjStm)
       - Presence of multiple xref sections (incremental updates)
       - Encryption flag
  3. Classify the file as:
       VALID        → proceed to disarm pipeline
       ENCRYPTED    → quarantine (cannot disarm unknown password)
       MALFORMED    → quarantine (structure too broken to parse safely)
  4. Return a structured ValidationResult dataclass used by every
     downstream module.

Paper reference: Section IV (PdfCDR Architecture), Table 1 (keyword list),
and Appendix A–J (attack vector descriptions).
"""

from __future__ import annotations

import io
import os
import re
import hashlib
import struct
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import pikepdf


# ---------------------------------------------------------------------------
# Constants — Table 1 from the paper
# ---------------------------------------------------------------------------

# Keywords that indicate potentially dangerous capabilities.
# Mapped to (description, attack_vector_id) where attack_vector_id
# matches the numbering in Table 2 of the paper.
SUSPICIOUS_KEYWORDS: Dict[str, Tuple[str, int]] = {
    "/JS":            ("JavaScript execution",              4),
    "/JavaScript":    ("JavaScript execution",              4),
    "/OpenAction":    ("Auto-execute on open",              4),
    "/AA":            ("Additional auto-action",            4),
    "/Launch":        ("Launch external application",       9),
    "/EmbeddedFile":  ("Embedded file object",              5),
    "/RichMedia":     ("Embedded Flash/media",              7),
    "/XFA":           ("XML Forms Architecture form",      11),
    "/AcroForm":      ("Interactive AcroForm",             10),
    "/URI":           ("Hyperlink / URI",                   3),
    "/Encrypt":       ("Document encryption",               6),
    "/ObjStm":        ("Object stream (obfuscation risk)",  4),
    "/JBIG2Decode":   ("JBIG2 compression (CVE-2009-0658)", 5),
    "/FlateDecode":   ("FlateDecode stream",                4),  # not malicious alone
    "/RD":            ("Crypt filter reference",            6),
    "/CF":            ("Crypt filter dictionary",           6),
    "/StmF":          ("Stream crypt filter",               6),
}

# Structural anomaly patterns found in raw bytes
ANOMALY_PATTERNS: List[Tuple[str, str]] = [
    # (pattern_name, regex_pattern)
    ("multiple_eof",        rb"%%EOF.*%%EOF"),
    ("multiple_headers",    rb"%PDF-\d\.\d.*%PDF-\d\.\d"),
    ("header_not_at_start", None),       # handled in code
    ("invalid_xref",        rb"xref\s+\d+\s+0\s*\n"),  # xref with 0 objects
    ("binary_in_header",    None),       # handled in code
]


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

class ValidationStatus(Enum):
    VALID     = "VALID"      # Safe to proceed with disarm
    ENCRYPTED = "ENCRYPTED"  # File is encrypted — quarantine
    MALFORMED = "MALFORMED"  # Structure broken — quarantine


@dataclass
class ObjectInventory:
    """
    Counts and locations of every suspicious PDF keyword found in the file.
    Mirrors the PDFiD output format used in the paper (Table 4).
    """
    total_objects: int = 0
    total_streams: int = 0
    page_count: int = 0

    # Suspicious keyword counts (keyword → object count)
    keyword_counts: Dict[str, int] = field(default_factory=dict)

    # Object IDs carrying each keyword  (keyword → list of obj_ids)
    keyword_obj_ids: Dict[str, List[int]] = field(default_factory=dict)

    # Raw file stats
    raw_size_bytes: int = 0
    has_multiple_xref: bool = False  # incremental update sections
    xref_section_count: int = 1
    structure_anomalies: List[str] = field(default_factory=list)

    def has_keyword(self, kw: str) -> bool:
        return self.keyword_counts.get(kw, 0) > 0

    def suspicious_keyword_summary(self) -> Dict[str, int]:
        """Return only keywords with count > 0."""
        return {k: v for k, v in self.keyword_counts.items() if v > 0}


@dataclass
class ValidationResult:
    """
    Complete result of the validation phase.
    Passed to every downstream CDR stage.
    """
    # File identity
    file_path: str
    file_name: str
    md5: str
    sha256: str
    file_size: int

    # Structural classification
    status: ValidationStatus
    pdf_version: str          # e.g. "1.6"
    is_encrypted: bool

    # Inventory
    inventory: ObjectInventory

    # Timing
    validation_duration_ms: float

    # Human-readable notes
    notes: List[str] = field(default_factory=list)

    # Raw pikepdf pdf object — kept open for downstream stages.
    # None if MALFORMED or ENCRYPTED.
    _pdf: Optional[pikepdf.Pdf] = field(default=None, repr=False)

    def is_processable(self) -> bool:
        return self.status == ValidationStatus.VALID

    def to_dict(self) -> dict:
        """Serialisable summary for JSON report."""
        return {
            "file_name":            self.file_name,
            "md5":                  self.md5,
            "sha256":               self.sha256,
            "file_size":            self.file_size,
            "status":               self.status.value,
            "pdf_version":          self.pdf_version,
            "is_encrypted":         self.is_encrypted,
            "page_count":           self.inventory.page_count,
            "total_objects":        self.inventory.total_objects,
            "total_streams":        self.inventory.total_streams,
            "suspicious_keywords":  self.inventory.suspicious_keyword_summary(),
            "structure_anomalies":  self.inventory.structure_anomalies,
            "has_multiple_xref":    self.inventory.has_multiple_xref,
            "xref_section_count":   self.inventory.xref_section_count,
            "validation_ms":        round(self.validation_duration_ms, 2),
            "notes":                self.notes,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _compute_hashes(data: bytes) -> Tuple[str, str]:
    return (
        hashlib.md5(data).hexdigest(),
        hashlib.sha256(data).hexdigest(),
    )


def _check_magic_bytes(data: bytes) -> bool:
    """PDF must start with %PDF- within first 1024 bytes (some wrappers prepend garbage)."""
    return b"%PDF-" in data[:1024]


def _extract_pdf_version(data: bytes) -> str:
    """Extract version string from header, e.g. '1.7'"""
    m = re.search(rb"%PDF-(\d+\.\d+)", data[:1024])
    if m:
        return m.group(1).decode("ascii", errors="replace")
    return "unknown"


def _count_xref_sections(data: bytes) -> int:
    """Count the number of 'xref' keywords — each = one incremental update section."""
    return len(re.findall(rb"\bxref\b", data))


def _detect_raw_anomalies(data: bytes, notes: List[str]) -> List[str]:
    """
    Scan raw bytes for structural anomalies.
    Returns list of anomaly names detected.
    """
    found = []

    # Multiple %%EOF markers indicate appended/incremental updates or corruption
    eof_count = len(re.findall(rb"%%EOF", data))
    if eof_count > 1:
        found.append(f"multiple_eof (count={eof_count})")
        notes.append(f"Found {eof_count} %%EOF markers — file has incremental updates or is appended.")

    # Header not at byte 0 (common evasion: prepend garbage to shift header)
    first_pdf = data.find(b"%PDF-")
    if first_pdf > 1024:
        found.append(f"header_offset_evasion (offset={first_pdf})")
        notes.append(f"%%PDF- header found at offset {first_pdf}, not at file start — possible evasion.")

    # Multiple %PDF- headers (concatenated PDFs or obfuscation)
    headers = re.findall(rb"%PDF-\d\.\d", data)
    if len(headers) > 1:
        found.append(f"multiple_pdf_headers (count={len(headers)})")
        notes.append(f"Found {len(headers)} PDF headers — possibly concatenated or obfuscated.")

    # Binary comment after header (normal for binary PDFs, but flag for awareness)
    if re.search(rb"%PDF-\d\.\d\r?\n[^\r\n]{4,}", data[:64]):
        # Check if it contains high bytes (indicates binary PDF — expected, not suspicious)
        header_area = data[8:16]
        if any(b > 127 for b in header_area):
            notes.append("Binary comment after header (normal for binary PDFs).")

    return found


def _inventory_objects(pdf: pikepdf.Pdf, notes: List[str]) -> ObjectInventory:
    """
    Walk all PDF objects and build the keyword inventory.
    This mirrors what PDFiD reports (Table 4 of the paper).
    """
    inv = ObjectInventory()

    # Initialise all keyword counters to 0
    for kw in SUSPICIOUS_KEYWORDS:
        inv.keyword_counts[kw] = 0
        inv.keyword_obj_ids[kw] = []

    total_obj = 0
    total_streams = 0

    for objid in pdf.objects:
        total_obj += 1
        try:
            obj = pdf.get_object(objid)
        except Exception:
            continue

        # Count streams
        if isinstance(obj, pikepdf.Stream):
            total_streams += 1

        # Recursively search for suspicious keywords in dictionaries
        _scan_object_for_keywords(obj, objid, inv)

    inv.total_objects = total_obj
    inv.total_streams = total_streams

    # Page count
    try:
        inv.page_count = len(pdf.pages)
    except Exception:
        inv.page_count = 0
        notes.append("Could not determine page count.")

    return inv


def _scan_object_for_keywords(
    obj: object,
    objid,
    inv: ObjectInventory,
    depth: int = 0,
) -> None:
    """
    Recursively scan a PDF object (dictionary, array, stream) for
    suspicious keyword keys or values.
    Depth-limited to prevent infinite loops on circular references.
    """
    if depth > 10:
        return

    if isinstance(obj, pikepdf.Dictionary):
        for key in obj.keys():
            key_str = str(key)
            if key_str in inv.keyword_counts:
                inv.keyword_counts[key_str] += 1
                obj_id_str = str(objid)
                if obj_id_str not in inv.keyword_obj_ids[key_str]:
                    inv.keyword_obj_ids[key_str].append(obj_id_str)

            # Recurse into value
            try:
                val = obj[key]
                _scan_object_for_keywords(val, objid, inv, depth + 1)
            except Exception:
                pass

    elif isinstance(obj, pikepdf.Array):
        for item in obj:
            _scan_object_for_keywords(item, objid, inv, depth + 1)

    elif isinstance(obj, pikepdf.Stream):
        # Check the stream dictionary for keywords
        _scan_object_for_keywords(obj.stream_dict, objid, inv, depth + 1)


# ---------------------------------------------------------------------------
# Main validator
# ---------------------------------------------------------------------------

class PDFValidator:
    """
    Validates a PDF file and returns a ValidationResult.

    Usage:
        validator = PDFValidator()
        result = validator.validate("/path/to/file.pdf")
        if result.is_processable():
            # hand result._pdf to the disarm engine
            pass
        else:
            # quarantine
            pass
    """

    def validate(self, file_path: str) -> ValidationResult:
        t_start = time.perf_counter()
        path = Path(file_path)
        notes: List[str] = []

        # ── Read raw bytes ──────────────────────────────────────────────────
        try:
            data = path.read_bytes()
        except OSError as e:
            return self._error_result(file_path, str(e), t_start)

        md5, sha256 = _compute_hashes(data)
        file_size = len(data)

        # ── Magic byte check ────────────────────────────────────────────────
        if not _check_magic_bytes(data):
            return self._malformed_result(
                file_path, md5, sha256, file_size,
                "Not a PDF — %PDF- magic bytes not found.", t_start, notes
            )

        pdf_version = _extract_pdf_version(data)
        xref_count = _count_xref_sections(data)
        raw_anomalies = _detect_raw_anomalies(data, notes)

        # ── Open with pikepdf ───────────────────────────────────────────────
        pdf: Optional[pikepdf.Pdf] = None
        is_encrypted = False

        try:
            pdf = pikepdf.open(file_path, suppress_warnings=True)
        except pikepdf.PasswordError:
            is_encrypted = True
            notes.append("File is encrypted with an unknown password — cannot disarm.")
        except pikepdf.PdfError as e:
            # Try with recovery mode
            try:
                pdf = pikepdf.open(file_path, suppress_warnings=True, attempt_recovery=True)
                notes.append(f"Opened with recovery mode (original error: {e}).")
                raw_anomalies.append("recovered_with_pikepdf")
            except Exception as e2:
                return self._malformed_result(
                    file_path, md5, sha256, file_size,
                    f"pikepdf cannot open file: {e2}", t_start, notes
                )
        except Exception as e:
            return self._malformed_result(
                file_path, md5, sha256, file_size,
                f"Unexpected error opening PDF: {e}", t_start, notes
            )

        # ── Encryption check ────────────────────────────────────────────────
        if is_encrypted:
            inv = ObjectInventory(raw_size_bytes=file_size)
            inv.structure_anomalies = raw_anomalies
            return ValidationResult(
                file_path=str(path),
                file_name=path.name,
                md5=md5,
                sha256=sha256,
                file_size=file_size,
                status=ValidationStatus.ENCRYPTED,
                pdf_version=pdf_version,
                is_encrypted=True,
                inventory=inv,
                validation_duration_ms=(time.perf_counter() - t_start) * 1000,
                notes=notes,
                _pdf=None,
            )

        # Check encryption flag inside open PDF
        try:
            if pdf.is_encrypted:
                is_encrypted = True
                pdf.close()
                notes.append("PDF encryption flag is set (may be partial/DRM).")
                inv = ObjectInventory(raw_size_bytes=file_size)
                inv.structure_anomalies = raw_anomalies
                return ValidationResult(
                    file_path=str(path),
                    file_name=path.name,
                    md5=md5, sha256=sha256, file_size=file_size,
                    status=ValidationStatus.ENCRYPTED,
                    pdf_version=pdf_version, is_encrypted=True,
                    inventory=inv,
                    validation_duration_ms=(time.perf_counter() - t_start) * 1000,
                    notes=notes, _pdf=None,
                )
        except Exception:
            pass

        # ── Object inventory ─────────────────────────────────────────────────
        try:
            inv = _inventory_objects(pdf, notes)
        except Exception as e:
            notes.append(f"Object inventory partially failed: {e}")
            inv = ObjectInventory()

        inv.raw_size_bytes = file_size
        inv.xref_section_count = xref_count
        inv.has_multiple_xref = xref_count > 1
        inv.structure_anomalies = raw_anomalies

        if inv.has_multiple_xref:
            notes.append(
                f"File has {xref_count} xref sections (incremental updates). "
                "This is common in legitimately-edited PDFs but also used for evasion."
            )

        # ── Generate human-readable notes for suspicious keywords ────────────
        summary = inv.suspicious_keyword_summary()
        if summary:
            kw_list = ", ".join(f"{k}={v}" for k, v in summary.items())
            notes.append(f"Suspicious keywords found: {kw_list}")
        else:
            notes.append("No suspicious keywords detected in object dictionary keys.")

        elapsed_ms = (time.perf_counter() - t_start) * 1000

        return ValidationResult(
            file_path=str(path),
            file_name=path.name,
            md5=md5,
            sha256=sha256,
            file_size=file_size,
            status=ValidationStatus.VALID,
            pdf_version=pdf_version,
            is_encrypted=is_encrypted,
            inventory=inv,
            validation_duration_ms=elapsed_ms,
            notes=notes,
            _pdf=pdf,
        )

    # ── Internal helpers ─────────────────────────────────────────────────────

    @staticmethod
    def _error_result(file_path: str, msg: str, t_start: float) -> ValidationResult:
        path = Path(file_path)
        return ValidationResult(
            file_path=str(path), file_name=path.name,
            md5="", sha256="", file_size=0,
            status=ValidationStatus.MALFORMED,
            pdf_version="unknown", is_encrypted=False,
            inventory=ObjectInventory(),
            validation_duration_ms=(time.perf_counter() - t_start) * 1000,
            notes=[f"File read error: {msg}"],
        )

    @staticmethod
    def _malformed_result(
        file_path: str, md5: str, sha256: str, file_size: int,
        reason: str, t_start: float, notes: List[str]
    ) -> ValidationResult:
        path = Path(file_path)
        notes.append(f"Quarantine reason: {reason}")
        return ValidationResult(
            file_path=str(path), file_name=path.name,
            md5=md5, sha256=sha256, file_size=file_size,
            status=ValidationStatus.MALFORMED,
            pdf_version="unknown", is_encrypted=False,
            inventory=ObjectInventory(),
            validation_duration_ms=(time.perf_counter() - t_start) * 1000,
            notes=notes,
        )


# ---------------------------------------------------------------------------
# Convenience function
# ---------------------------------------------------------------------------

def validate_pdf(file_path: str) -> ValidationResult:
    """Module-level shortcut."""
    return PDFValidator().validate(file_path)
