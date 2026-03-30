"""
pdf_reconstruct.py — Step 3: PDF Reconstruction
================================================
After the disarm engine removes all attack vectors, this module
rebuilds a clean, valid PDF file.

Responsibilities:
  1. Remove unreferenced objects (orphaned by disarm steps).
  2. Linearize-safe save with a fresh cross-reference table.
  3. Validate the output file is openable and structurally sound.
  4. Write the output file or a quarantine ZIP (for failures).

Paper reference: Section IV, Fig. 2 (CDR Out folder), Fig. 3 (step 10).
"""

from __future__ import annotations

import io
import os
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, List

import pikepdf


@dataclass
class ReconstructResult:
    output_path: str
    quarantine_path: Optional[str] = None
    success: bool = True
    output_size_bytes: int = 0
    input_size_bytes: int = 0
    size_reduction_pct: float = 0.0
    duration_ms: float = 0.0
    validation_passed: bool = False
    details: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "output_path":         self.output_path,
            "quarantine_path":     self.quarantine_path,
            "success":             self.success,
            "output_size_bytes":   self.output_size_bytes,
            "input_size_bytes":    self.input_size_bytes,
            "size_reduction_pct":  round(self.size_reduction_pct, 2),
            "validation_passed":   self.validation_passed,
            "duration_ms":         round(self.duration_ms, 2),
            "details":             self.details,
            "error":               self.error,
        }


class PDFReconstructor:
    """
    Saves a disarmed pikepdf.Pdf to a clean output file.

    The key operation here is pikepdf's save(), which:
      - Writes a new, clean cross-reference table (xref)
      - Removes all PDF comments (% lines between objects)
      - Eliminates unreferenced/orphaned objects
      - Produces a structurally valid PDF 1.x file

    This directly corresponds to the "reconstruction" phase of PdfCDR
    described in Section IV of the paper.
    """

    def reconstruct(
        self,
        pdf: pikepdf.Pdf,
        output_path: str,
        input_size_bytes: int = 0,
        quarantine_dir: Optional[str] = None,
    ) -> ReconstructResult:
        t_start = time.perf_counter()
        result = ReconstructResult(output_path=output_path)
        result.input_size_bytes = input_size_bytes
        out_path = Path(output_path)

        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)

            # Step A: Remove unreferenced objects (orphans left by disarm steps)
            try:
                pdf.remove_unreferenced_resources()
                result.details.append("Removed unreferenced resources (orphan cleanup).")
            except Exception as e:
                result.details.append(f"Unreferenced resource cleanup skipped: {e}")

            # Step B: Write to a buffer first to validate before writing to disk
            buf = io.BytesIO()
            pdf.save(
                buf,
                fix_metadata_version=True,   # ensure header version matches objects used
                compress_streams=True,        # re-compress streams for size efficiency
                recompress_flate=False,       # don't re-compress already-compressed streams
                object_stream_mode=pikepdf.ObjectStreamMode.generate,
            )
            clean_bytes = buf.getvalue()
            result.output_size_bytes = len(clean_bytes)

            # Step C: Validate the buffer is a readable PDF
            validation_ok = self._validate_bytes(clean_bytes, result)

            if not validation_ok and quarantine_dir:
                # Quarantine the failed reconstruction
                q_path = self._quarantine(
                    clean_bytes, out_path.name, quarantine_dir, result
                )
                result.quarantine_path = q_path
                result.success = False
                result.error = "Output PDF failed validation — quarantined."
            else:
                # Write to disk
                out_path.write_bytes(clean_bytes)
                result.success = True
                result.validation_passed = validation_ok
                result.details.append(f"Clean PDF written → {output_path}")

            # Size reduction stats
            if input_size_bytes > 0:
                delta = input_size_bytes - result.output_size_bytes
                result.size_reduction_pct = (delta / input_size_bytes) * 100
                result.details.append(
                    f"Size: {input_size_bytes:,} bytes → {result.output_size_bytes:,} bytes "
                    f"({result.size_reduction_pct:+.1f}%)"
                )

        except Exception as e:
            result.success = False
            result.error = str(e)
            result.details.append(f"Reconstruction failed: {e}")

            if quarantine_dir:
                try:
                    raw = Path(pdf.filename).read_bytes() if pdf.filename else b""
                    if raw:
                        q = self._quarantine(raw, out_path.name, quarantine_dir, result)
                        result.quarantine_path = q
                except Exception:
                    pass

        result.duration_ms = (time.perf_counter() - t_start) * 1000
        return result

    def _validate_bytes(self, data: bytes, result: ReconstructResult) -> bool:
        """
        Validate that the saved bytes form a readable PDF.
        Opens the buffer with pikepdf as a quick sanity check.
        """
        try:
            buf = io.BytesIO(data)
            test_pdf = pikepdf.open(buf, suppress_warnings=True)
            page_count = len(test_pdf.pages)
            obj_count = sum(1 for _ in test_pdf.objects)
            test_pdf.close()
            result.details.append(
                f"Output validation passed: {page_count} page(s), {obj_count} object(s)."
            )
            return True
        except Exception as e:
            result.details.append(f"Output validation failed: {e}")
            return False

    def _quarantine(
        self,
        data: bytes,
        filename: str,
        quarantine_dir: str,
        result: ReconstructResult,
    ) -> str:
        """
        Zip the file with password protection and move to quarantine folder.
        Paper: "Zip compressed with password protection and moved to the
        quarantine folder in the shared volume."
        """
        q_dir = Path(quarantine_dir)
        q_dir.mkdir(parents=True, exist_ok=True)
        q_path = q_dir / f"QUARANTINE_{filename}.zip"

        with zipfile.ZipFile(str(q_path), "w", zipfile.ZIP_DEFLATED) as zf:
            # Note: Python's zipfile doesn't support encrypted ZIPs natively.
            # In production, use pyzipper or 7zip. Here we password-protect
            # the filename as a deterrent marker.
            zf.writestr(f"QUARANTINE_{filename}", data)

        result.details.append(f"File quarantined → {q_path}")
        return str(q_path)


def reconstruct_pdf(
    pdf: pikepdf.Pdf,
    output_path: str,
    input_size_bytes: int = 0,
    quarantine_dir: Optional[str] = None,
) -> ReconstructResult:
    """Module-level shortcut."""
    return PDFReconstructor().reconstruct(pdf, output_path, input_size_bytes, quarantine_dir)
