"""
similarity.py — Step 3: Visual Similarity Evaluation
=====================================================
Implements the three objective image similarity metrics from Section V-D
of the paper, used to measure how much the CDR process visually changes
the document for the user.

Metrics (equations from paper):
  MSE  — Mean Squared Error  (Eq. 1)
         Lower is better. 0 = identical.
  PSNR — Peak Signal-to-Noise Ratio  (Eq. 2)
         Higher is better. inf = identical. In dB.
  SSIM — Structural Similarity Index Measure  (Eq. 3 & 4)
         Range [−1, 1]. 1.0 = identical. Correlates with human perception.

Workflow (mirrors paper Fig. 2, Image Quality Worker step 8):
  1. Render the FIRST PAGE of both original and CDR output as JPEG images
     (same resolution, same MxN pixel dimensions).
  2. Convert to grayscale for metric computation (standard practice).
  3. Compute MSE, PSNR, SSIM between the two images.
  4. Return a SimilarityResult with all three scores.

Paper reference: Section V-D, Tables 9 & 10.

Academic note on PSNR=inf:
  When MSE=0 (pixel-identical images), PSNR is mathematically undefined
  (division by zero). The paper reports this as "inf" (see Table 9 column
  PSNR, Percentile 25%/50%/75% = Nan). We replicate this behaviour.
"""

from __future__ import annotations

import io
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Tuple

import numpy as np
from PIL import Image
from pdf2image import convert_from_bytes, convert_from_path
from skimage.metrics import (
    mean_squared_error,
    peak_signal_noise_ratio,
    structural_similarity,
)

# DPI for rendering — 150 gives good quality/speed balance
# Paper does not specify DPI; we match what doc2image typically uses.
RENDER_DPI = 150


# ---------------------------------------------------------------------------
# Result types
# ---------------------------------------------------------------------------

@dataclass
class SimilarityResult:
    """
    Stores MSE, PSNR, SSIM between original and CDR output.
    Matches the columns of Tables 9 & 10 in the paper.
    """
    original_path: str
    cdr_path: str

    # Core metrics (first page comparison)
    mse:  float           # Eq. 1 — 0 is best
    psnr: float           # Eq. 2 — inf is best (stored as float('inf'))
    ssim: float           # Eq. 3/4 — 1.0 is best

    # Image info
    image_size: Tuple[int, int] = (0, 0)   # (width_px, height_px) at RENDER_DPI
    pages_original: int = 0
    pages_cdr: int = 0
    render_dpi: int = RENDER_DPI

    # Timing
    duration_ms: float = 0.0

    # Error (if rendering failed)
    error: Optional[str] = None

    @property
    def is_identical(self) -> bool:
        return self.mse == 0.0

    @property
    def psnr_display(self) -> str:
        """Human-readable PSNR — 'inf' when images are identical."""
        if self.psnr == float('inf'):
            return "inf"
        return f"{self.psnr:.2f} dB"

    @property
    def similarity_label(self) -> str:
        """Qualitative label based on SSIM thresholds."""
        if self.ssim >= 0.99:   return "virtually identical"
        if self.ssim >= 0.95:   return "very high similarity"
        if self.ssim >= 0.85:   return "high similarity"
        if self.ssim >= 0.70:   return "moderate similarity"
        return                         "low similarity"

    def to_dict(self) -> dict:
        return {
            "original_path": self.original_path,
            "cdr_path":      self.cdr_path,
            "mse":           self.mse,
            "psnr":          self.psnr_display,
            "ssim":          round(self.ssim, 6),
            "image_size_px": list(self.image_size),
            "pages_original":self.pages_original,
            "pages_cdr":     self.pages_cdr,
            "render_dpi":    self.render_dpi,
            "is_identical":  self.is_identical,
            "similarity_label": self.similarity_label,
            "duration_ms":   round(self.duration_ms, 2),
            "error":         self.error,
        }


@dataclass
class BatchSimilarityReport:
    """
    Aggregated statistics over multiple file comparisons.
    Replicates the structure of Tables 9 & 10 in the paper
    (Mean, Std, Min, Max, Percentile 25/50/75).
    """
    results: List[SimilarityResult] = field(default_factory=list)

    def _valid(self) -> List[SimilarityResult]:
        return [r for r in self.results if r.error is None]

    def _stat(self, values: List[float], label: str) -> dict:
        if not values:
            return {"mean": None, "std": None, "min": None,
                    "max": None, "p25": None, "p50": None, "p75": None}
        a = np.array(values)
        # Handle inf for PSNR statistics
        finite = a[np.isfinite(a)]
        inf_count = int(np.sum(~np.isfinite(a)))
        return {
            "mean":      float(np.mean(finite)) if len(finite) else None,
            "std":       float(np.std(finite))  if len(finite) else None,
            "min":       float(np.min(finite))  if len(finite) else None,
            "max":       float(np.max(a)) if np.isfinite(np.max(a)) else "inf",
            "p25":       float(np.percentile(finite, 25)) if len(finite) else None,
            "p50":       float(np.percentile(finite, 50)) if len(finite) else None,
            "p75":       float(np.percentile(finite, 75)) if len(finite) else None,
            "inf_count": inf_count,
            "n":         len(values),
        }

    def summary(self) -> dict:
        """
        Compute aggregate statistics — mirrors the table format of
        Tables 9 & 10 in the paper (MSE / PSNR / SSIM rows).
        """
        valid = self._valid()
        mse_vals  = [r.mse  for r in valid]
        psnr_vals = [r.psnr for r in valid]
        ssim_vals = [r.ssim for r in valid]

        identical_count = sum(1 for r in valid if r.is_identical)

        return {
            "n_files":         len(self.results),
            "n_valid":         len(valid),
            "n_errors":        len(self.results) - len(valid),
            "identical_count": identical_count,
            "MSE":             self._stat(mse_vals,  "MSE"),
            "PSNR":            self._stat(psnr_vals, "PSNR"),
            "SSIM":            self._stat(ssim_vals, "SSIM"),
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary(),
            "files": [r.to_dict() for r in self.results],
        }


# ---------------------------------------------------------------------------
# Renderer
# ---------------------------------------------------------------------------

def _render_first_page(pdf_path: str, dpi: int = RENDER_DPI) -> Optional[np.ndarray]:
    """
    Render the first page of a PDF to a numpy uint8 RGB array.
    Returns None on failure.
    """
    try:
        images = convert_from_path(
            pdf_path,
            dpi=dpi,
            first_page=1,
            last_page=1,
            fmt="jpeg",
            jpegopt={"quality": 95, "progressive": True},
        )
        if not images:
            return None
        return np.array(images[0])          # shape: (H, W, 3), dtype uint8
    except Exception:
        return None


def _render_first_page_bytes(pdf_bytes: bytes, dpi: int = RENDER_DPI) -> Optional[np.ndarray]:
    try:
        images = convert_from_bytes(
            pdf_bytes,
            dpi=dpi,
            first_page=1,
            last_page=1,
            fmt="jpeg",
            jpegopt={"quality": 95, "progressive": True},
        )
        if not images:
            return None
        return np.array(images[0])
    except Exception:
        return None


def _count_pages(pdf_path: str) -> int:
    try:
        import pikepdf
        with pikepdf.open(pdf_path, suppress_warnings=True) as p:
            return len(p.pages)
    except Exception:
        return 0


def _align_images(
    img_a: np.ndarray, img_b: np.ndarray
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Resize both images to the same MxN dimensions (paper Eq. 1 requires this).
    Uses the smaller of the two dimensions to avoid upscaling artefacts.
    Converts to grayscale for metric computation (standard for MSE/PSNR/SSIM).
    """
    h_a, w_a = img_a.shape[:2]
    h_b, w_b = img_b.shape[:2]
    h = min(h_a, h_b)
    w = min(w_a, w_b)

    pil_a = Image.fromarray(img_a).resize((w, h), Image.LANCZOS).convert("L")
    pil_b = Image.fromarray(img_b).resize((w, h), Image.LANCZOS).convert("L")

    return np.array(pil_a), np.array(pil_b)


# ---------------------------------------------------------------------------
# Core comparator
# ---------------------------------------------------------------------------

class SimilarityEvaluator:
    """
    Computes MSE, PSNR, SSIM between an original PDF and its CDR output.

    Paper equations reproduced exactly:

    MSE(f, g)  = (1/MN) * sum_{i=0}^{M-1} sum_{j=0}^{N-1} (f(i,j) - g(i,j))^2   [Eq.1]
    PSNR(f, g) = 10 * log10(255^2 / MSE(f, g))   [dB]                              [Eq.2]
    SSIM(f, g) = l(f,g) * c(f,g) * s(f,g)                                          [Eq.3]

    where l, c, s are the luminance, contrast, and structure comparison functions.  [Eq.4]
    """

    def compare(
        self,
        original_path: str,
        cdr_path: str,
        dpi: int = RENDER_DPI,
    ) -> SimilarityResult:
        t_start = time.perf_counter()

        pages_orig = _count_pages(original_path)
        pages_cdr  = _count_pages(cdr_path)

        # Render first pages
        img_orig = _render_first_page(original_path, dpi)
        img_cdr  = _render_first_page(cdr_path, dpi)

        if img_orig is None:
            return SimilarityResult(
                original_path=original_path, cdr_path=cdr_path,
                mse=0, psnr=0, ssim=0,
                pages_original=pages_orig, pages_cdr=pages_cdr,
                duration_ms=(time.perf_counter()-t_start)*1000,
                error=f"Could not render original: {original_path}",
            )
        if img_cdr is None:
            return SimilarityResult(
                original_path=original_path, cdr_path=cdr_path,
                mse=0, psnr=0, ssim=0,
                pages_original=pages_orig, pages_cdr=pages_cdr,
                duration_ms=(time.perf_counter()-t_start)*1000,
                error=f"Could not render CDR output: {cdr_path}",
            )

        # Align to same MxN (paper requirement)
        arr_orig, arr_cdr = _align_images(img_orig, img_cdr)
        M, N = arr_orig.shape
        image_size = (N, M)  # (width, height)

        # ── Eq. 1: MSE ────────────────────────────────────────────────────────
        # Paper: MSE(f,g) = (1/MN) * Σ Σ (f(i,j) − g(i,j))²
        f = arr_orig.astype(np.float64)
        g = arr_cdr.astype(np.float64)
        mse_val = float(np.mean((f - g) ** 2))

        # ── Eq. 2: PSNR ───────────────────────────────────────────────────────
        # Paper: PSNR(f,g) = 10 * log10(255² / MSE(f,g))
        # When MSE=0, PSNR=inf (paper reports "inf" in Table 9)
        if mse_val == 0.0:
            psnr_val = float('inf')
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                psnr_val = float(10 * np.log10((255.0 ** 2) / mse_val))

        # ── Eq. 3 & 4: SSIM ──────────────────────────────────────────────────
        # Uses skimage implementation of Wang et al. (2004) — same reference
        # the paper cites [66]: "Image quality assessment: From error visibility
        # to structural similarity."
        ssim_val = float(structural_similarity(
            arr_orig, arr_cdr,
            data_range=255,
            win_size=7,
            gaussian_weights=True,
        ))

        elapsed = (time.perf_counter() - t_start) * 1000

        return SimilarityResult(
            original_path=original_path,
            cdr_path=cdr_path,
            mse=round(mse_val, 6),
            psnr=psnr_val,
            ssim=round(ssim_val, 6),
            image_size=image_size,
            pages_original=pages_orig,
            pages_cdr=pages_cdr,
            render_dpi=dpi,
            duration_ms=elapsed,
        )

    def compare_batch(
        self,
        pairs: List[Tuple[str, str]],
        dpi: int = RENDER_DPI,
    ) -> BatchSimilarityReport:
        """
        Compare multiple (original, cdr) pairs.
        Returns a BatchSimilarityReport with per-file and aggregate stats.
        """
        report = BatchSimilarityReport()
        for orig, cdr in pairs:
            result = self.compare(orig, cdr, dpi)
            report.results.append(result)
        return report


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

def compare_pdfs(original_path: str, cdr_path: str) -> SimilarityResult:
    return SimilarityEvaluator().compare(original_path, cdr_path)


def batch_compare(pairs: List[Tuple[str, str]]) -> BatchSimilarityReport:
    return SimilarityEvaluator().compare_batch(pairs)
