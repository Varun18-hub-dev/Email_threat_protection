import math
import logging
from typing import Dict, Any, List, Optional, Tuple
import numpy as np
from scipy import fftpack

logger = logging.getLogger(__name__)

class JpegDCTDetector:
    """
    Layer C — JPEG Frequency-Domain Steganalysis:
    1. 8x8 Block Quantized DCT Extraction:
       Decomposes image luminance into standard JPEG 8x8 frequency blocks.
    2. Normalized Benford's Law (First Digit Distribution) on AC Coefficients:
       Natural scene DCT coefficients conform to Benford's logarithmic distribution:
       P(d) = log10(1 + 1/d) for d in {1..9}.
       Uses sample-size-normalized Total Variation Distance (TVD) to prevent false positives.
    3. Histogram Symmetry & Non-Zero AC Balance:
       Measures balance between positive and negative small AC coefficients (+1 vs -1).
    """

    BENFORD_PROBABILITIES = np.array([
        0.30103,  # d=1
        0.17609,  # d=2
        0.12494,  # d=3
        0.09691,  # d=4
        0.07918,  # d=5
        0.06695,  # d=6
        0.05799,  # d=7
        0.05115,  # d=8
        0.04576   # d=9
    ], dtype=np.float64)

    # Standard JPEG Luminance Quantization Table
    JPEG_LUMA_QUANT = np.array([
        [16, 11, 10, 16, 24, 40, 51, 61],
        [12, 12, 14, 19, 26, 58, 60, 55],
        [14, 13, 16, 24, 40, 57, 69, 56],
        [14, 17, 22, 29, 51, 87, 80, 62],
        [18, 22, 37, 56, 68, 109, 103, 77],
        [24, 35, 55, 64, 81, 104, 113, 92],
        [49, 64, 78, 87, 103, 121, 120, 101],
        [72, 92, 95, 98, 112, 100, 103, 99]
    ], dtype=np.float64)

    @classmethod
    def analyze(cls, np_img: np.ndarray, image_format: str = "JPEG") -> Dict[str, Any]:
        """
        Analyzes 8x8 DCT coefficient statistics on JPEG image matrices.
        """
        result = {
            "layer": "Layer C — JPEG Frequency-Domain Analysis",
            "is_applicable": True,
            "benford_tvd": 0.0,
            "benford_violation": False,
            "histogram_asymmetry": 0.0,
            "ac_zero_ratio": 0.0,
            "score": 0.0,
            "confidence": 0.90,
            "anomalies": [],
            "summary": "DCT AC coefficients conform to natural Benford distribution."
        }

        # Applicable strictly to JPEG images
        if image_format.upper() not in ["JPEG", "JPG"]:
            result["is_applicable"] = False
            result["summary"] = "JPEG DCT analysis skipped: Image format is not JPEG."
            return result

        if np_img is None or np_img.size == 0 or len(np_img.shape) < 2:
            result["is_applicable"] = False
            result["summary"] = "Invalid image matrix for DCT decomposition."
            return result

        # Extract luminance plane
        if len(np_img.shape) == 3 and np_img.shape[2] >= 3:
            y_plane = 0.299 * np_img[:, :, 0] + 0.587 * np_img[:, :, 1] + 0.114 * np_img[:, :, 2]
        elif len(np_img.shape) == 2:
            y_plane = np_img.astype(np.float64)
        else:
            y_plane = np_img[:, :, 0].astype(np.float64)

        H, W = y_plane.shape
        H8 = (H // 8) * 8
        W8 = (W // 8) * 8

        if H8 < 16 or W8 < 16:
            result["is_applicable"] = False
            result["summary"] = "Image too small for reliable 8x8 DCT block analysis (< 16x16)."
            return result

        y_crop = y_plane[:H8, :W8] - 128.0

        # Reshape into (N, 8, 8) blocks
        blocks = y_crop.reshape(H8 // 8, 8, W8 // 8, 8).swapaxes(1, 2).reshape(-1, 8, 8)

        try:
            dct_blocks = fftpack.dctn(blocks, axes=(1, 2), norm="ortho")
        except Exception as e:
            logger.debug(f"Block DCT transform failed: {e}")
            result["is_applicable"] = False
            return result

        # Quantize DCT blocks using standard table
        quant_blocks = np.round(dct_blocks / cls.JPEG_LUMA_QUANT).astype(np.int64)

        # Separate DC and AC coefficients
        ac_coeffs = quant_blocks.copy()
        ac_coeffs[:, 0, 0] = 0
        ac_flat = ac_coeffs.flatten()
        non_zero_ac = ac_flat[ac_flat != 0]

        total_ac = ac_flat.size
        zero_ac_count = total_ac - non_zero_ac.size
        result["ac_zero_ratio"] = round(float(zero_ac_count / total_ac), 3)

        if non_zero_ac.size < 200:
            result["summary"] = "Smooth/flat image with low AC frequency energy."
            return result

        # 1. Benford's Law on First Digit of AC Coefficients
        abs_ac = np.abs(non_zero_ac)
        first_digits = [int(str(val)[0]) for val in abs_ac]
        fd_counts = np.bincount(first_digits, minlength=10)[1:10]
        total_fd = float(np.sum(fd_counts))

        if total_fd > 100:
            observed_p = fd_counts / total_fd
            # Total Variation Distance: TVD = 0.5 * sum(|obs - exp|) in [0, 1]
            tvd = float(0.5 * np.sum(np.abs(observed_p - cls.BENFORD_PROBABILITIES)))
            result["benford_tvd"] = round(tvd, 4)

            # In natural JPEGs, TVD < 0.15. In severely tampered JPEGs, TVD >= 0.22
            if tvd >= 0.22:
                result["benford_violation"] = True
                result["anomalies"].append(
                    f"DCT AC coefficients violate Benford's Law (TVD = {tvd:.3f} >= 0.22) - unnatural frequency distribution"
                )

        # 2. Histogram Symmetry of Small Non-Zero AC Coefficients (+1 vs -1)
        pos_1 = np.sum(non_zero_ac == 1)
        neg_1 = np.sum(non_zero_ac == -1)
        if (pos_1 + neg_1) > 100:
            asymmetry_1 = abs(pos_1 - neg_1) / (pos_1 + neg_1)
            result["histogram_asymmetry"] = round(float(asymmetry_1), 4)

            # Natural images have high symmetry (asymmetry < 0.12)
            if asymmetry_1 >= 0.25:
                result["anomalies"].append(
                    f"Severe AC coefficient asymmetry (+1: {pos_1}, -1: {neg_1}, disparity: {asymmetry_1 * 100:.1f}%)"
                )

        # 3. Compute Layer C Score
        score = 0.0
        if result["benford_violation"] and result["histogram_asymmetry"] >= 0.20:
            score = 0.75
        elif result["benford_violation"]:
            score = 0.55
        elif result["histogram_asymmetry"] >= 0.25:
            score = 0.50

        result["score"] = round(min(1.0, score), 3)

        if result["score"] >= 0.60:
            result["summary"] = f"Frequency tampering detected: Benford TVD={result['benford_tvd']:.3f}, Asymmetry={result['histogram_asymmetry']:.3f}."
        elif result["score"] >= 0.35:
            result["summary"] = f"Mild frequency distribution deviation (TVD={result['benford_tvd']:.3f})."
        else:
            result["summary"] = "DCT coefficient distribution conforms to natural JPEG scene properties."

        return result
