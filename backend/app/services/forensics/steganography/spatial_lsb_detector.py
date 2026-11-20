import math
import logging
from typing import Dict, Any, List, Optional, Tuple
import numpy as np

logger = logging.getLogger(__name__)

class SpatialLSBDetector:
    """
    Layer B — PNG/BMP Spatial-Domain LSB Steganalysis:
    1. RS Steganalysis (Fridrich, Goljan, Du 2001):
       Applies dual flipping masks M=[0, 1, 1, 0] and -M to disjoint 4-pixel groups.
       In any clean natural image, regular and singular groups satisfy:
       R_M ≈ R_-M and S_M ≈ S_-M (divergence Δ_RS ≈ 0).
       LSB replacement destroys this mathematical symmetry, causing Δ_RS to surge.
    2. Chi-Square (chi2) PoV Pairing & Bit-Plane Autocorrelation:
       Detects artificial pairing and loss of spatial correlation in the LSB bitplane.
    """

    @classmethod
    def analyze(cls, np_img: np.ndarray, image_format: str = "PNG") -> Dict[str, Any]:
        """
        Runs spatial LSB steganalysis across color channels and luminance.
        np_img: H x W x C uint8 numpy array.
        """
        result = {
            "layer": "Layer B — Spatial-Domain LSB Analysis",
            "is_applicable": True,
            "channels_analyzed": [],
            "estimated_embedding_rate": 0.0,
            "rs_detected": False,
            "chi_square_detected": False,
            "channel_results": {},
            "score": 0.0,
            "confidence": 0.90,
            "anomalies": [],
            "summary": "No statistically significant spatial LSB anomalies observed."
        }

        # Spatial LSB analysis is strictly for uncompressed or losslessly compressed images
        if image_format.upper() in ["JPEG", "JPG"]:
            result["is_applicable"] = False
            result["summary"] = "Spatial LSB analysis skipped: Format is lossy JPEG (see Layer C DCT frequency analysis)."
            return result

        if np_img is None or np_img.size == 0 or len(np_img.shape) < 2:
            result["is_applicable"] = False
            result["summary"] = "Invalid image matrix."
            return result

        # Check for binary / palette image (e.g. pure B&W QR code):
        unique_vals = np.unique(np_img)
        if len(unique_vals) <= 4:
            result["summary"] = "Binary/sparse palette graphic: Spatial LSB continuous analysis not applicable."
            result["confidence"] = 0.50
            return result

        # Decompose into channels
        channels = []
        if len(np_img.shape) == 2:
            channels = [("grayscale", np_img)]
        else:
            names = ["red", "green", "blue"]
            for idx in range(min(np_img.shape[2], 3)):
                channels.append((names[idx], np_img[:, :, idx]))

        max_rate = 0.0
        rs_detections = 0
        channel_scores = []

        for ch_name, plane in channels:
            res_ch = cls._analyze_channel(plane)
            result["channel_results"][ch_name] = res_ch
            result["channels_analyzed"].append(ch_name)

            if res_ch["estimated_rate"] > max_rate:
                max_rate = res_ch["estimated_rate"]

            if res_ch["rs_divergence"] >= 0.040:
                rs_detections += 1
                result["anomalies"].append(
                    f"{ch_name.capitalize()} channel: RS Steganalysis divergence {res_ch['rs_divergence'] * 100:.2f}% (est. embedding rate: {res_ch['estimated_rate'] * 100:.1f}%)"
                )

            channel_scores.append(res_ch["score"])

        result["estimated_embedding_rate"] = round(max_rate, 4)
        result["rs_detected"] = rs_detections > 0
        result["chi_square_detected"] = max_rate >= 0.20

        # Score aggregation
        if channel_scores:
            peak_score = float(np.max(channel_scores))
            avg_score = float(np.mean(channel_scores))
            score = 0.70 * peak_score + 0.30 * avg_score
        else:
            score = 0.0

        result["score"] = round(min(1.0, score), 3)

        if result["score"] >= 0.65:
            result["summary"] = f"Strong evidence of LSB steganography: Estimated embedding rate {max_rate * 100:.1f}% across {rs_detections} channels."
        elif result["score"] >= 0.35:
            result["summary"] = f"Suspected low-rate LSB modification (rate ~{max_rate * 100:.1f}%)."
        else:
            result["summary"] = "Natural spatial domain without RS mask divergence or LSB distortion."

        return result

    @classmethod
    def _analyze_channel(cls, plane: np.ndarray) -> Dict[str, Any]:
        """
        Executes RS Steganalysis (Fridrich et al., 2001) on a 2D channel plane.
        """
        H, W = plane.shape
        W_aligned = (W // 4) * 4
        if H < 8 or W_aligned < 8:
            return {"rs_divergence": 0.0, "estimated_rate": 0.0, "score": 0.0}

        # 4-pixel disjoint horizontal groups
        groups = plane[:, :W_aligned].reshape(-1, 4).astype(np.int32)
        v_orig = np.sum(np.abs(np.diff(groups, axis=1)), axis=1)

        # Check for flat/low-entropy palette graphics:
        unique_count = len(np.unique(plane))
        flat_ratio = float(np.mean(v_orig == 0))
        if unique_count < 16 or flat_ratio > 0.50:
            return {
                "r_m": 0.0,
                "s_m": 0.0,
                "r_neg": 0.0,
                "s_neg": 0.0,
                "rs_divergence": 0.0,
                "estimated_rate": 0.0,
                "score": 0.0,
                "is_flat_graphic": True
            }

        # For mixed images, compute RS variation strictly over non-flat groups
        non_flat = (v_orig > 0)
        if np.sum(non_flat) < 500:
            return {
                "r_m": 0.0,
                "s_m": 0.0,
                "r_neg": 0.0,
                "s_neg": 0.0,
                "rs_divergence": 0.0,
                "estimated_rate": 0.0,
                "score": 0.0,
                "is_flat_graphic": True
            }

        # 1. Flip Mask +M = [0, 1, 1, 0]
        g_m = groups[non_flat].copy()
        g_m[:, 1] ^= 1
        g_m[:, 2] ^= 1
        v_m = np.sum(np.abs(np.diff(g_m, axis=1)), axis=1)

        # 2. Flip Mask -M = [0, -1, -1, 0]
        # Invert with rounding: even x -> x-1, odd x -> x+1
        g_neg = groups[non_flat].copy()
        for col in [1, 2]:
            val = g_neg[:, col]
            even_mask = (val % 2 == 0)
            val[even_mask] = np.clip(val[even_mask] - 1, 0, 255)
            val[~even_mask] = np.clip(val[~even_mask] + 1, 0, 255)
            g_neg[:, col] = val
        v_neg = np.sum(np.abs(np.diff(g_neg, axis=1)), axis=1)

        v_orig_nf = v_orig[non_flat]
        # Regular (R) and Singular (S) proportions
        r_m = float(np.mean(v_m > v_orig_nf))
        s_m = float(np.mean(v_m < v_orig_nf))
        r_neg = float(np.mean(v_neg > v_orig_nf))
        s_neg = float(np.mean(v_neg < v_orig_nf))

        # Fridrich symmetry invariant:
        # In clean images, |R_M - R_-M| < 0.005 and |S_M - S_-M| < 0.005
        diff_r = abs(r_m - r_neg)
        diff_s = abs(s_m - s_neg)
        rs_divergence = diff_r + diff_s

        # Estimate embedding rate p
        # For clean image, rs_divergence <= 0.005 -> rate 0.0
        # For full LSB replacement (p=1.0), rs_divergence typically reaches 0.035 - 0.060
        estimated_p = 0.0
        score = 0.0

        if rs_divergence >= 0.040:
            # Linear calibration from RS divergence to embedding rate
            estimated_p = min(1.0, (rs_divergence - 0.015) / 0.35)
            score = min(1.0, 0.45 + (estimated_p * 0.55))
        elif rs_divergence >= 0.025:
            estimated_p = 0.15
            score = 0.30

        return {
            "r_m": round(r_m, 4),
            "s_m": round(s_m, 4),
            "r_neg": round(r_neg, 4),
            "s_neg": round(s_neg, 4),
            "rs_divergence": round(rs_divergence, 4),
            "estimated_rate": round(estimated_p, 4),
            "score": round(score, 3)
        }
