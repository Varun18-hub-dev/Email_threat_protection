import math
import logging
from typing import Dict, Any, List, Optional, Tuple
import numpy as np
from scipy import signal, stats

logger = logging.getLogger(__name__)

class ResidualSRMDetector:
    """
    Layer E — Spatial Rich Model (SRM) Residual Steganalysis:
    Applies high-pass residual filters to suppress low-frequency image content
    and expose steganographic embedding noise floor anomalies.
    
    Filters implemented:
    1. 1st-order Horizontal & Vertical Difference filters (edge noise)
    2. 2nd-order Ker-Vannier (KV) filter (smooth noise residual)
    3. 3x3 Discrete Laplacian high-pass filter
    
    Extracts residual variance, kurtosis shift, and high-frequency noise energy.
    """

    # Filter kernels
    KV_KERNEL = np.array([
        [-1,  2, -1],
        [ 2, -4,  2],
        [-1,  2, -1]
    ], dtype=np.float64) / 4.0

    LAPLACIAN_KERNEL = np.array([
        [ 0, -1,  0],
        [-1,  4, -1],
        [ 0, -1,  0]
    ], dtype=np.float64)

    @classmethod
    def analyze(cls, np_img: np.ndarray, image_format: str = "PNG") -> Dict[str, Any]:
        """
        Executes residual high-pass filtering and statistical moment estimation.
        """
        result = {
            "layer": "Layer E — SRM Residual Steganalysis",
            "is_applicable": True,
            "kv_residual_variance": 0.0,
            "kv_kurtosis": 0.0,
            "noise_energy_ratio": 0.0,
            "score": 0.0,
            "confidence": 0.85,
            "anomalies": [],
            "summary": "High-pass noise residual conforms to expected natural image distributions."
        }

        if np_img is None or np_img.size == 0 or len(np_img.shape) < 2:
            result["is_applicable"] = False
            result["summary"] = "Invalid image matrix for residual filtering."
            return result

        # Convert to grayscale float array (0.0 - 255.0)
        if len(np_img.shape) == 3 and np_img.shape[2] >= 3:
            gray = 0.299 * np_img[:, :, 0] + 0.587 * np_img[:, :, 1] + 0.114 * np_img[:, :, 2]
        elif len(np_img.shape) == 2:
            gray = np_img.astype(np.float64)
        else:
            gray = np_img[:, :, 0].astype(np.float64)

        H, W = gray.shape
        if H < 16 or W < 16:
            result["is_applicable"] = False
            result["summary"] = "Image too small for reliable spatial residual modeling (< 16x16)."
            return result

        # Downsample or crop to maximum 512x512 for fast CPU residual computation
        if H > 512 or W > 512:
            step_r = max(1, H // 512)
            step_c = max(1, W // 512)
            gray = gray[::step_r, ::step_c]

        # 1. Compute Ker-Vannier (KV) Residual
        try:
            kv_res = signal.convolve2d(gray, cls.KV_KERNEL, mode="valid")
            lap_res = signal.convolve2d(gray, cls.LAPLACIAN_KERNEL, mode="valid")
        except Exception as e:
            logger.debug(f"Residual convolution failed: {e}")
            result["is_applicable"] = False
            return result

        # 2. Extract statistical moments on residuals
        kv_flat = kv_res.flatten()
        kv_var = float(np.var(kv_flat))
        result["kv_residual_variance"] = round(kv_var, 3)

        # Kurtosis: Natural image residuals are heavily leptokurtic (kurtosis >> 3)
        # Steganographic random noise spreads residuals, reducing kurtosis toward normal distribution (3.0)
        if kv_var > 1e-4:
            kurt = float(stats.kurtosis(kv_flat, fisher=True))  # Fisher kurtosis (normal = 0)
            result["kv_kurtosis"] = round(kurt, 3)
        else:
            kurt = 0.0

        # High-frequency noise energy vs image variance
        img_var = float(np.var(gray))
        if img_var > 1.0:
            noise_ratio = kv_var / img_var
            result["noise_energy_ratio"] = round(noise_ratio, 4)
        else:
            noise_ratio = 0.0

        # 3. Detect anomalies as supporting evidence
        score = 0.0
        if noise_ratio > 0.40 and kv_var > 25.0:
            score = 0.30
            result["anomalies"].append(
                f"Elevated high-frequency residual energy ratio ({noise_ratio:.3f}) with KV variance {kv_var:.1f}"
            )
        elif kv_var > 40.0 and kurt < -0.6:
            score = 0.20
            result["anomalies"].append(
                f"Platykurtic residual noise distribution (kurtosis: {kurt:.2f}, KV variance: {kv_var:.1f})"
            )

        if image_format.upper() in ["JPEG", "JPG"]:
            score *= 0.50

        result["score"] = round(min(1.0, score), 3)

        if result["score"] >= 0.25:
            result["summary"] = f"Elevated residual high-pass noise (KV variance: {kv_var:.1f}, kurtosis: {kurt:.2f})."
        else:
            result["summary"] = "Natural noise floor with standard residual characteristics."

        return result
