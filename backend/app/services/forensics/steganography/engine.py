import io
import logging
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, asdict
from PIL import Image
import numpy as np

from .structural_detector import StructuralDetector
from .spatial_lsb_detector import SpatialLSBDetector
from .jpeg_dct_detector import JpegDCTDetector
from .entropy_metadata_detector import EntropyMetadataDetector
from .residual_srm_detector import ResidualSRMDetector

logger = logging.getLogger(__name__)

@dataclass
class SteganalysisResult:
    is_valid_image: bool
    format: Optional[str]
    dimensions: Optional[Dict[str, int]]
    threat_score: float
    threat_level: str
    uncertainty_level: str
    is_suspicious: bool
    verdict: str
    summary: str
    evidence_indicators: List[str]
    layer_findings: Dict[str, Any]
    known_blind_spots: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

class SteganalysisEngine:
    """
    Defensible, Multi-Layer Image Steganalysis & Forensic Fusion Engine:
    
    Coordinates:
    - Layer A: Structural Container & Appended Polyglot Forensics
    - Layer B: PNG/BMP Spatial-Domain LSB (Chi-Square PoV & SPA)
    - Layer C: JPEG Frequency-Domain DCT & Benford Distribution
    - Layer D: Metadata & Localized Sliding Block Entropy
    - Layer E: Spatial Rich Model (SRM) High-Pass Noise Residuals
    
    Principles:
    - Calibrated multi-layer evidence fusion with uncertainty quantification.
    - Treat individual detector outputs as evidence rather than definitive proof.
    - Explicitly surfaces known blind spots (e.g. low-capacity adaptive steganography).
    """

    MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB limit
    MAX_IMAGE_DIMENSION = 2048         # Resize images larger than 2048x2048 for CPU safety

    KNOWN_BLIND_SPOTS = [
        "Adaptive content-adaptive spatial steganography (WOW, S-UNIWARD) at low embedding rates (< 0.05 bpp) places subtle modifications primarily in complex textures, requiring high-capacity GPU CNNs for detection.",
        "Aggressive lossy JPEG re-compression obliterates fragile spatial LSB payloads and alters high-frequency DCT residuals.",
        "Very small icons (< 32x32 pixels) lack sufficient statistical sample size for reliable Chi-Square or Benford frequency analysis.",
        "One-time pad or cryptographically random secret payloads without framing signatures cannot be distinguished from high-entropy true random noise by entropy alone."
    ]

    @classmethod
    def analyze(cls, raw_bytes: bytes, filename: str = "image") -> Dict[str, Any]:
        """
        Executes complete multi-layer steganalysis on raw image bytes.
        Returns unified evidence findings, threat score, and uncertainty bounds.
        """
        if not raw_bytes or len(raw_bytes) == 0:
            return cls._empty_result("Empty image payload (0 bytes).")

        if len(raw_bytes) > cls.MAX_FILE_SIZE:
            return cls._empty_result(f"File exceeds maximum inspection threshold ({cls.MAX_FILE_SIZE // (1024*1024)}MB).")

        # 1. Image container decoding & safety verification
        try:
            from PIL import ImageFile
            ImageFile.LOAD_TRUNCATED_IMAGES = True
            pil_img = Image.open(io.BytesIO(raw_bytes))
            img_format = pil_img.format or "UNKNOWN"
            orig_width = pil_img.width
            orig_height = pil_img.height
            dimensions = {"width": orig_width, "height": orig_height}

            # Downscale for memory safety if oversized
            work_img = pil_img
            if orig_width > cls.MAX_IMAGE_DIMENSION or orig_height > cls.MAX_IMAGE_DIMENSION:
                work_img = pil_img.copy()
                work_img.thumbnail((cls.MAX_IMAGE_DIMENSION, cls.MAX_IMAGE_DIMENSION), Image.Resampling.LANCZOS)

            np_rgb = np.array(work_img.convert("RGB"))
        except Exception as e:
            # Check if file has polyglot or appended payload even if PIL failed to parse it
            struct_eval = StructuralDetector.analyze(raw_bytes)
            if struct_eval.get("polyglot_signatures") or struct_eval.get("has_appended_payload"):
                return {
                    "is_valid_image": False,
                    "format": struct_eval.get("detected_format"),
                    "dimensions": None,
                    "threat_score": struct_eval["score"],
                    "threat_level": "HIGH" if struct_eval["score"] >= 0.70 else "MEDIUM",
                    "uncertainty_level": "LOW",
                    "is_suspicious": struct_eval["score"] >= 0.50,
                    "verdict": "SUSPICIOUS" if struct_eval["score"] >= 0.50 else "INCONCLUSIVE",
                    "summary": f"Unparsed image stream with structural anomalies: {struct_eval['summary']}",
                    "evidence_indicators": struct_eval.get("structural_anomalies", []),
                    "layer_findings": {"layer_a_structural": struct_eval},
                    "known_blind_spots": cls.KNOWN_BLIND_SPOTS
                }
            return cls._empty_result(f"File is not a decodable image: {str(e)[:100]}")

        # 2. Run Layer A — Structural Forensics
        layer_a = StructuralDetector.analyze(raw_bytes)

        # 3. Run Layer B — Spatial-Domain LSB (PNG/BMP/TIFF)
        layer_b = SpatialLSBDetector.analyze(np_rgb, image_format=img_format)

        # 4. Run Layer C — JPEG Frequency-Domain DCT (JPEG/JPG)
        layer_c = JpegDCTDetector.analyze(np_rgb, image_format=img_format)

        # 5. Run Layer D — Metadata & Block Entropy
        layer_d = EntropyMetadataDetector.analyze(pil_img, raw_bytes)

        # 6. Run Layer E — SRM Residual High-Pass Noise
        layer_e = ResidualSRMDetector.analyze(np_rgb, image_format=img_format)

        # 7. Multi-Layer Evidence Fusion & Uncertainty Calibration
        fused = cls._fuse_evidence(
            img_format=img_format,
            dimensions=dimensions,
            layer_a=layer_a,
            layer_b=layer_b,
            layer_c=layer_c,
            layer_d=layer_d,
            layer_e=layer_e
        )

        return fused

    @classmethod
    def _fuse_evidence(
        cls,
        img_format: str,
        dimensions: Dict[str, int],
        layer_a: Dict[str, Any],
        layer_b: Dict[str, Any],
        layer_c: Dict[str, Any],
        layer_d: Dict[str, Any],
        layer_e: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        Calibrated Multi-Layer Fusion Logic:
        - Structural findings (Layer A) such as polyglots and high-entropy appended data
          are definitive container violations (high weight).
        - Format-appropriate statistical detectors (Layer B for PNG, Layer C for JPEG)
          provide physical/frequency evidence.
        - Metadata (Layer D) and Residuals (Layer E) act as corroborating signals.
        """
        evidence_indicators = []

        # Collect evidence from all layers
        for anom in layer_a.get("structural_anomalies", []):
            evidence_indicators.append(f"[Structural] {anom}")

        for anom in layer_b.get("anomalies", []):
            evidence_indicators.append(f"[Spatial LSB] {anom}")

        for anom in layer_c.get("anomalies", []):
            evidence_indicators.append(f"[JPEG DCT] {anom}")

        for anom in layer_d.get("anomalies", []):
            evidence_indicators.append(f"[Metadata/Entropy] {anom}")

        for anom in layer_e.get("anomalies", []):
            evidence_indicators.append(f"[Residual SRM] {anom}")

        # Layer scores
        score_a = layer_a.get("score", 0.0)
        score_b = layer_b.get("score", 0.0) if layer_b.get("is_applicable") else 0.0
        score_c = layer_c.get("score", 0.0) if layer_c.get("is_applicable") else 0.0
        score_d = layer_d.get("score", 0.0)
        score_e = layer_e.get("score", 0.0) if layer_e.get("is_applicable") else 0.0

        # Weights configured by container type
        is_jpeg = img_format.upper() in ["JPEG", "JPG"]
        if is_jpeg:
            # For JPEG: Structural and DCT are primary; Spatial is skipped
            weights = {
                "a": 0.40,
                "b": 0.00,
                "c": 0.35,
                "d": 0.15,
                "e": 0.10
            }
        else:
            # For PNG/BMP/Lossless: Structural and Spatial LSB are primary; DCT is secondary
            weights = {
                "a": 0.35,
                "b": 0.40,
                "c": 0.05,
                "d": 0.10,
                "e": 0.10
            }

        weighted_score = (
            weights["a"] * score_a +
            weights["b"] * score_b +
            weights["c"] * score_c +
            weights["d"] * score_d +
            weights["e"] * score_e
        )

        # High-severity override: Confirmed polyglot or high-entropy appended binary or high-rate LSB
        peak_score = max(score_a, score_b, score_c, score_d)
        if layer_a.get("polyglot_signatures") or (layer_a.get("has_appended_payload") and layer_a.get("is_high_entropy")):
            # Severe structural polyglot override
            fused_score = max(weighted_score, 0.85)
        elif layer_b.get("estimated_embedding_rate", 0.0) >= 0.20 and layer_b.get("rs_detected"):
            # Strong statistical spatial LSB override
            fused_score = max(weighted_score, 0.80)
        elif layer_b.get("rs_detected"):
            fused_score = max(weighted_score, score_b)
        elif layer_d.get("suspicious_metadata_findings"):
            # Concealed script or executable token in metadata override
            fused_score = max(weighted_score, 0.75)
        elif layer_c.get("benford_violation") and layer_c.get("histogram_asymmetry", 0.0) > 0.15:
            # Strong JPEG frequency tampering override
            fused_score = max(weighted_score, 0.75)
        else:
            fused_score = 0.55 * peak_score + 0.45 * weighted_score

        fused_score = round(min(1.0, max(0.0, fused_score)), 3)

        # Categorize Threat Level
        if fused_score >= 0.80:
            threat_level = "CRITICAL"
        elif fused_score >= 0.60:
            threat_level = "HIGH"
        elif fused_score >= 0.35:
            threat_level = "MEDIUM"
        elif fused_score >= 0.15:
            threat_level = "LOW"
        else:
            threat_level = "BENIGN"

        # Calculate Uncertainty Level
        # Uncertainty depends on sample size (resolution) and conflicting detector signals
        total_pixels = dimensions["width"] * dimensions["height"]
        if total_pixels < 10000:
            uncertainty_level = "HIGH"
        elif total_pixels < 100000:
            uncertainty_level = "MEDIUM"
        else:
            # Check detector divergence: if one detector is 0.9 and others are 0.0
            detector_scores = [s for s in [score_a, score_b, score_c, score_d, score_e] if s > 0.0]
            if len(detector_scores) >= 2 and max(detector_scores) - min(detector_scores) > 0.5:
                uncertainty_level = "MEDIUM"
            else:
                uncertainty_level = "LOW"

        # Determine 4-tier verdict
        if fused_score >= 0.50:
            verdict = "SUSPICIOUS"
        elif uncertainty_level == "HIGH" or (fused_score >= 0.30 and uncertainty_level == "MEDIUM"):
            verdict = "INCONCLUSIVE"
        else:
            verdict = "NO_ANOMALY_DETECTED"

        # Human-readable summary
        if fused_score >= 0.70:
            summary = f"{threat_level} Steganographic Threat: Evidence of concealed payload or container manipulation ({len(evidence_indicators)} indicators)."
        elif fused_score >= 0.35:
            summary = f"Elevated Suspicion: Statistical or structural deviations observed ({len(evidence_indicators)} indicators)."
        else:
            summary = "Clean Image: Natural spatial and frequency distributions without detectable steganography."

        return {
            "is_valid_image": True,
            "format": img_format,
            "dimensions": dimensions,
            "threat_score": fused_score,
            "threat_level": threat_level,
            "uncertainty_level": uncertainty_level,
            "verdict": verdict,
            "is_suspicious": fused_score >= 0.50,
            "summary": summary,
            "evidence_indicators": evidence_indicators,
            "layer_findings": {
                "layer_a_structural": layer_a,
                "layer_b_spatial": layer_b,
                "layer_c_jpeg_dct": layer_c,
                "layer_d_metadata_entropy": layer_d,
                "layer_e_residual_srm": layer_e
            },
            "known_blind_spots": cls.KNOWN_BLIND_SPOTS
        }

    @classmethod
    def _empty_result(cls, reason: str) -> Dict[str, Any]:
        return {
            "is_valid_image": False,
            "format": None,
            "dimensions": None,
            "threat_score": 0.0,
            "threat_level": "BENIGN",
            "uncertainty_level": "HIGH",
            "verdict": "ANALYSIS_FAILED",
            "is_suspicious": False,
            "summary": reason,
            "evidence_indicators": [],
            "layer_findings": {},
            "known_blind_spots": cls.KNOWN_BLIND_SPOTS
        }
