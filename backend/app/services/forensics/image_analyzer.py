import io
import math
import logging
from typing import Dict, Any, List, Optional, Tuple
from PIL import Image
import numpy as np

from app.services.forensics.url_analyzer import URLAnalyzer

logger = logging.getLogger(__name__)

class ImageForensicsService:
    """
    Multi-Vector Image Forensics & Quishing Detection Service:
    1. QR-Code Detection & Payload Analysis (Quishing Defense):
       - Uses OpenCV QRCodeDetector with fallback to pyzbar
       - Decodes payloads from attachments and inline HTML graphics
       - Passes extracted URLs through static URLAnalyzer
       - Prevents blanket false positives by scoring QR payload threat level
    2. Optical Character Recognition (OCR):
       - Uses EasyOCR engine on CPU with memory & size safeguards
       - Extracts visible text from screenshots, fake invoices, and locked alerts
       - Preserves provenance (source: 'ocr_attachment' vs 'body')
    3. Steganography & Polyglot Payload Boundary:
       - Detects appended trailing data beyond standard image EOF markers (JPEG, PNG, GIF)
       - Evaluates trailing payload Shannon entropy for cloaked executables / archives
       - Clearly scoped as structural anomaly detection, avoiding pseudo-scientific claims
    """

    MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB limit
    MAX_IMAGE_DIMENSION = 2048         # Resize images larger than 2048x2048 for CPU safety
    
    _ocr_reader = None

    @classmethod
    def _get_ocr_reader(cls):
        """Lazy-loaded EasyOCR reader singleton"""
        if cls._ocr_reader is None:
            try:
                import easyocr
                logger.info("Initializing EasyOCR reader engine (English, CPU)...")
                cls._ocr_reader = easyocr.Reader(['en'], gpu=False, verbose=False)
            except Exception as e:
                logger.warning(f"EasyOCR initialization failed: {e}. OCR disabled.")
                cls._ocr_reader = False
        return cls._ocr_reader if cls._ocr_reader is not False else None

    @classmethod
    def analyze_image(
        cls,
        image_bytes: bytes,
        source_name: str = "image",
        enable_ocr: bool = True
    ) -> Dict[str, Any]:
        """
        Executes complete forensic inspection on raw image bytes.
        Returns QR findings, OCR extracted text, and steganographic structural checks.
        """
        result = {
            "source_name": source_name,
            "size_bytes": len(image_bytes),
            "is_valid_image": False,
            "format": None,
            "dimensions": None,
            "qr_codes": [],
            "ocr_text": "",
            "ocr_urls": [],
            "ocr_confidence": 0.0,
            "steganography_findings": [],
            "steganalysis_report": None,
            "risk_score": 0.0,
            "risk_indicators": []
        }

        if not image_bytes or len(image_bytes) == 0:
            return result

        if len(image_bytes) > cls.MAX_FILE_SIZE:
            result["risk_indicators"].append("Image file exceeds maximum inspection size (10MB limit)")
            return result

        # 1. Image Validation & Metadata
        try:
            pil_img = Image.open(io.BytesIO(image_bytes))
            result["is_valid_image"] = True
            result["format"] = pil_img.format
            result["dimensions"] = {"width": pil_img.width, "height": pil_img.height}
        except Exception as e:
            logger.debug(f"File {source_name} is not a valid decodable image: {e}")
            # Still run structural and polyglot steganalysis on unparsed bytes
            cls._check_steganography_markers(image_bytes, result, source_name=source_name)
            cls._compute_image_risk(result)
            return result

        # Downscale oversized images to prevent denial-of-service / memory exhaustion
        if pil_img.width > cls.MAX_IMAGE_DIMENSION or pil_img.height > cls.MAX_IMAGE_DIMENSION:
            pil_img.thumbnail((cls.MAX_IMAGE_DIMENSION, cls.MAX_IMAGE_DIMENSION), Image.Resampling.LANCZOS)

        # Convert to RGB numpy array for OpenCV & EasyOCR
        rgb_img = pil_img.convert("RGB")
        np_img = np.array(rgb_img)

        # 2. QR Code Detection & Quishing Analysis
        cls._detect_qr_codes(np_img, pil_img, source_name, result)

        # 3. OCR Text Extraction
        if enable_ocr:
            cls._extract_ocr_text(np_img, source_name, result)

        # 4. Multi-Layer Steganalysis & Polyglot Forensic Engine
        cls._check_steganography_markers(image_bytes, result, source_name=source_name)

        # 5. Calculate Aggregate Image Risk Score
        cls._compute_image_risk(result)

        return result

    @classmethod
    def _detect_qr_codes(cls, np_img: np.ndarray, pil_img: Image.Image, source_name: str, result: Dict[str, Any]):
        """Detects and decodes QR codes using OpenCV with fallback to pyzbar"""
        decoded_payloads = []

        # A. Primary: OpenCV QRCodeDetector
        try:
            import cv2
            detector = cv2.QRCodeDetector()
            # multi-detection
            retval, decoded_info, points, _ = detector.detectAndDecodeMulti(np_img)
            if retval:
                for text in decoded_info:
                    if text and text.strip():
                        decoded_payloads.append(text.strip())

            # Fallback to single detection if multi returned nothing
            if not decoded_payloads:
                text, points, _ = detector.detectAndDecode(np_img)
                if text and text.strip():
                    decoded_payloads.append(text.strip())
        except Exception as e:
            logger.debug(f"OpenCV QR detection error on {source_name}: {e}")

        # B. Secondary Fallback: pyzbar if available and OpenCV missed it
        if not decoded_payloads:
            try:
                from pyzbar.pyzbar import decode as pyzbar_decode
                barcodes = pyzbar_decode(pil_img)
                for b in barcodes:
                    if b.type == "QRCODE":
                        text = b.data.decode("utf-8", errors="replace").strip()
                        if text:
                            decoded_payloads.append(text)
            except Exception:
                pass

        # Deduplicate payloads
        unique_payloads = list(dict.fromkeys(decoded_payloads))

        for payload in unique_payloads:
            qr_finding = {
                "source": source_name,
                "payload": payload,
                "is_url": False,
                "url_analysis": None,
                "risk_score": 0.0,
                "risk_indicators": []
            }

            if payload.startswith(("http://", "https://")):
                qr_finding["is_url"] = True
                url_eval = URLAnalyzer.analyze_url(payload)
                qr_finding["url_analysis"] = url_eval
                qr_finding["risk_score"] = url_eval["risk_score"]

                if url_eval["is_suspicious"]:
                    result["risk_indicators"].append(
                        f"Quishing Threat in '{source_name}': QR code contains high-risk URL targeting {url_eval['domain']}"
                    )
                else:
                    result["risk_indicators"].append(
                        f"Benign QR Code in '{source_name}': points to verified/low-risk URL ({url_eval['defanged']})"
                    )
            else:
                # Text payload (vCard, plain text, credentials)
                result["risk_indicators"].append(
                    f"QR Code in '{source_name}': contains non-URL text payload ({payload[:60]}...)"
                )

            result["qr_codes"].append(qr_finding)

    @classmethod
    def _extract_ocr_text(cls, np_img: np.ndarray, source_name: str, result: Dict[str, Any]):
        """Extracts visible text using EasyOCR and inspects for embedded phishing signals"""
        reader = cls._get_ocr_reader()
        if not reader:
            return

        try:
            ocr_results = reader.readtext(np_img)
            text_lines = []
            confidences = []

            for (bbox, text, conf) in ocr_results:
                clean_t = text.strip()
                if clean_t:
                    text_lines.append(clean_t)
                    confidences.append(float(conf))

            if text_lines:
                extracted_text = " ".join(text_lines)
                avg_conf = round(float(np.mean(confidences)), 3) if confidences else 0.0

                result["ocr_text"] = extracted_text
                result["ocr_confidence"] = avg_conf

                # Scan extracted text for embedded URLs
                from app.services.parser.email_parser import EmailParser
                extracted_urls = EmailParser.URL_REGEX.findall(extracted_text)
                analyzed_ocr_urls = []
                for u in set(extracted_urls):
                    u_clean = u.strip(".,;:()<>[]\"'")
                    u_eval = URLAnalyzer.analyze_url(u_clean)
                    analyzed_ocr_urls.append(u_eval)
                    if u_eval["is_suspicious"]:
                        result["risk_indicators"].append(
                            f"OCR Phishing Indicator in '{source_name}': Image text contains suspicious URL ({u_eval['defanged']})"
                        )

                result["ocr_urls"] = analyzed_ocr_urls

                # Check for critical phishing lure phrases in image text
                lower_text = extracted_text.lower()
                phish_phrases = [
                    "password expire", "verify your account", "account suspended",
                    "urgent action required", "unauthorized login", "scan qr code",
                    "wire transfer", "bank payment", "gift card", "mfa reset"
                ]
                matched_phrases = [p for p in phish_phrases if p in lower_text]
                
                # Targeted credential theft / extortion pairings
                has_cred_theft_pairing = (
                    ("password" in lower_text and any(k in lower_text for k in ["expire", "expiry", "reset", "stolen"])) or
                    ("account" in lower_text and any(k in lower_text for k in ["suspended", "locked", "disabled", "compromised"])) or
                    ("urgent" in lower_text and any(k in lower_text for k in ["action required", "wire", "transfer"]))
                )

                if matched_phrases or has_cred_theft_pairing:
                    indicators = matched_phrases if matched_phrases else ["credential threat pairing"]
                    result["risk_indicators"].append(
                        f"OCR Phishing Lure in '{source_name}': Detected credential/BEC lure pattern ({', '.join(indicators)})"
                    )

        except Exception as e:
            logger.warning(f"Error executing OCR on {source_name}: {e}")

    @classmethod
    def _check_steganography_markers(cls, raw_bytes: bytes, result: Dict[str, Any], source_name: str = "image"):
        """
        Defensible Multi-Layer Steganalysis & Appended Polyglot Payload Detection:
        Delegates to SteganalysisEngine (Layers A through E):
        - Layer A: Structural boundary & Polyglot container inspection
        - Layer B: Spatial-domain LSB analysis (Chi-Square & SPA)
        - Layer C: JPEG Frequency-domain DCT & Benford analysis
        - Layer D: Metadata & Localized sliding-window block entropy
        - Layer E: Spatial Rich Model (SRM) high-pass noise residuals
        """
        from app.services.forensics.steganography.engine import SteganalysisEngine
        
        stego_report = SteganalysisEngine.analyze(raw_bytes, filename=source_name)
        result["steganalysis_report"] = stego_report

        findings = []

        # 1. Structural layer backward-compatible format check
        layer_a = stego_report.get("layer_findings", {}).get("layer_a_structural", {})
        if layer_a.get("has_appended_payload"):
            fmt = layer_a.get("detected_format") or result.get("format", "UNKNOWN")
            trailing_len = layer_a.get("trailing_bytes", 0)
            entropy = layer_a.get("trailing_entropy", 0.0)
            is_high_entropy = layer_a.get("is_high_entropy", False)
            findings.append({
                "type": "appended_trailing_payload",
                "format": fmt,
                "trailing_bytes": trailing_len,
                "entropy": entropy,
                "is_high_entropy": is_high_entropy,
                "description": f"Detected {trailing_len} bytes appended beyond {fmt} boundary (Entropy: {entropy:.2f}/8.0)"
            })

        # 2. Collect additional layer anomalies into findings
        layer_b = stego_report.get("layer_findings", {}).get("layer_b_spatial", {})
        if layer_b.get("is_applicable") and (layer_b.get("chi_square_detected") or layer_b.get("spa_detected")):
            findings.append({
                "type": "spatial_lsb_steganography",
                "format": result.get("format", "PNG"),
                "estimated_rate": layer_b.get("estimated_embedding_rate", 0.0),
                "chi_square_detected": layer_b.get("chi_square_detected", False),
                "description": f"Spatial LSB Steganography detected (est. embedding rate: {layer_b.get('estimated_embedding_rate', 0.0) * 100:.1f}%)"
            })

        layer_c = stego_report.get("layer_findings", {}).get("layer_c_jpeg_dct", {})
        if layer_c.get("is_applicable") and layer_c.get("benford_violation"):
            findings.append({
                "type": "jpeg_frequency_tampering",
                "format": "JPEG",
                "benford_chi2": layer_c.get("benford_chi2", 0.0),
                "description": f"JPEG DCT frequency distortion violating Benford's Law (chi2: {layer_c.get('benford_chi2', 0.0)})"
            })

        layer_d = stego_report.get("layer_findings", {}).get("layer_d_metadata_entropy", {})
        if layer_d.get("suspicious_metadata_findings"):
            findings.append({
                "type": "metadata_payload",
                "format": result.get("format", "UNKNOWN"),
                "details": layer_d.get("suspicious_metadata_findings"),
                "description": f"Concealed script/base64 payload in metadata ({len(layer_d.get('suspicious_metadata_findings'))} items)"
            })

        result["steganography_findings"] = findings

        # Append unified evidence indicators to result risk indicators
        for ind in stego_report.get("evidence_indicators", []):
            if ind not in result["risk_indicators"]:
                result["risk_indicators"].append(f"Steganography: {ind}")

    @classmethod
    def _calculate_entropy(cls, data: bytes) -> float:
        """Calculates Shannon entropy (0.0 to 8.0) of byte slice"""
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        total = len(data)
        entropy = 0.0
        for count in counts:
            if count > 0:
                p = count / total
                entropy -= p * math.log2(p)
        return round(entropy, 3)

    @classmethod
    def _compute_image_risk(cls, result: Dict[str, Any]):
        """Calculates normalized image risk score (0.0 to 1.0) based on observed findings"""
        risk = 0.0

        # QR Codes: only risky if the decoded URL is malicious
        for qr in result.get("qr_codes", []):
            if qr.get("is_url") and qr.get("url_analysis"):
                risk = max(risk, qr["url_analysis"].get("risk_score", 0.0))
            elif not qr.get("is_url"):
                # Neutral non-url payload
                risk = max(risk, 0.10)

        # OCR: Risky URLs or matched phishing keywords
        for u in result.get("ocr_urls", []):
            risk = max(risk, u.get("risk_score", 0.0))

        if any("OCR Phishing Lure" in ind for ind in result.get("risk_indicators", [])):
            risk = max(risk, 0.65)

        # Stego: Incorporate multi-layer SteganalysisEngine threat score directly
        if result.get("steganalysis_report"):
            risk = max(risk, result["steganalysis_report"].get("threat_score", 0.0))

        # Backward compatibility check for steganography_findings
        for s in result.get("steganography_findings", []):
            if s.get("is_high_entropy"):
                risk = max(risk, 0.85)
            elif s.get("type") == "appended_trailing_payload":
                risk = max(risk, 0.35)

        result["risk_score"] = min(1.0, round(risk, 2))
