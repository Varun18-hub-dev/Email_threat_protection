import hashlib
from typing import Dict, Any, List

class AttachmentAnalyzer:
    """
    Forensic Attachment Analyzer:
    - SHA-256 and MD5 cryptographic hashing
    - File extension risk profiling
    - Double extension disguise detection (e.g., invoice.pdf.exe)
    - Macro-enabled Office and executable payload flagging
    """

    DANGEROUS_EXTENSIONS = {
        "exe", "scr", "bat", "vbs", "js", "cmd", "iso", "hta", "wsf", "jar",
        "ps1", "vbe", "dll", "msi", "pif", "reg", "lnk", "cpl"
    }

    MACRO_EXTENSIONS = {
        "docm", "xlsm", "pptm", "dotm", "xltm"
    }

    ARCHIVE_EXTENSIONS = {
        "zip", "rar", "7z", "tar", "gz", "bz2", "xz"
    }

    @classmethod
    def analyze_attachment(cls, filename: str, mime_type: str, data_bytes: bytes) -> Dict[str, Any]:
        size_bytes = len(data_bytes)
        sha256 = hashlib.sha256(data_bytes).hexdigest() if data_bytes else ""
        md5 = hashlib.md5(data_bytes).hexdigest() if data_bytes else ""

        lower_name = filename.lower()
        parts = lower_name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""

        risk_score = 0.0
        risk_indicators = []
        is_suspicious = False

        # 1. Double extension detection
        if len(parts) > 2:
            second_last = parts[-2]
            if ext in cls.DANGEROUS_EXTENSIONS and second_last in ["pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "png"]:
                risk_indicators.append(f"Deceptive double extension detected: .{second_last}.{ext}")
                risk_score += 0.85
                is_suspicious = True

        # 2. Executable / script extension
        if ext in cls.DANGEROUS_EXTENSIONS:
            risk_indicators.append(f"High-risk executable or script format: .{ext}")
            risk_score += 0.80
            is_suspicious = True

        # 3. Macro-enabled document
        elif ext in cls.MACRO_EXTENSIONS:
            risk_indicators.append(f"Macro-enabled document format: .{ext}")
            risk_score += 0.50
            is_suspicious = True

        # 4. Hidden or suspicious archive
        elif ext in cls.ARCHIVE_EXTENSIONS:
            risk_indicators.append(f"Compressed archive container: .{ext} (may contain cloaked executables)")
            risk_score += 0.25

        # 5. Zero byte or extremely large attachment anomaly
        if size_bytes == 0:
            risk_indicators.append("Empty attachment (0 bytes)")
        elif size_bytes > 25 * 1024 * 1024:
            risk_indicators.append("Unusually large attachment (>25MB)")

        # 6. Image Forensics (QR Quishing, Stego, Structural Checks)
        is_image = ext in ["png", "jpg", "jpeg", "bmp", "webp", "gif"] or "image" in (mime_type or "").lower()
        image_metadata = None
        if is_image and data_bytes:
            try:
                from app.services.forensics.image_analyzer import ImageForensicsService
                img_eval = ImageForensicsService.analyze_image(data_bytes, source_name=filename, enable_ocr=False)
                image_metadata = {
                    "is_valid_image": img_eval.get("is_valid_image"),
                    "format": img_eval.get("format"),
                    "dimensions": img_eval.get("dimensions"),
                    "qr_count": len(img_eval.get("qr_codes", [])),
                    "stego_anomalies": len(img_eval.get("steganography_findings", [])),
                    "steganography": img_eval.get("steganalysis_report")
                }
                if img_eval.get("risk_score", 0.0) > 0.0:
                    risk_score = max(risk_score, img_eval["risk_score"])
                    is_suspicious = is_suspicious or (img_eval["risk_score"] >= 0.5)
                for ind in img_eval.get("risk_indicators", []):
                    risk_indicators.append(ind)
            except Exception:
                pass

        return {
            "name": filename,
            "mime_type": mime_type,
            "size_bytes": size_bytes,
            "sha256": sha256,
            "md5": md5,
            "extension": ext,
            "is_suspicious": is_suspicious,
            "risk_score": min(1.0, round(risk_score, 2)),
            "risk_indicators": risk_indicators,
            "image_metadata": image_metadata
        }
