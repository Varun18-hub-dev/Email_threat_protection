import math
import struct
import zlib
import logging
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger(__name__)

class StructuralDetector:
    """
    Layer A — Structural Forensics:
    - Detects appended payload data beyond valid image format boundaries (EOF/EOI/IEND/Trailer).
    - Validates file format container structures (PNG chunk CRCs, chunk order, BMP header offsets).
    - Scans for embedded polyglot signatures (ZIP, PE/DLL, ELF, 7z, RAR, PDF, scripts).
    - Calculates trailing payload entropy to distinguish compressed/encrypted blobs from padding.
    """

    POLYGLOT_SIGNATURES = [
        (b"PK\x03\x04", "ZIP / OOXML Archive"),
        (b"PK\x05\x06", "Empty/End of ZIP Archive"),
        (b"MZ", "PE Windows Executable / DLL"),
        (b"\x7fELF", "ELF Linux Executable"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive"),
        (b"Rar!\x1a\x07\x00", "RAR v4 Archive"),
        (b"Rar!\x1a\x07\x01\x00", "RAR v5 Archive"),
        (b"%PDF-", "Adobe PDF Document"),
        (b"\x1f\x8b\x08", "GZIP Compressed Archive"),
        (b"BZh", "BZIP2 Compressed Archive"),
        (b"<?php", "PHP Web Shell / Script"),
        (b"<script", "HTML / JavaScript Payload"),
        (b"powershell", "PowerShell Script Invocation"),
    ]

    @classmethod
    def analyze(cls, raw_bytes: bytes) -> Dict[str, Any]:
        """
        Executes structural container validation and boundary inspection.
        """
        result = {
            "layer": "Layer A — Structural Forensics",
            "detected_format": "UNKNOWN",
            "is_valid_structure": True,
            "has_appended_payload": False,
            "trailing_bytes": 0,
            "trailing_entropy": 0.0,
            "is_high_entropy": False,
            "polyglot_signatures": [],
            "structural_anomalies": [],
            "score": 0.0,
            "confidence": 0.95,
            "summary": "Container structure conforms to format standards."
        }

        if not raw_bytes or len(raw_bytes) < 8:
            result["is_valid_structure"] = False
            result["structural_anomalies"].append("Truncated or empty file stream (< 8 bytes)")
            result["score"] = 0.5
            result["summary"] = "File too small to evaluate container boundaries."
            return result

        # 1. Format-specific structural validation
        if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            result["detected_format"] = "PNG"
            cls._inspect_png_structure(raw_bytes, result)
        elif raw_bytes.startswith(b"\xff\xd8"):
            result["detected_format"] = "JPEG"
            cls._inspect_jpeg_structure(raw_bytes, result)
        elif raw_bytes.startswith(b"BM"):
            result["detected_format"] = "BMP"
            cls._inspect_bmp_structure(raw_bytes, result)
        elif raw_bytes.startswith((b"GIF87a", b"GIF89a")):
            result["detected_format"] = "GIF"
            cls._inspect_gif_structure(raw_bytes, result)
        elif len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
            result["detected_format"] = "WEBP"
            cls._inspect_webp_structure(raw_bytes, result)
        else:
            result["detected_format"] = "UNSUPPORTED"
            # Still scan for trailing polyglots in unknown blobs
            cls._scan_polyglot_signatures(raw_bytes, result)

        # Compute Layer A anomaly score
        cls._compute_layer_score(result)
        return result

    @classmethod
    def _inspect_png_structure(cls, raw: bytes, result: Dict[str, Any]):
        """Parses PNG chunks, verifies CRCs, and detects post-IEND appended data."""
        pos = 8
        found_ihdr = False
        found_iend = False
        total_len = len(raw)

        while pos + 8 <= total_len:
            try:
                length, chunk_type = struct.unpack(">I4s", raw[pos:pos + 8])
            except struct.error:
                result["structural_anomalies"].append(f"Corrupt PNG chunk header at offset {pos}")
                result["is_valid_structure"] = False
                break

            pos += 8
            if pos + length + 4 > total_len:
                result["structural_anomalies"].append(
                    f"Truncated PNG chunk {chunk_type.decode('latin1', errors='replace')}: "
                    f"expected {length} bytes data + 4 bytes CRC, but file ends prematurely."
                )
                result["is_valid_structure"] = False
                break

            chunk_data = raw[pos:pos + length]
            expected_crc = struct.unpack(">I", raw[pos + length:pos + length + 4])[0]
            pos += length + 4

            # Verify CRC32
            actual_crc = zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF
            if actual_crc != expected_crc:
                result["structural_anomalies"].append(
                    f"PNG CRC-32 mismatch in chunk {chunk_type.decode('latin1', errors='replace')} "
                    f"(expected {hex(expected_crc)}, calculated {hex(actual_crc)})"
                )
                result["is_valid_structure"] = False

            if not found_ihdr:
                if chunk_type == b"IHDR":
                    found_ihdr = True
                else:
                    result["structural_anomalies"].append("PNG does not start with required IHDR chunk")
                    result["is_valid_structure"] = False

            if chunk_type == b"IEND":
                found_iend = True
                # Check for post-IEND appended data
                if pos < total_len:
                    trailing_len = total_len - pos
                    if trailing_len > 16:  # ignore trivial alignment bytes
                        trailing_data = raw[pos:]
                        result["has_appended_payload"] = True
                        result["trailing_bytes"] = trailing_len
                        entropy = cls.calculate_entropy(trailing_data)
                        result["trailing_entropy"] = entropy
                        result["is_high_entropy"] = entropy >= 7.0
                        cls._scan_polyglot_signatures(trailing_data, result)
                        result["structural_anomalies"].append(
                            f"Detected {trailing_len} trailing bytes appended beyond PNG IEND chunk (Entropy: {entropy:.2f}/8.0)"
                        )
                break

        if not found_iend and result["is_valid_structure"]:
            result["structural_anomalies"].append("Missing PNG IEND terminating chunk")

    @classmethod
    def _inspect_jpeg_structure(cls, raw: bytes, result: Dict[str, Any]):
        """Parses JPEG segments and detects data beyond EOI marker."""
        total_len = len(raw)
        eoi_idx = raw.rfind(b"\xff\xd9")

        if eoi_idx == -1:
            result["structural_anomalies"].append("Missing standard JPEG EOI (0xFFD9) terminating marker")
            result["is_valid_structure"] = False
            return

        if eoi_idx + 2 < total_len:
            trailing_len = total_len - (eoi_idx + 2)
            if trailing_len > 16:
                trailing_data = raw[eoi_idx + 2:]
                result["has_appended_payload"] = True
                result["trailing_bytes"] = trailing_len
                entropy = cls.calculate_entropy(trailing_data)
                result["trailing_entropy"] = entropy
                result["is_high_entropy"] = entropy >= 7.0
                cls._scan_polyglot_signatures(trailing_data, result)
                result["structural_anomalies"].append(
                    f"Detected {trailing_len} trailing bytes appended beyond JPEG EOI marker (Entropy: {entropy:.2f}/8.0)"
                )

        # Scan for suspicious embedded JPEG markers or multiple SOI markers
        second_soi = raw.find(b"\xff\xd8", 2)
        if second_soi != -1 and second_soi < eoi_idx:
            result["structural_anomalies"].append(f"Duplicate JPEG SOI header found at offset {second_soi} (embedded image container)")

    @classmethod
    def _inspect_bmp_structure(cls, raw: bytes, result: Dict[str, Any]):
        """Validates BMP header file size, reserved fields, and offset pointers."""
        total_len = len(raw)
        if total_len < 14:
            result["structural_anomalies"].append("Truncated BMP header (< 14 bytes)")
            result["is_valid_structure"] = False
            return

        try:
            magic, bf_size, res1, res2, bf_off_bits = struct.unpack("<2sIIII", raw[:18][:14] + b"\x00\x00")
            # Unpack standard 14-byte BITMAPFILEHEADER
            magic, bf_size, res1, res2, bf_off_bits = struct.unpack("<2sIHHI", raw[:14])
        except struct.error:
            result["structural_anomalies"].append("Failed to decode BMP file header")
            return

        # Check reserved fields: standard BMP requires res1 == 0 and res2 == 0
        if res1 != 0 or res2 != 0:
            result["structural_anomalies"].append(
                f"Non-standard BMP reserved fields (res1={res1}, res2={res2}) — common steganography signature"
            )

        # Check declared file size vs actual length
        if bf_size > 0 and total_len > bf_size + 32:
            trailing_len = total_len - bf_size
            trailing_data = raw[bf_size:]
            result["has_appended_payload"] = True
            result["trailing_bytes"] = trailing_len
            entropy = cls.calculate_entropy(trailing_data)
            result["trailing_entropy"] = entropy
            result["is_high_entropy"] = entropy >= 7.0
            cls._scan_polyglot_signatures(trailing_data, result)
            result["structural_anomalies"].append(
                f"Detected {trailing_len} bytes past declared BMP header size {bf_size} (Entropy: {entropy:.2f}/8.0)"
            )
        elif bf_size > total_len:
            result["structural_anomalies"].append(f"Truncated BMP: declared size {bf_size} exceeds actual bytes {total_len}")

    @classmethod
    def _inspect_gif_structure(cls, raw: bytes, result: Dict[str, Any]):
        """Detects trailing data past GIF 0x3B trailer."""
        total_len = len(raw)
        trailer_idx = raw.rfind(b"\x3b")
        if trailer_idx != -1 and trailer_idx + 1 < total_len:
            trailing_len = total_len - (trailer_idx + 1)
            if trailing_len > 16:
                trailing_data = raw[trailer_idx + 1:]
                result["has_appended_payload"] = True
                result["trailing_bytes"] = trailing_len
                entropy = cls.calculate_entropy(trailing_data)
                result["trailing_entropy"] = entropy
                result["is_high_entropy"] = entropy >= 7.0
                cls._scan_polyglot_signatures(trailing_data, result)
                result["structural_anomalies"].append(
                    f"Detected {trailing_len} trailing bytes beyond GIF trailer 0x3B (Entropy: {entropy:.2f}/8.0)"
                )

    @classmethod
    def _inspect_webp_structure(cls, raw: bytes, result: Dict[str, Any]):
        """Validates RIFF header size for WebP images."""
        total_len = len(raw)
        if total_len < 12:
            return
        riff_size = struct.unpack("<I", raw[4:8])[0]
        expected_len = riff_size + 8
        if total_len > expected_len + 32:
            trailing_len = total_len - expected_len
            trailing_data = raw[expected_len:]
            result["has_appended_payload"] = True
            result["trailing_bytes"] = trailing_len
            entropy = cls.calculate_entropy(trailing_data)
            result["trailing_entropy"] = entropy
            result["is_high_entropy"] = entropy >= 7.0
            cls._scan_polyglot_signatures(trailing_data, result)
            result["structural_anomalies"].append(
                f"Detected {trailing_len} trailing bytes beyond RIFF declared WebP boundary (Entropy: {entropy:.2f}/8.0)"
            )

    @classmethod
    def _scan_polyglot_signatures(cls, data: bytes, result: Dict[str, Any]):
        """Scans for embedded archive or executable magic headers."""
        for sig, name in cls.POLYGLOT_SIGNATURES:
            idx = data.find(sig)
            if idx != -1:
                sig_info = {
                    "signature_type": name,
                    "offset": idx,
                    "description": f"Found embedded {name} signature at relative offset +{idx}"
                }
                result["polyglot_signatures"].append(sig_info)
                result["structural_anomalies"].append(f"Polyglot Indicator: Embedded {name} located at offset +{idx}")

    @classmethod
    def calculate_entropy(cls, data: bytes) -> float:
        """Calculates Shannon entropy in bits per byte (0.0 to 8.0)."""
        if not data:
            return 0.0
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        total = len(data)
        entropy = 0.0
        for c in counts:
            if c > 0:
                p = c / total
                entropy -= p * math.log2(p)
        return round(entropy, 3)

    @classmethod
    def _compute_layer_score(cls, result: Dict[str, Any]):
        """Scores structural risk from 0.0 (clean) to 1.0 (weaponized/polyglot)."""
        score = 0.0
        if result["polyglot_signatures"]:
            # Embedded executable or archive is a severe structural indicator
            score = max(score, 0.90)
        elif result["has_appended_payload"]:
            if result["is_high_entropy"]:
                # High entropy appended data indicates encrypted/compressed binary
                score = max(score, 0.85)
            else:
                # Low entropy trailing data (e.g. script / comments)
                score = max(score, 0.50)
        elif not result["is_valid_structure"]:
            score = max(score, 0.40)

        result["score"] = round(min(1.0, score), 3)
        if result["score"] >= 0.80:
            result["summary"] = "Critical structural anomaly: Confirmed polyglot or high-entropy appended payload."
        elif result["score"] >= 0.40:
            result["summary"] = "Moderate structural anomaly: Container format inconsistency or trailing bytes."
        else:
            result["summary"] = "Container structure is intact with standard format boundaries."
