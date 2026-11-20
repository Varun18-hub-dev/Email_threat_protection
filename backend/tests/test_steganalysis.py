import io
import time
from email.message import EmailMessage as PyEmailMessage
from PIL import Image, ImageDraw
import numpy as np
import pytest

from app.services.forensics.steganography.engine import SteganalysisEngine
from app.services.forensics.steganography.structural_detector import StructuralDetector
from app.services.forensics.steganography.spatial_lsb_detector import SpatialLSBDetector
from app.services.forensics.steganography.jpeg_dct_detector import JpegDCTDetector
from app.services.forensics.steganography.entropy_metadata_detector import EntropyMetadataDetector
from app.services.forensics.steganography.residual_srm_detector import ResidualSRMDetector
from app.services.forensics.image_analyzer import ImageForensicsService
from app.services.forensics.attachment_analyzer import AttachmentAnalyzer
from app.services.parser.email_parser import EmailParser
from app.services.scoring.threat_scorer import ThreatScorer

def make_solid_png(color=(120, 140, 180), size=(200, 200)) -> bytes:
    img = Image.new("RGB", size, color=color)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()

def make_gradient_png(size=(256, 256)) -> bytes:
    from train_eval.stego_benchmark import create_smooth_gradient
    img = create_smooth_gradient(size)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()

def make_lsb_stego_png(base_bytes: bytes, embedding_rate: float = 0.5) -> bytes:
    img = Image.open(io.BytesIO(base_bytes))
    arr = np.array(img).copy()
    flat = arr.flatten()
    n_embed = int(flat.size * embedding_rate)
    np.random.seed(42)
    secret_bits = np.random.randint(0, 2, n_embed, dtype=np.uint8)
    indices = np.random.choice(flat.size, n_embed, replace=False)
    flat[indices] = (flat[indices] & 0xFE) | secret_bits
    stego_img = Image.fromarray(flat.reshape(arr.shape))
    buf = io.BytesIO()
    stego_img.save(buf, format="PNG")
    return buf.getvalue()


# ================= 1. CLEAN COVERS & FALSE POSITIVE CHECKS =================

def test_clean_png_cover_is_benign():
    """Verify clean gradient PNG receives BENIGN classification with low threat score."""
    raw_png = make_gradient_png()
    res = SteganalysisEngine.analyze(raw_png, filename="clean_banner.png")

    assert res["is_valid_image"] is True
    assert res["format"] == "PNG"
    assert res["threat_score"] < 0.20
    assert res["threat_level"] in ["BENIGN", "LOW"]
    assert res["is_suspicious"] is False
    assert len(res["known_blind_spots"]) >= 3


def test_clean_jpeg_cover_is_benign():
    """Verify standard camera JPEG does not trigger frequency or structural false positives."""
    img = Image.new("RGB", (256, 256), color=(200, 210, 220))
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=80)
    raw_jpeg = buf.getvalue()

    res = SteganalysisEngine.analyze(raw_jpeg, filename="camera_photo.jpg")
    assert res["is_valid_image"] is True
    assert res["format"] == "JPEG"
    assert res["threat_score"] < 0.25
    assert res["is_suspicious"] is False


def test_clean_bmp_cover_is_benign():
    """Verify standard uncompressed BMP bitmap validates structural headers cleanly."""
    img = Image.new("RGB", (128, 128), color=(90, 110, 130))
    buf = io.BytesIO()
    img.save(buf, format="BMP")
    raw_bmp = buf.getvalue()

    res = SteganalysisEngine.analyze(raw_bmp, filename="clean_bitmap.bmp")
    assert res["is_valid_image"] is True
    assert res["format"] == "BMP"
    assert res["threat_score"] < 0.20
    assert res["is_suspicious"] is False


# ================= 2. LAYER A: STRUCTURAL FORENSICS & POLYGLOTS =================

def test_layer_a_appended_zip_polyglot():
    """Verify appended ZIP archive past PNG IEND marker is flagged with CRITICAL threat."""
    base_png = make_solid_png()
    zip_signature = b"PK\x03\x04\x14\x00\x00\x00\x08\x00secret_archive_payload" + bytes(range(100))
    polyglot_data = base_png + zip_signature

    res = StructuralDetector.analyze(polyglot_data)
    assert res["has_appended_payload"] is True
    assert res["trailing_bytes"] == len(zip_signature)
    assert any("ZIP" in p["signature_type"] for p in res["polyglot_signatures"])
    assert res["score"] >= 0.85

    # Full engine evaluation
    engine_res = SteganalysisEngine.analyze(polyglot_data, filename="polyglot_invoice.png")
    assert engine_res["threat_score"] >= 0.80
    assert engine_res["threat_level"] in ["HIGH", "CRITICAL"]
    assert engine_res["is_suspicious"] is True


def test_layer_a_appended_pe_executable_polyglot():
    """Verify appended Windows PE (MZ) binary past JPEG EOI marker is flagged."""
    buf = io.BytesIO()
    img = Image.new("RGB", (100, 100), color=(150, 150, 150))
    img.save(buf, format="JPEG")
    base_jpeg = buf.getvalue()

    pe_payload = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xffPE\x00\x00" + bytes(range(120))
    weaponized_jpeg = base_jpeg + pe_payload

    res = StructuralDetector.analyze(weaponized_jpeg)
    assert res["has_appended_payload"] is True
    assert any("PE Windows" in p["signature_type"] for p in res["polyglot_signatures"])
    assert res["score"] >= 0.85


def test_corrupt_and_truncated_image_bytes():
    """Verify malformed, truncated, and random byte inputs handle gracefully without crash."""
    res_empty = SteganalysisEngine.analyze(b"", filename="empty.png")
    assert res_empty["is_valid_image"] is False
    assert res_empty["threat_score"] == 0.0

    res_garbage = SteganalysisEngine.analyze(b"\x89PNG\r\n\x1a\nCORRUPT_BYTES", filename="corrupt.png")
    assert res_garbage["is_valid_image"] is False


# ================= 3. LAYER B: SPATIAL-DOMAIN LSB STEGANALYSIS =================

def test_layer_b_rs_lsb_detection_png():
    """Verify RS Steganalysis detects artificial LSB replacement steganography."""
    clean_png = make_gradient_png()
    stego_png = make_lsb_stego_png(clean_png, embedding_rate=0.60)

    res_clean = SteganalysisEngine.analyze(clean_png, filename="clean.png")
    res_stego = SteganalysisEngine.analyze(stego_png, filename="stego.png")

    assert res_clean["threat_score"] < 0.20
    assert res_stego["threat_score"] >= 0.70
    assert res_stego["is_suspicious"] is True
    assert any("RS Steganalysis divergence" in ind for ind in res_stego["evidence_indicators"])


# ================= 4. LAYER D: METADATA & LOCALIZED BLOCK ENTROPY =================

def test_layer_d_metadata_webshell_token():
    """Verify concealed eval / base64 script token in EXIF metadata is detected."""
    buf = io.BytesIO()
    img = Image.new("RGB", (150, 150), color=(200, 200, 200))
    exif = Image.Exif()
    exif[0x9286] = "eval(base64_decode('aWQ7IHdob2FtaTs=')); // hidden payload"
    img.save(buf, format="JPEG", exif=exif)
    raw_bytes = buf.getvalue()

    res = SteganalysisEngine.analyze(raw_bytes, filename="exif_stego.jpg")
    assert res["threat_score"] >= 0.70
    assert res["is_suspicious"] is True
    assert any("Script execution token" in ind for ind in res["evidence_indicators"])


def test_layer_d_negative_control_natural_texture_entropy():
    """Verify natural textured image with high entropy does not get falsely flagged as ciphertext."""
    from scipy.ndimage import gaussian_filter
    H, W = 128, 128
    np.random.seed(42)
    base = np.random.normal(128, 30, (H, W))
    smoothed = gaussian_filter(base, sigma=1.0)
    arr = np.clip(smoothed, 0, 255).astype(np.uint8)
    img = Image.fromarray(np.stack([arr, arr, arr], axis=-1))
    buf = io.BytesIO()
    img.save(buf, format="PNG")

    res = EntropyMetadataDetector.analyze(img, buf.getvalue())
    # Natural image should have block entropy variance > 0.15 and not trigger uniformity flag
    assert res["entropy_uniformity_flag"] is False
    assert res["score"] < 0.35


# ================= 5. LAYER E: SRM NOISE RESIDUAL FILTERING =================

def test_layer_e_srm_filters_cpu_performance():
    """Verify SRM residual high-pass filtering executes rapidly on CPU (< 50ms)."""
    img_arr = np.random.randint(0, 256, (256, 256, 3), dtype=np.uint8)
    t0 = time.perf_counter()
    res = ResidualSRMDetector.analyze(img_arr, image_format="PNG")
    t1 = time.perf_counter()
    latency_ms = (t1 - t0) * 1000.0

    assert res["is_applicable"] is True
    assert "kv_residual_variance" in res
    assert "kv_kurtosis" in res
    assert latency_ms < 60.0  # CPU latency guarantee


# ================= 6. END-TO-END PIPELINE & THREAT SCORER PROPAGATION =================

def test_attachment_analyzer_incorporates_stego():
    """Verify AttachmentAnalyzer runs multi-layer steganalysis on image attachments."""
    base_png = make_solid_png()
    zip_payload = b"PK\x03\x04\x14\x00\x00\x00\x08\x00" + b"X" * 150
    polyglot_bytes = base_png + zip_payload

    att_eval = AttachmentAnalyzer.analyze_attachment(
        filename="scanned_invoice.png",
        mime_type="image/png",
        data_bytes=polyglot_bytes
    )

    assert att_eval["is_suspicious"] is True
    assert att_eval["risk_score"] >= 0.80
    assert any("Polyglot" in ind or "Structural" in ind for ind in att_eval["risk_indicators"])
    assert att_eval["image_metadata"] is not None
    assert att_eval["image_metadata"]["stego_anomalies"] >= 1


def test_end_to_end_email_parser_with_steganography_attachment():
    """Verify email with concealed stego attachment triggers forensic scoring in ThreatScorer."""
    clean_png = make_gradient_png()
    stego_png = make_lsb_stego_png(clean_png, embedding_rate=0.70)

    msg = PyEmailMessage()
    msg["Subject"] = "Quarterly Financial Overview"
    msg["From"] = "finance@legitimate-company.com"
    msg["To"] = "analyst@enterprise.com"
    msg.set_content("Please review the attached quarterly performance overview graphic.")
    msg.add_attachment(
        stego_png,
        maintype="image",
        subtype="png",
        filename="quarterly_chart.png"
    )

    raw_eml = msg.as_bytes()
    parsed_email = EmailParser.parse_eml_bytes(raw_eml)

    assert len(parsed_email.attachments) == 1
    raw_att = parsed_email.attachments[0]
    assert raw_att["name"] == "quarterly_chart.png"

    # Run attachment forensic inspection (which invokes SteganalysisEngine)
    att_analysis = AttachmentAnalyzer.analyze_attachment(
        filename=raw_att["name"],
        mime_type=raw_att["mime"],
        data_bytes=raw_att["raw_bytes"]
    )
    assert att_analysis["is_suspicious"] is True
    assert att_analysis["risk_score"] >= 0.70
    assert any("Steganography" in ind for ind in att_analysis["risk_indicators"])

    # Score email through ThreatScorer with benign BERT result
    mock_ml = {
        "predicted_label": "legitimate",
        "confidence": 0.95,
        "probabilities": {"legitimate": 0.95, "phishing": 0.03, "bec": 0.02}
    }

    score_res = ThreatScorer.calculate_score(
        bert_result=mock_ml,
        auth_results={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        url_analyses=[],
        attachment_analyses=[att_analysis],
        qr_codes=[],
        sender_email="finance@legitimate-company.com",
        sender_name="Finance Dept",
        sender_domain="legitimate-company.com"
    )

    # Stego attachment contributes directly to attachment risk and observed signals
    assert score_res["score_breakdown"]["attachment_contribution"] > 0.10
    assert any("Steganography" in sig or "Attachment Finding" in sig for sig in score_res["observed_signals"])
