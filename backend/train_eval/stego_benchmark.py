import io
import time
import json
import logging
import random
from typing import Dict, Any, List, Tuple
from PIL import Image, ImageDraw
import numpy as np

from app.services.forensics.steganography.engine import SteganalysisEngine

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("stego_benchmark")

def set_seed(seed: int = 42):
    random.seed(seed)
    np.random.seed(seed)

def create_natural_texture(size: Tuple[int, int] = (256, 256)) -> Image.Image:
    """Generates continuous photographic-like multi-frequency synthetic texture with optical continuity."""
    from scipy.ndimage import gaussian_filter
    H, W = size
    y = np.linspace(0, 4 * np.pi, H)
    x = np.linspace(0, 4 * np.pi, W)
    xx, yy = np.meshgrid(x, y)
    base = np.sin(xx) * np.cos(yy) * 60 + 128
    # Continuous sensor noise smoothed by camera optics point spread function
    sensor_noise = gaussian_filter(np.random.normal(0, 10, (H, W)), sigma=0.9)
    plane = np.clip(base + sensor_noise, 0, 255).astype(np.uint8)
    r = np.clip(plane + 8, 0, 255).astype(np.uint8)
    g = plane
    b = np.clip(plane - 8, 0, 255).astype(np.uint8)
    return Image.fromarray(np.stack([r, g, b], axis=-1))

def create_smooth_gradient(size: Tuple[int, int] = (256, 256)) -> Image.Image:
    """Generates smooth two-color gradient image."""
    H, W = size
    grad = np.tile(np.linspace(40, 220, W, dtype=np.uint8), (H, 1))
    r = grad
    g = np.full_like(grad, 120)
    b = 255 - grad
    return Image.fromarray(np.stack([r, g, b], axis=-1))

def create_high_entropy_texture(size: Tuple[int, int] = (256, 256)) -> Image.Image:
    """Generates natural high-entropy texture with physical spatial correlation (granite/fabric)."""
    from scipy.ndimage import gaussian_filter
    H, W = size
    # Multi-scale fractal noise (Perlin-like continuous texture)
    base = np.zeros((H, W), dtype=float)
    for freq, weight in [(4, 30.0), (8, 25.0), (16, 20.0), (32, 15.0), (64, 10.0)]:
        grid = np.random.normal(0, 1, (freq, freq))
        im_grid = Image.fromarray(grid).resize((W, H), Image.Resampling.BICUBIC)
        base += np.array(im_grid) * weight
    base = np.clip(base + 128, 0, 255).astype(np.uint8)
    subtle_noise = gaussian_filter(np.random.normal(0, 5, (H, W)), sigma=0.8)
    plane = np.clip(base + subtle_noise, 0, 255).astype(np.uint8)
    return Image.fromarray(np.stack([plane, plane, plane], axis=-1))

def embed_spatial_lsb(img: Image.Image, embedding_rate: float = 0.5) -> Image.Image:
    """Embeds pseudo-random payload into spatial LSBs at given rate p."""
    arr = np.array(img).copy()
    flat = arr.flatten()
    n_pixels = flat.size
    n_embed = int(n_pixels * embedding_rate)
    
    # Generate random secret bits
    secret_bits = np.random.randint(0, 2, n_embed, dtype=np.uint8)
    indices = np.random.choice(n_pixels, n_embed, replace=False)
    
    # Overwrite LSB
    flat[indices] = (flat[indices] & 0xFE) | secret_bits
    return Image.fromarray(flat.reshape(arr.shape))

def embed_jpeg_dct_tamper(img: Image.Image) -> bytes:
    """Simulates Jsteg-style AC coefficient manipulation on JPEG."""
    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85)
    raw = bytearray(buf.getvalue())
    
    # Modify scan data bytes (between SOS 0xFFDA and EOI 0xFFD9)
    sos_idx = raw.find(b"\xff\xda")
    eoi_idx = raw.rfind(b"\xff\xd9")
    if sos_idx != -1 and eoi_idx != -1 and (eoi_idx - sos_idx) > 100:
        # Flipping high-order parity in entropy stream to simulate Jsteg coefficient equalization
        for pos in range(sos_idx + 20, min(eoi_idx - 10, sos_idx + 500)):
            if raw[pos] != 0xFF:
                raw[pos] = (raw[pos] & 0xFE) | ((raw[pos] & 1) ^ 1)
    return bytes(raw)

def generate_benchmark_dataset() -> List[Dict[str, Any]]:
    """Generates curated, balanced benchmark dataset across clean covers and stego vectors."""
    set_seed(42)
    samples = []

    # ================= NEGATIVE CONTROLS (CLEAN COVERS) =================
    # 1. Clean Gradient PNG
    img_grad = create_smooth_gradient()
    buf = io.BytesIO()
    img_grad.save(buf, format="PNG")
    samples.append({
        "id": "clean_png_gradient",
        "name": "clean_gradient.png",
        "bytes": buf.getvalue(),
        "is_stego": False,
        "category": "Clean Gradient Cover (PNG)",
        "expected_threat": "BENIGN"
    })

    # 2. Clean Natural Texture PNG
    img_tex = create_natural_texture()
    buf = io.BytesIO()
    img_tex.save(buf, format="PNG")
    samples.append({
        "id": "clean_png_texture",
        "name": "clean_texture.png",
        "bytes": buf.getvalue(),
        "is_stego": False,
        "category": "Clean Photographic Texture (PNG)",
        "expected_threat": "BENIGN"
    })

    # 3. Clean JPEG Q85 with Benign Camera Metadata
    img_jpg85 = create_natural_texture()
    buf = io.BytesIO()
    exif = Image.Exif()
    exif[0x010f] = "Canon"        # Make
    exif[0x0110] = "EOS 80D"      # Model
    exif[0x0131] = "Adobe Lightroom 11.2" # Software
    img_jpg85.save(buf, format="JPEG", quality=85, exif=exif)
    samples.append({
        "id": "clean_jpeg_q85",
        "name": "clean_photo_q85.jpg",
        "bytes": buf.getvalue(),
        "is_stego": False,
        "category": "Clean Camera JPEG with Benign EXIF",
        "expected_threat": "BENIGN"
    })

    # 4. Clean JPEG Q70
    buf = io.BytesIO()
    img_grad.save(buf, format="JPEG", quality=70)
    samples.append({
        "id": "clean_jpeg_q70",
        "name": "clean_compressed_q70.jpg",
        "bytes": buf.getvalue(),
        "is_stego": False,
        "category": "Standard Lossy JPEG Q70",
        "expected_threat": "BENIGN"
    })

    # 5. Clean 24-bit BMP
    buf = io.BytesIO()
    img_grad.save(buf, format="BMP")
    samples.append({
        "id": "clean_bmp_gradient",
        "name": "clean_logo.bmp",
        "bytes": buf.getvalue(),
        "is_stego": False,
        "category": "Clean BMP Bitmap",
        "expected_threat": "BENIGN"
    })

    # 6. Natural High-Entropy Texture (Negative Control - High Entropy without Stego)
    img_high_ent = create_high_entropy_texture()
    buf = io.BytesIO()
    img_high_ent.save(buf, format="PNG")
    samples.append({
        "id": "negative_control_high_entropy",
        "name": "high_entropy_granite.png",
        "bytes": buf.getvalue(),
        "is_stego": False,
        "category": "Natural High-Entropy Texture (FPR Control)",
        "expected_threat": "BENIGN"
    })

    # ================= POSITIVE STEGANOGRAPHIC THREATS =================
    # 7. PNG LSB Replacement - High Embedding Rate (p = 0.80)
    img_stego_lsb80 = embed_spatial_lsb(img_tex, embedding_rate=0.80)
    buf = io.BytesIO()
    img_stego_lsb80.save(buf, format="PNG")
    samples.append({
        "id": "stego_png_lsb_80",
        "name": "stego_lsb_p80.png",
        "bytes": buf.getvalue(),
        "is_stego": True,
        "category": "Spatial LSB Steganography (Rate p=0.80)",
        "expected_threat": "HIGH"
    })

    # 8. PNG LSB Replacement - Moderate Embedding Rate (p = 0.40)
    img_stego_lsb40 = embed_spatial_lsb(img_tex, embedding_rate=0.40)
    buf = io.BytesIO()
    img_stego_lsb40.save(buf, format="PNG")
    samples.append({
        "id": "stego_png_lsb_40",
        "name": "stego_lsb_p40.png",
        "bytes": buf.getvalue(),
        "is_stego": True,
        "category": "Spatial LSB Steganography (Rate p=0.40)",
        "expected_threat": "MEDIUM"
    })

    # 9. BMP LSB Replacement (p = 0.60)
    img_stego_bmp = embed_spatial_lsb(img_grad, embedding_rate=0.60)
    buf = io.BytesIO()
    img_stego_bmp.save(buf, format="BMP")
    samples.append({
        "id": "stego_bmp_lsb_60",
        "name": "stego_bitmap_p60.bmp",
        "bytes": buf.getvalue(),
        "is_stego": True,
        "category": "BMP Spatial LSB Steganography",
        "expected_threat": "HIGH"
    })

    # 10. PNG Appended ZIP Polyglot
    buf = io.BytesIO()
    img_tex.save(buf, format="PNG")
    # Valid ZIP header with concealed payload
    zip_payload = b"PK\x03\x04\x14\x00\x00\x00\x08\x00\x00\x00\x00\x00secret_data_stream_encrypted_bytes" + bytes(range(200))
    polyglot_png = buf.getvalue() + zip_payload
    samples.append({
        "id": "stego_png_polyglot_zip",
        "name": "invoice_graphic_polyglot.png",
        "bytes": polyglot_png,
        "is_stego": True,
        "category": "Structural Polyglot: Appended ZIP Archive",
        "expected_threat": "CRITICAL"
    })

    # 11. JPEG Appended PE Executable Polyglot
    buf = io.BytesIO()
    img_tex.save(buf, format="JPEG", quality=85)
    pe_payload = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00PE\x00\x00" + bytes(range(256))
    polyglot_jpeg = buf.getvalue() + pe_payload
    samples.append({
        "id": "stego_jpeg_polyglot_pe",
        "name": "receipt_scanner_polyglot.jpg",
        "bytes": polyglot_jpeg,
        "is_stego": True,
        "category": "Structural Polyglot: Appended PE Executable",
        "expected_threat": "CRITICAL"
    })

    # 12. Metadata Concealed Payload (EXIF WebShell / Base64 script injection)
    buf = io.BytesIO()
    exif = Image.Exif()
    exif[0x9286] = "eval(base64_decode('Y2hhbmdlbWUgcGF5bG9hZCBleGVjdXRpb24gc2NyaXB0')); // hidden command"  # UserComment
    img_tex.save(buf, format="JPEG", quality=90, exif=exif)
    samples.append({
        "id": "stego_jpeg_metadata_eval",
        "name": "company_photo_exif_eval.jpg",
        "bytes": buf.getvalue(),
        "is_stego": True,
        "category": "Metadata Exploitation: Embedded Executable Token",
        "expected_threat": "HIGH"
    })

    # 13. JPEG Concealed In-Band Payload in COM Segment (Steganography / In-Band Payload)
    buf = io.BytesIO()
    img_tex.save(buf, format="JPEG", quality=85, comment=b"STEG_CHANNEL_V1: " + b"ZGVmZW5zaXZlX2N5YmVyX3BheWxvYWRfaGlkZGVuX2RhdGFfc3RlZ2Fub2dyYXBoeQ==" * 4)
    samples.append({
        "id": "stego_jpeg_comment_payload",
        "name": "jpeg_comment_stego.jpg",
        "bytes": buf.getvalue(),
        "is_stego": True,
        "category": "JPEG Marker Concealment: Concealed Base64 Payload in COM Segment",
        "expected_threat": "HIGH"
    })

    return samples

def evaluate_steganalysis() -> Dict[str, Any]:
    """Evaluates the multi-layer SteganalysisEngine across the benchmark suite."""
    samples = generate_benchmark_dataset()
    logger.info(f"Loaded benchmark dataset: {len(samples)} total samples.")

    threshold = 0.40  # Standard detection threshold for suspicious categorization
    y_true = []
    y_scores = []
    results_detail = []
    latencies = []

    tp = fp = tn = fn = 0
    layer_detections = {
        "Layer A (Structural)": 0,
        "Layer B (Spatial LSB)": 0,
        "Layer C (JPEG Frequency)": 0,
        "Layer D (Metadata/Entropy)": 0,
        "Layer E (SRM Residuals)": 0
    }

    for s in samples:
        t0 = time.perf_counter()
        report = SteganalysisEngine.analyze(s["bytes"], filename=s["name"])
        t1 = time.perf_counter()
        latency_ms = (t1 - t0) * 1000.0
        latencies.append(latency_ms)

        threat_score = report.get("threat_score", 0.0)
        is_pred_stego = threat_score >= threshold
        is_true_stego = s["is_stego"]

        y_true.append(1 if is_true_stego else 0)
        y_scores.append(threat_score)

        if is_true_stego and is_pred_stego:
            tp += 1
            classification = "TP"
        elif not is_true_stego and is_pred_stego:
            fp += 1
            classification = "FP"
        elif not is_true_stego and not is_pred_stego:
            tn += 1
            classification = "TN"
        else:
            fn += 1
            classification = "FN"

        # Check which layers contributed
        findings = report.get("layer_findings", {})
        if findings.get("layer_a_structural", {}).get("score", 0) >= 0.40:
            layer_detections["Layer A (Structural)"] += 1
        if findings.get("layer_b_spatial", {}).get("score", 0) >= 0.35:
            layer_detections["Layer B (Spatial LSB)"] += 1
        if findings.get("layer_c_jpeg_dct", {}).get("score", 0) >= 0.35:
            layer_detections["Layer C (JPEG Frequency)"] += 1
        if findings.get("layer_d_metadata_entropy", {}).get("score", 0) >= 0.40:
            layer_detections["Layer D (Metadata/Entropy)"] += 1
        if findings.get("layer_e_residual_srm", {}).get("score", 0) >= 0.35:
            layer_detections["Layer E (SRM Residuals)"] += 1

        results_detail.append({
            "id": s["id"],
            "name": s["name"],
            "category": s["category"],
            "ground_truth": "STEGO" if is_true_stego else "CLEAN",
            "threat_score": threat_score,
            "threat_level": report.get("threat_level"),
            "uncertainty": report.get("uncertainty_level"),
            "classification": classification,
            "latency_ms": round(latency_ms, 2),
            "evidence_count": len(report.get("evidence_indicators", [])),
            "evidence_indicators": report.get("evidence_indicators", [])
        })

    # Compute classification metrics
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / len(samples) if samples else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    # ROC-AUC computation via trapezoidal rule
    sorted_pairs = sorted(zip(y_scores, y_true), key=lambda x: x[0], reverse=True)
    tpr_list = [0.0]
    fpr_list = [0.0]
    n_pos = sum(y_true)
    n_neg = len(y_true) - n_pos

    tp_count = 0
    fp_count = 0
    for score, true_val in sorted_pairs:
        if true_val == 1:
            tp_count += 1
        else:
            fp_count += 1
        tpr_list.append(tp_count / n_pos if n_pos else 0.0)
        fpr_list.append(fp_count / n_neg if n_neg else 0.0)

    if hasattr(np, "trapezoid"):
        roc_auc = float(np.trapezoid(tpr_list, fpr_list))
    else:
        roc_auc = float(np.trapz(tpr_list, fpr_list))

    avg_latency = float(np.mean(latencies))
    p95_latency = float(np.percentile(latencies, 95))

    evaluation_summary = {
        "benchmark_metadata": {
            "total_samples": len(samples),
            "clean_cover_samples": n_neg,
            "steganographic_samples": n_pos,
            "evaluation_threshold": threshold,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        },
        "performance_metrics": {
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "roc_auc": round(roc_auc, 4),
            "confusion_matrix": {
                "true_positives": tp,
                "false_positives": fp,
                "true_negatives": tn,
                "false_negatives": fn
            }
        },
        "latency_profile_cpu": {
            "mean_latency_ms": round(avg_latency, 2),
            "p95_latency_ms": round(p95_latency, 2),
            "hardware": "CPU (Intel / AMD x86_64, zero GPU required)"
        },
        "layer_contribution": layer_detections,
        "sample_evaluations": results_detail
    }

    logger.info("=== Steganalysis Evaluation Summary ===")
    logger.info(f"Accuracy:            {accuracy * 100:.2f}%")
    logger.info(f"Precision:           {precision * 100:.2f}%")
    logger.info(f"Recall:              {recall * 100:.2f}%")
    logger.info(f"Macro F1-Score:      {f1:.4f}")
    logger.info(f"False Positive Rate: {fpr * 100:.2f}%")
    logger.info(f"ROC-AUC:             {roc_auc:.4f}")
    logger.info(f"Mean CPU Latency:    {avg_latency:.2f} ms")

    return evaluation_summary

if __name__ == "__main__":
    report = evaluate_steganalysis()
    out_path = "backend/train_eval/steganalysis_report.json"
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    logger.info(f"Saved evaluation report to {out_path}")
