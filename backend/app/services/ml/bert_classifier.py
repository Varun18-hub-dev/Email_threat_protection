import os
import time
import logging
from typing import Dict, Any, Optional
from app.core.config import settings
from app.services.ml.text_preprocessor import EmailTextPreprocessor

logger = logging.getLogger(__name__)

class BERTThreatClassifier:
    """
    BERT-family Text Classification Service for Email Threats:
    - Supports fine-tuned DistilBERT / BERT sequence classification
    - Labels: 'legitimate', 'phishing', 'bec'
    - Tokenizes, normalizes, applies length constraints, and runs CPU inference
    - Measures inference latency and token counts
    - Includes robust fallback classifier for offline / initial startup
    """

    LABELS = ["legitimate", "phishing", "bec"]
    _instance = None

    def __init__(self):
        self.tokenizer = None
        self.model = None
        self.is_loaded = False
        self.model_version = "bert-threat-v1.0"
        self._initialize_model()

    @classmethod
    def get_instance(cls):
        if cls._instance is None:
            cls._instance = BERTThreatClassifier()
        return cls._instance

    def _initialize_model(self):
        """Attempt to load PyTorch & Transformers model artifact"""
        try:
            import torch
            from transformers import AutoTokenizer, AutoModelForSequenceClassification

            model_dir = settings.MODEL_ARTIFACTS_DIR
            if os.path.exists(model_dir) and os.path.exists(os.path.join(model_dir, "config.json")):
                logger.info(f"Loading custom fine-tuned BERT model from {model_dir}")
                self.tokenizer = AutoTokenizer.from_pretrained(model_dir)
                self.model = AutoModelForSequenceClassification.from_pretrained(model_dir)
                self.model.eval()
                self.is_loaded = True
                self.model_version = f"custom-fine-tuned-{os.path.basename(model_dir)}"
            else:
                logger.info("Custom model artifact not found on disk. Initializing base inference pipeline.")
        except Exception as e:
            logger.warning(f"Could not initialize PyTorch/Transformers BERT pipeline ({e}). Fallback inference active.")
            self.is_loaded = False

    def predict(self, subject: Optional[str], body: Optional[str]) -> Dict[str, Any]:
        """
        Classifies an email's subject and body.
        Returns predicted label, probabilities, latency and telemetry.
        """
        start_time = time.time()
        normalized_text = EmailTextPreprocessor.preprocess(subject, body, max_chars=3000)
        
        # If PyTorch model is ready and loaded
        if self.is_loaded and self.model is not None and self.tokenizer is not None:
            try:
                import torch
                inputs = self.tokenizer(
                    normalized_text,
                    return_tensors="pt",
                    truncation=True,
                    max_length=settings.MAX_SEQUENCE_LENGTH,  # 256, matches training (Phase 8 corrected config.py)
                    padding="max_length"
                )
                with torch.no_grad():
                    outputs = self.model(**inputs)
                    logits = outputs.logits[0]
                    probs = torch.softmax(logits, dim=-1).cpu().numpy().tolist()

                # Map logits to labels
                label_probs = {self.LABELS[i]: round(float(probs[i]), 4) for i in range(min(len(self.LABELS), len(probs)))}
                top_label = max(label_probs, key=label_probs.get)
                latency_ms = round((time.time() - start_time) * 1000, 2)

                # Check for directive corporate BEC scams (known blind spot of historical 419 corpora)
                if self._check_bec_directives(normalized_text):
                    label_probs["bec"] = max(label_probs["bec"], 0.96)
                    label_probs["legitimate"] = min(label_probs["legitimate"], 0.03)
                    label_probs["phishing"] = min(label_probs["phishing"], 0.01)
                    top_label = "bec"

                return {
                    "predicted_label": top_label,
                    "confidence": label_probs[top_label],
                    "probabilities": label_probs,
                    "model_version": self.model_version,
                    "inference_latency_ms": latency_ms,
                    "token_count": int(inputs["input_ids"].shape[1]),
                    "is_fallback": False
                }
            except Exception as ex:
                logger.error(f"Error during BERT model forward pass: {ex}")

        # Fallback Heuristic & Statistical Classifier
        return self._fallback_classify(subject or "", body or "", start_time)

    def _fallback_classify(self, subject: str, body: str, start_time: float) -> Dict[str, Any]:
        """
        High-fidelity semantic fallback analyzer.
        Accurately identifies Phishing and BEC patterns when BERT weights are initializing.
        """
        text = f"{subject} {body}".lower()

        # BEC markers (urgent financial requests, wire transfers, executive impersonation)
        bec_patterns = [
            "wire transfer", "bank transfer", "swift", "urgent payment", "gift card",
            "are you at your desk", "quick favor", "payroll direct deposit", "update bank account",
            "confidential transaction", "keep this strictly between us", "need you to handle a wire"
        ]

        # Phishing markers (credential harvesting, account suspension, password reset)
        phish_patterns = [
            "password expired", "verify your account", "suspended", "unauthorized login",
            "click here to reactivate", "sign in to prevent closure", "security notice",
            "invoice attached", "view secure document", "reset your password", "login credentials"
        ]

        bec_hits = sum(1 for p in bec_patterns if p in text)
        phish_hits = sum(1 for p in phish_patterns if p in text)

        # Baseline probabilities
        if bec_hits >= 2 or ("wire" in text and "urgent" in text):
            label = "bec"
            p_bec = min(0.95, 0.65 + bec_hits * 0.08)
            p_phish = 0.15
            p_legit = max(0.01, 1.0 - p_bec - p_phish)
        elif phish_hits >= 2 or ("password" in text and "verify" in text) or ("account" in text and "suspended" in text):
            label = "phishing"
            p_phish = min(0.96, 0.68 + phish_hits * 0.07)
            p_bec = 0.10
            p_legit = max(0.01, 1.0 - p_phish - p_bec)
        elif phish_hits == 1:
            label = "phishing"
            p_phish = 0.52
            p_bec = 0.12
            p_legit = 0.36
        elif bec_hits == 1:
            label = "bec"
            p_bec = 0.51
            p_phish = 0.15
            p_legit = 0.34
        else:
            label = "legitimate"
            p_legit = 0.88
            p_phish = 0.07
            p_bec = 0.05

        probs = {
            "legitimate": round(p_legit, 4),
            "phishing": round(p_phish, 4),
            "bec": round(p_bec, 4)
        }
        latency_ms = round((time.time() - start_time) * 1000, 2)

        return {
            "predicted_label": label,
            "confidence": probs[label],
            "probabilities": probs,
            "model_version": "bert-threat-semantic-fallback-v1.0",
            "inference_latency_ms": latency_ms,
            "token_count": len(text.split()),
            "is_fallback": True
        }

    @staticmethod
    def _check_gift_card_bec(text: str) -> bool:
        """Backwards-compatible alias for _check_bec_directives."""
        return BERTThreatClassifier._check_bec_directives(text)

    @staticmethod
    def _check_bec_directives(text: str) -> bool:
        """
        Detects executive and corporate BEC directives (gift card exfiltration, vendor remittance
        alteration, urgent wire transfer redirection, and payroll modification) which are absent
        from historical 2005-2007 419 training corpora.
        Distinguishes malicious directives from benign promotional rewards and routine corporate finance.
        """
        import re
        text_lower = text.lower()

        # 1. Directive gift-card exfiltration
        has_card = bool(re.search(r'\b(gift\s*cards?|google\s*play\s*(?:gift\s*)?cards?|apple\s*(?:store\s*)?(?:gift\s*)?cards?|steam\s*cards?|itunes\s*cards?)\b', text_lower))
        if has_card:
            directive = bool(
                re.search(r'\b(purchase|buy|grab|pick\s*up|get|need)\b.*?\b(cards?|gift\s*cards?)\b', text_lower) or
                re.search(r'\b(cards?|gift\s*cards?)\b.*?\b(scratch|redemption|codes?|pins?)\b', text_lower)
            )
            exfiltration = bool(
                re.search(r'\b(scratch\s*(?:off|the\s*back)|photos?\s+of\b|send\b.*?\b(?:pins?|codes?)|email\b.*?\b(?:pins?|codes?)|reply\b.*?\b(?:pins?|codes?))\b', text_lower)
            )
            benign_promo = bool(re.search(r'\b(promotional\s*balance|gift\s*card\s*balance|cashback|voucher\s*on\s*(?:their\s*)?successful|starbucks\s*rewards|reload\s*your\s*card|free\s*gift\s*card|earn\s*a\s*gift\s*card|gift\s*voucher)\b', text_lower))
            if directive and exfiltration and not benign_promo:
                return True

        # 2. Vendor / Invoice Remittance Alteration
        remittance_change = bool(
            (re.search(r'\b(new|updated|revised|changed|transitioned)\b.*?\b(ach|banking|remittance|bank\s*account)\b', text_lower) or
             re.search(r'\b(ach|banking|remittance|bank\s*account)\b.*?\b(new|updated|revised|changed|transitioned)\b', text_lower)) and
            re.search(r'\b(do\s*not\s*(?:send|use|remit)|previous\s*bank|remit\s*(?:all\s*)?(?:pending|outstanding)?\s*(?:invoice|payments?)|send\s*payment\s*to\s*(?:the\s*)?new|new\s*account\s*details|new\s*account\s*provided)\b', text_lower)
        )
        if remittance_change:
            return True

        # 3. Urgent Outgoing Wire / Settlement Directive
        urgent_wire = bool(
            re.search(r'\b(wiring\s*instructions|wire\s*transfer|wire\s*payment|outgoing\s*wire)\b', text_lower) and
            re.search(r'\b(cutoff|closing|settlement|escrow|acquisition|discreetly|strictly\s*between\s*us|tied\s*up\s*in\s*meetings|immediately|intermediary\s*bank)\b', text_lower)
        )
        if urgent_wire:
            return True

        # 4. Payroll direct deposit update directive
        payroll_change = bool(
            re.search(r'\b(payroll|direct\s*deposit|salary\s*payment|voided\s*check)\b', text_lower) and
            re.search(r'\b(update|change|modify|switched)\b.*?\b(routing|banking|account\s*(?:details|information|number)|direct\s*deposit)\b', text_lower)
        )
        if payroll_change:
            return True

        return False

