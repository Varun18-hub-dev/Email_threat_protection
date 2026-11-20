from typing import Dict, Any, List, Optional
from app.core.config import settings

class ThreatScorer:
    """
    Explainable Threat Scoring Engine:
    - Combines BERT classification with concrete security indicators
    - Keeps ML model prediction distinct from final composite risk score
    - Generates evidence-based, human-auditable rationale and actionable SOC guidance
    - Identifies both observed signals and unavailable telemetry
    """

    @classmethod
    def calculate_score(
        cls,
        bert_result: Dict[str, Any],
        auth_results: Dict[str, Any],
        url_analyses: List[Dict[str, Any]],
        attachment_analyses: List[Dict[str, Any]],
        qr_codes: List[Dict[str, Any]],
        sender_email: str,
        sender_name: str,
        sender_domain: str,
        originating_ip: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Computes composite threat score (0.0 to 1.0), risk tier, component breakdown,
        and human-readable explainability report.
        """
        observed_signals = []
        unavailable_signals = []
        score_breakdown = {
            "ml_model_contribution": 0.0,
            "url_evidence_contribution": 0.0,
            "authentication_contribution": 0.0,
            "attachment_contribution": 0.0,
            "quishing_contribution": 0.0,
            "impersonation_contribution": 0.0
        }

        # -------------------------------------------------------------
        # 1. Machine Learning Component (Weight: ~35%)
        # -------------------------------------------------------------
        bert_label = bert_result.get("predicted_label", "legitimate")
        bert_confidence = float(bert_result.get("confidence", 0.0))
        bert_probs = bert_result.get("probabilities", {})

        # Calculate ML component: probability of malicious classes
        phish_prob = float(bert_probs.get("phishing", 0.0))
        bec_prob = float(bert_probs.get("bec", 0.0))
        malicious_prob = max(phish_prob, bec_prob, bert_confidence if bert_label in ["phishing", "bec", "impersonation"] else 0.0)

        ml_contribution = round(malicious_prob * 0.35, 3)
        score_breakdown["ml_model_contribution"] = ml_contribution

        if bert_label in ["phishing", "bec", "impersonation"]:
            observed_signals.append(
                f"BERT Classifier flagged email as '{bert_label.upper()}' (confidence: {bert_confidence:.1%})"
            )
        else:
            observed_signals.append(
                f"BERT Classifier classified content as '{bert_label}' (confidence: {bert_confidence:.1%})"
            )

        # -------------------------------------------------------------
        # 2. Authentication Telemetry (SPF, DKIM, DMARC) (Weight: ~20%)
        # -------------------------------------------------------------
        spf = (auth_results.get("spf") or "none").lower()
        dkim = (auth_results.get("dkim") or "none").lower()
        dmarc = (auth_results.get("dmarc") or "none").lower()

        auth_penalty = 0.0
        if dmarc == "fail":
            auth_penalty += 0.12
            observed_signals.append("DMARC policy check failed: Sender domain failed alignment and authentication")
        elif dmarc == "none":
            unavailable_signals.append("DMARC verification record not present in email headers")

        if spf in ["fail", "softfail"]:
            auth_penalty += 0.08
            observed_signals.append(f"SPF validation failed ({spf}): Sending server IP not authorized by sender domain")
        elif spf == "none":
            unavailable_signals.append("SPF validation record not present in headers")

        if dkim == "fail":
            auth_penalty += 0.05
            observed_signals.append("DKIM cryptographic signature verification failed or body modified in transit")
        elif dkim == "none":
            unavailable_signals.append("DKIM cryptographic signature not present")

        score_breakdown["authentication_contribution"] = round(min(0.20, auth_penalty), 3)

        # -------------------------------------------------------------
        # 3. URL & Domain Forensics (Weight: ~25%)
        # -------------------------------------------------------------
        max_url_risk = 0.0
        if url_analyses:
            for u in url_analyses:
                u_score = u.get("risk_score", 0.0)
                if u_score > max_url_risk:
                    max_url_risk = u_score
                for ind in u.get("risk_indicators", []):
                    observed_signals.append(f"URL Finding [{u.get('defanged', '')}]: {ind}")
            score_breakdown["url_evidence_contribution"] = round(min(0.25, max_url_risk * 0.25), 3)
        else:
            unavailable_signals.append("No embedded hyperlinks found in message body")

        # -------------------------------------------------------------
        # 4. Attachment Forensics (Weight: ~20%)
        # -------------------------------------------------------------
        max_att_risk = 0.0
        if attachment_analyses:
            for att in attachment_analyses:
                a_score = att.get("risk_score", 0.0)
                if a_score > max_att_risk:
                    max_att_risk = a_score
                for ind in att.get("risk_indicators", []):
                    observed_signals.append(f"Attachment Finding [{att.get('name', '')}]: {ind}")
            score_breakdown["attachment_contribution"] = round(min(0.20, max_att_risk * 0.20), 3)
        else:
            unavailable_signals.append("No file attachments present in message")

        # -------------------------------------------------------------
        # 5. QR Code Analysis (Quishing) (Weight: ~15%)
        # -------------------------------------------------------------
        quishing_contribution = 0.0
        if qr_codes:
            for qr in qr_codes:
                qr_url_eval = qr.get("url_analysis")
                qr_risk = float(qr.get("risk_score", 0.0))
                att_name = qr.get("attachment_name", "image")

                if qr_url_eval and qr_url_eval.get("is_suspicious"):
                    quishing_contribution += 0.15 * max(0.6, qr_risk)
                    observed_signals.append(
                        f"Quishing Threat in '{att_name}': QR code leads to malicious/suspicious URL [{qr_url_eval.get('defanged')}]"
                    )
                elif qr_url_eval:
                    # Benign URL destination
                    observed_signals.append(
                        f"Benign QR Code in '{att_name}': Points to verified low-risk destination [{qr_url_eval.get('defanged')}]"
                    )
                else:
                    observed_signals.append(
                        f"QR Code in '{att_name}': Decoded non-URL text payload"
                    )
            score_breakdown["quishing_contribution"] = round(min(0.15, quishing_contribution), 3)
        else:
            unavailable_signals.append("No QR code payloads detected in image attachments or inline graphics")

        # -------------------------------------------------------------
        # 6. Display Name Spoofing / Impersonation Heuristics (Weight: ~15%)
        # -------------------------------------------------------------
        impersonation_score = 0.0
        executive_titles = ["ceo", "cfo", "director", "president", "payroll", "human resources", "admin", "it support", "helpdesk"]
        lower_name = (sender_name or "").lower()
        free_email_providers = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com", "protonmail.com"]

        has_title = any(t in lower_name for t in executive_titles)
        is_free_provider = sender_domain.lower() in free_email_providers

        if has_title and is_free_provider:
            impersonation_score += 0.15
            observed_signals.append(
                f"Executive or IT support title in display name ('{sender_name}') using free public mail domain (@{sender_domain})"
            )
        score_breakdown["impersonation_contribution"] = round(impersonation_score, 3)

        # -------------------------------------------------------------
        # Calculate Final Composite Threat Score
        # -------------------------------------------------------------
        total_score = sum(score_breakdown.values())

        # Direct override rules for definite high-danger markers
        if any(att.get("is_suspicious") for att in attachment_analyses) and max_att_risk >= 0.8:
            total_score = max(total_score, 0.85)
        if any(u.get("impersonated_brand") for u in url_analyses) and max_url_risk >= 0.7:
            total_score = max(total_score, 0.82)
        elif any(u.get("is_suspicious") for u in url_analyses) and max_url_risk >= 0.40:
            # Active suspicious hyperlink (e.g. suspicious TLD + credential keyword) in message
            total_score = max(total_score, 0.55)
        if quishing_contribution > 0:
            total_score = max(total_score, 0.75)
        if bert_label == "bec" and bert_confidence >= 0.70 and impersonation_score > 0:
            total_score = max(total_score, 0.78)
        elif bert_label == "bec" and bert_confidence >= 0.85:
            # High-confidence Business Email Compromise (BEC):
            # BEC attacks are pure-text social engineering and inherently lack malicious URLs/attachments.
            # If corroborated by impersonation, auth failure, or links, escalate to high-risk tier (0.75).
            # If uncorroborated, place in MEDIUM risk tier (0.60) to inject prominent warning banners,
            # avoiding the 0.35 cap that suppressed pure-text financial directives into the LOW/SAFE tier.
            has_corroborating_evidence = (
                max_url_risk >= 0.40 or
                max_att_risk >= 0.40 or
                impersonation_score > 0 or
                auth_penalty > 0.05 or
                quishing_contribution > 0
            )
            if has_corroborating_evidence:
                total_score = max(total_score, 0.75)
            else:
                total_score = max(total_score, 0.60)
        elif bert_label == "phishing" and bert_confidence >= 0.85:
            has_corroborating_evidence = (
                max_url_risk >= 0.40 or
                max_att_risk >= 0.40 or
                impersonation_score > 0 or
                auth_penalty > 0.05 or
                quishing_contribution > 0
            )
            if has_corroborating_evidence:
                total_score = max(total_score, 0.65)
            else:
                # Isolated text phishing suspicion without any link or attachment is bounded
                # to the low/advisory tier (max 0.35) to prevent false alarms on newsletters.
                total_score = min(total_score, 0.35)

        total_score = min(1.0, max(0.0, round(total_score, 3)))

        # Determine Threat Level and Recommended Action
        if total_score >= settings.THREAT_THRESHOLD_HIGH:
            threat_level = "high" if total_score < 0.90 else "critical"
            recommended_action = "Quarantine message from mailbox immediately. Block extracted IOCs at firewall/proxy and escalate to SOC."
            category = "High-Risk Threat / Malicious"
            if quishing_contribution > 0:
                category = "QR Code Phishing (Quishing)"
            elif max_att_risk >= 0.7:
                category = "Malicious Payload / Weaponized Attachment"
            elif impersonation_score > 0 or bert_label == "bec":
                category = "Business Email Compromise (BEC) / Executive Impersonation"
            elif max_url_risk >= 0.6 or bert_label == "phishing":
                category = "Credential Harvesting / Phishing Link"
        elif total_score >= settings.THREAT_THRESHOLD_MEDIUM:
            threat_level = "medium"
            recommended_action = "Tag with external security warning banner. Neutralize active hyperlinks and flag for analyst investigation."
            category = "Suspicious Email / Potential Threat"
        elif total_score >= settings.THREAT_THRESHOLD_LOW:
            threat_level = "low"
            recommended_action = "Deliver with informational advisory notice. Monitor domain reputation."
            category = "Low Risk / Informational"
        else:
            threat_level = "safe"
            recommended_action = "No threat detected. Deliver normally to recipient."
            category = "Legitimate"

        # Generate Human-Auditable Rationale
        rationale_parts = []
        if threat_level in ["high", "critical"]:
            rationale_parts.append(f"Classified as {threat_level.upper()} threat ({total_score:.0%}).")
        elif threat_level == "medium":
            rationale_parts.append(f"Flagged as SUSPICIOUS ({total_score:.0%}).")
        else:
            rationale_parts.append(f"Evaluated as {threat_level.upper()} ({total_score:.0%}).")

        if observed_signals:
            rationale_parts.append(f"Key drivers: {'; '.join(observed_signals[:4])}.")

        return {
            "threat_score": total_score,
            "threat_score_100": round(total_score * 100, 1),
            "threat_level": threat_level,
            "threat_category": category,
            "recommended_action": recommended_action,
            "score_breakdown": score_breakdown,
            "observed_signals": observed_signals,
            "unavailable_signals": unavailable_signals,
            "rationale": " ".join(rationale_parts)
        }
