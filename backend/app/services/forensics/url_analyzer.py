import re
import math
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional

class URLAnalyzer:
    """
    Forensic URL Analyzer:
    - Safe static inspection (No outbound network calls to prevent SSRF)
    - Defanging
    - Typo-squatting & homoglyph detection against targeted brands
    - Shannon entropy calculation for DGA / randomized domains
    - Suspicious TLD & keyword identification
    - IP address hostname detection
    """

    TARGETED_BRANDS = [
        "google", "microsoft", "office365", "outlook", "login.microsoftonline",
        "sharepoint", "onedrive", "paypal", "apple", "netflix", "amazon",
        "chase", "wellsfargo", "bankofamerica", "citibank", "dhl", "fedex",
        "ups", "docuSign", "dropbox", "adobe"
    ]

    LEGITIMATE_TLDS = {
        "com", "org", "net", "edu", "gov", "in", "co.in", "co.uk", "org.uk",
        "com.au", "net.au", "de", "fr", "jp", "ca", "eu", "io", "app", "dev",
        "co", "info", "biz", "us", "uk", "online"
    }

    SUSPICIOUS_TLDS = {
        "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "buzz",
        "club", "loan", "stream", "live", "link", "bid", "racing", "date",
        "download", "party", "review", "accountant", "faith", "cricket"
    }

    CREDENTIAL_KEYWORDS = ["login", "signin", "password", "credential", "wallet", "suspended", "security-alert"]
    CONTEXTUAL_KEYWORDS = ["verify", "secure", "account", "update", "banking", "auth", "invoice", "payment", "confirm", "session"]
    SUSPICIOUS_KEYWORDS = CREDENTIAL_KEYWORDS + CONTEXTUAL_KEYWORDS

    HOMOGLYPH_MAP = {
        '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's',
        '@': 'a', '$': 's', 'v': 'u', 'vv': 'w', 'rn': 'm'
    }

    @classmethod
    def defang(cls, url: str) -> str:
        """Transform http://malicious.com -> hxxp://malicious[.]com"""
        defanged = url.replace("http://", "hxxp://").replace("https://", "hxxps://")
        return defanged.replace(".", "[.]")

    @classmethod
    def calculate_entropy(cls, text: str) -> float:
        """Calculate Shannon entropy of a string to detect randomized/DGA domains."""
        if not text:
            return 0.0
        entropy = 0.0
        for char in set(text):
            p = text.count(char) / len(text)
            entropy -= p * math.log2(p)
        return round(entropy, 3)

    @classmethod
    def analyze_url(cls, raw_url: str) -> Dict[str, Any]:
        result = {
            "url": raw_url,
            "defanged": cls.defang(raw_url),
            "scheme": "",
            "domain": "",
            "tld": "",
            "is_ip_host": False,
            "is_suspicious_tld": False,
            "is_suspicious": False,
            "suspicious_keywords_found": [],
            "impersonated_brand": None,
            "domain_entropy": 0.0,
            "risk_score": 0.0,  # 0.0 to 1.0
            "risk_indicators": []
        }

        try:
            parsed = urlparse(raw_url)
            result["scheme"] = parsed.scheme.lower()
            hostname = (parsed.hostname or "").lower()
            path = (parsed.path or "").lower()
            query = (parsed.query or "").lower()
            result["domain"] = hostname

            if not hostname:
                result["risk_indicators"].append("Malformed URL without valid hostname")
                result["risk_score"] = 0.40
                result["is_suspicious"] = True
                return result

            # 1. Check if hostname is raw IP address
            ipv4_match = re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname)
            if ipv4_match:
                result["is_ip_host"] = True
                result["risk_indicators"].append("Direct IP address used instead of domain name")
                result["risk_score"] += 0.40

            # 2. Extract TLD
            parts = hostname.split(".")
            if len(parts) > 1:
                tld = parts[-1]
                result["tld"] = tld
                if tld in cls.SUSPICIOUS_TLDS:
                    result["is_suspicious_tld"] = True
                    result["risk_indicators"].append(f"High-risk top-level domain: .{tld}")
                    result["risk_score"] += 0.30

            # 3. Check domain entropy
            domain_without_tld = ".".join(parts[:-1]) if len(parts) > 1 else hostname
            entropy = cls.calculate_entropy(domain_without_tld)
            result["domain_entropy"] = entropy
            if entropy > 3.8 and len(domain_without_tld) > 10:
                result["risk_indicators"].append(f"High entropy domain ({entropy}) indicating possible algorithmic generation")
                result["risk_score"] += 0.25

            # 4. Check Brand Impersonation / Typo-squatting
            brand_impersonated = cls._detect_brand_impersonation(hostname)
            if brand_impersonated:
                result["impersonated_brand"] = brand_impersonated
                result["risk_indicators"].append(f"Potential typo-squatting or brand impersonation targeting '{brand_impersonated}'")
                result["risk_score"] += 0.50

            # 5. Check Suspicious Keywords in Path/Hostname (avoiding false alarms on benign queries)
            matched_cred = [kw for kw in cls.CREDENTIAL_KEYWORDS if kw in path or kw in hostname]
            matched_ctx = [kw for kw in cls.CONTEXTUAL_KEYWORDS if kw in path or kw in hostname]
            
            # Keywords in query parameter only count if domain is already suspicious or has credential harvesting lure
            query_matches = [kw for kw in cls.CREDENTIAL_KEYWORDS if kw in query]
            if result["risk_score"] > 0 or result["is_suspicious_tld"] or result["impersonated_brand"]:
                query_matches += [kw for kw in cls.CONTEXTUAL_KEYWORDS if kw in query]
            
            all_matched = list(dict.fromkeys(matched_cred + matched_ctx + query_matches))
            if all_matched:
                result["suspicious_keywords_found"] = all_matched
                if matched_cred:
                    result["risk_indicators"].append(f"Direct credential-harvesting keywords in URL: {', '.join(matched_cred)}")
                    result["risk_score"] += min(0.35, 0.15 * len(matched_cred))
                elif result["is_suspicious_tld"] or result["impersonated_brand"] or result["is_ip_address"]:
                    result["risk_indicators"].append(f"Suspicious context keywords on unverified domain: {', '.join(all_matched)}")
                    result["risk_score"] += min(0.20, 0.05 * len(all_matched))

            # 6. Check multiple subdomains / excessive dots
            if hostname.count(".") >= 4:
                result["risk_indicators"].append("Excessive subdomain depth often used in phishing lures")
                result["risk_score"] += 0.20

            # Clamp risk score
            result["risk_score"] = min(1.0, round(result["risk_score"], 2))
            result["is_suspicious"] = result["risk_score"] >= 0.40 or result["is_suspicious_tld"] or bool(result["impersonated_brand"])

        except Exception as e:
            result["risk_indicators"].append(f"URL parsing anomaly: {str(e)}")

        return result

    @classmethod
    def _is_legitimate_brand_domain(cls, hostname: str, brand: str) -> bool:
        """Determines if the hostname is a genuine domain belonging to the brand"""
        brand_clean = brand.lower().replace("login.", "")
        for tld in cls.LEGITIMATE_TLDS:
            if hostname == f"{brand_clean}.{tld}" or hostname.endswith(f".{brand_clean}.{tld}"):
                return True
        return False

    @classmethod
    def _detect_brand_impersonation(cls, hostname: str) -> Optional[str]:
        """Detect if domain is attempting to mimic a major brand"""
        # Remove common delimiters
        clean_name = re.sub(r'[\.\-_]', '', hostname)

        for brand in cls.TARGETED_BRANDS:
            brand_clean = brand.lower().replace("login.", "")
            
            # If legitimate official brand domain, do not flag
            if cls._is_legitimate_brand_domain(hostname, brand_clean):
                continue

            # If brand keyword is inside hostname
            if brand_clean in hostname:
                # Disqualify if it's an unrelated standard English word
                if brand_clean in ["apple", "ups"] and hostname.endswith(".edu"):
                    continue
                return brand_clean

            # Normalized homoglyphs check
            norm_name = clean_name
            for k, v in cls.HOMOGLYPH_MAP.items():
                norm_name = norm_name.replace(k, v)

            if brand_clean in norm_name and not cls._is_legitimate_brand_domain(hostname, brand_clean):
                return brand_clean

        return None
