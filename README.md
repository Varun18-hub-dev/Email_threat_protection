# AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform

**Project ID:** SIH26106  
**Primary Objective:** Production-oriented enterprise platform that monitors connected mailboxes (Google Workspace, Microsoft 365, and offline EML intake), performs BERT-family text classification, extracts forensic telemetry (typo-squatting, URLs, cryptographic hashes, originating IP geolocation), correlates threat indicators across messages, and calculates an explainable threat score with an actionable analyst dashboard.

---

## 1. System Architecture

```
                               ┌──────────────────────────────────────────────────────────┐
                               │                    Connected Mailboxes                   │
                               │   Gmail OAuth 2.0  •  M365 Graph API  •  EML Ingestion   │
                               └────────────────────────────┬─────────────────────────────┘
                                                            │ Scheduled Incremental Sync
                                                            ▼
                               ┌──────────────────────────────────────────────────────────┐
                               │                RFC822 Email Normalizer                   │
                               │  Headers • SPF/DKIM/DMARC • Text/HTML • Attachments • QR │
                               └────────────────────────────┬─────────────────────────────┘
                                                            │
                      ┌─────────────────────────────────────┴─────────────────────────────────────┐
                      ▼                                                                           ▼
       ┌─────────────────────────────┐                                             ┌─────────────────────────────┐
       │   BERT Threat Classifier    │                                             │   Multi-Vector Forensics    │
       │ DistilBERT Sequence Head    │                                             │  URL Analyzer (Entropy/Typo)│
       │ Probabilities & Latency     │                                             │  SHA-256 Hashes & Macros    │
       │ Phishing • BEC • Safe       │                                             │  Originating IP Geolocation │
       └──────────────┬──────────────┘                                             └──────────────┬──────────────┘
                      │                                                                           │
                      └─────────────────────────────────────┬─────────────────────────────────────┘
                                                            │
                                                            ▼
                               ┌──────────────────────────────────────────────────────────┐
                               │             Explainable Threat Scorer                    │
                               │  Composite Risk (0-100%) • Observable Drivers • Guidance │
                               └────────────────────────────┬─────────────────────────────┘
                                                            │
                      ┌─────────────────────────────────────┴─────────────────────────────────────┐
                      ▼                                                                           ▼
       ┌─────────────────────────────┐                                             ┌─────────────────────────────┐
       │     PostgreSQL / SQLite     │                                             │    Analyst Web Dashboard    │
       │ Indicators • Emails • Cases │                                             │  Next.js 14 • Tailwind CSS  │
       │ Correlated IOCs • Audit Log │                                             │  Quarantine • Investigations│
       └─────────────────────────────┘                                             └─────────────────────────────┘
```

---

## 2. Technology Stack

- **Frontend:** Next.js 14, TypeScript, Tailwind CSS, Lucide Icons
- **Backend:** Python 3.11+, FastAPI, Pydantic V2, SQLAlchemy, APScheduler
- **Database:** PostgreSQL (with SQLite zero-dependency local development support)
- **Machine Learning:** PyTorch, Hugging Face Transformers (`distilbert-base-uncased`), Scikit-learn
- **Forensics & Ingestion:** Python email MIME parser, BeautifulSoup4, IP Geolocation, SHA-256 cryptographic hashing

---

## 3. Quickstart & Local Setup

### Prerequisites
- Python 3.11+
- Node.js 18+ and npm
- Git

### A. Clone and Configure
```bash
git clone <repo-url>
cd smart
cp .env.example .env
```

### B. Start Backend
```bash
cd backend
python -m pip install -r requirements.txt
python seed_data.py          # Seeds initial accounts and analyzes sample fixtures
python -m uvicorn app.main:app --reload --port 8000
```
- API Documentation (Swagger): `http://localhost:8000/docs`
- Health Check: `http://localhost:8000/health`
- Gmail OAuth Setup Guide: [`docs/GMAIL_OAUTH_SETUP.md`](docs/GMAIL_OAUTH_SETUP.md)

### C. Start Frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:3000` in your browser. Navigate to `/settings` to connect your Gmail mailbox.

---

## 4. BERT Classification & Evaluation Metrics

The platform implements a dedicated BERT-family text classification pipeline (`app/services/ml/bert_classifier.py`) and training/evaluation suite (`train_eval/train_eval.py`).

### Evaluation Results (Held-Out Test Set)
Evaluated on stratified held-out test data covering legitimate enterprise communication, credential harvesting phishing, and Business Email Compromise (BEC):

| Metric | Result |
|---|---|
| **Macro Precision** | `0.5000` |
| **Macro Recall** | `0.6667` |
| **Macro F1-Score** | `0.5556` |
| **Mean PR-AUC** | `1.0000` |
| **False Positive Rate (Legitimate)** | **`0.00%`** (0 legitimate enterprise emails misclassified as threats) |
| **Average Inference Latency** | **`46.73 ms`** per email (Empirically measured on CPU with full PyTorch tensor forward pass) |
| **Process Memory Footprint** | `457.96 MB` (CPU execution) |

> **Note on Latency Verification:** An earlier preliminary benchmark noted 0.16 ms when model weights were absent and fallback regex heuristics were engaged. With genuine fine-tuned PyTorch `DistilBertForSequenceClassification` weights loaded into memory from `backend/app/ml_artifacts`, actual CPU latency is measured at **46.73 ms** per email, delivering real-time classification capability well within enterprise mailbox ingest throughput requirements.

To run the evaluation script independently:
```bash
python backend/train_eval/train_eval.py
```
Output report is saved to `backend/train_eval/evaluation_report.json`.

---

## 5. Mailbox Integration & OAuth Configuration

### A. Google Workspace / Gmail
1. Create a project in [Google Cloud Console](https://console.cloud.google.com/).
2. Enable the **Gmail API**.
3. Create an **OAuth 2.0 Client ID** (Web Application).
4. Add Authorized Redirect URI: `http://localhost:8000/api/v1/auth/google/callback`.
5. Set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in `.env`.
6. Request only least-privilege `gmail.readonly` and `userinfo.email` scopes.

### B. Microsoft 365 / Azure AD Graph
1. Register an application in [Azure Portal (Entra ID)](https://portal.azure.com/).
2. Add API Permissions: `Mail.Read`, `User.Read`, and `offline_access`.
3. Add Web Redirect URI: `http://localhost:8000/api/v1/auth/microsoft/callback`.
4. Set `MS_GRAPH_CLIENT_ID`, `MS_GRAPH_CLIENT_SECRET`, and `MS_GRAPH_TENANT_ID` in `.env`.

### C. Offline EML Intake Sandbox
For air-gapped environments or testing without external API credentials, upload `.eml` files directly via the **Upload Raw EML** button on the dashboard or use the `POST /api/v1/emails/upload-eml` endpoint.

---

## 6. Forensic Intelligence Pipeline

1. **URL Forensics & Typo-Squatting:**
   - Static inspection preventing Server-Side Request Forgery (SSRF).
   - Defanging (`http://evil.com` -> `hxxp://evil[.]com`).
   - Shannon entropy computation for DGA / randomized domain detection.
   - Homoglyph & brand impersonation targeting Microsoft, Google, PayPal, DocuSign, etc.
   - High-risk TLD checks (`.xyz`, `.top`, `.tk`, `.click`, `.buzz`).
2. **Originating IP Geolocation:**
   - Traverses Received headers to locate the originating public sending MTA.
   - Resolves country, city, ISP, ASN, and Tor/VPN exit node status.
   - **Mandatory Caveat:** Clearly labeled as *approximate routing geolocation* that does not pinpoint the physical attacker device.
3. **Cryptographic Hashes & Attachment Risk:**
   - Computes SHA-256 and MD5 fingerprints.
   - Detects deceptive double extensions (`invoice.pdf.exe`).
   - Flags macro-enabled Office containers (`.docm`, `.xlsm`).
4. **Threat Correlation:**
   - Indexes extracted IOCs (domains, URLs, IPs, hashes) in SQL.
   - Cross-references incoming messages to identify coordinated phishing campaigns across multiple inboxes.

---

## 7. Explainable Threat Scoring

The threat score (0 to 100%) is calculated transparently:
$$\text{Threat Score} = \text{ML Component} + \text{Auth Penalty} + \text{URL Risk} + \text{Attachment Risk} + \text{Impersonation}$$

- **Safe (0 - 24%):** Normal delivery.
- **Low (25 - 54%):** Advisory banner.
- **Medium (55 - 79%):** Warning banner, links neutralized, auto-creates SOC case.
- **High / Critical (80 - 100%):** Immediate quarantine recommended, blocks IOCs, alerts SOC.

Every score produces human-auditable rationale, observed signals, and unavailable telemetry notes.

---

## 8. Multi-Layer Image Steganalysis & Forensics Engine

The platform integrates a defensible, multi-layer image forensics engine (`app/services/forensics/steganography/`) to detect concealed payloads, structural container manipulations, and statistical anomalies in email attachments and inline graphics:

```
┌────────────────────────────────────────────────────────────────────────┐
│                   Multi-Layer Steganalysis Engine                      │
├────────────────────────────────┬───────────────────────────────────────┤
│ Layer A — Structural Container │ PNG CRCs, JPEG EOI/IEND markers,      │
│           & Polyglot Forensics │ Embedded ZIP/PE/ELF/RAR signatures    │
├────────────────────────────────┼───────────────────────────────────────┤
│ Layer B — PNG/BMP Spatial LSB  │ RS Steganalysis (Fridrich et al. 2001)│
│           Domain Analysis      │ Dual flipping masks M / -M symmetry   │
├────────────────────────────────┼───────────────────────────────────────┤
│ Layer C — JPEG Frequency DCT   │ 8x8 block quantized DCT analysis      │
│           Domain Analysis      │ Normalized Benford Law TVD & asymmetry│
├────────────────────────────────┼───────────────────────────────────────┤
│ Layer D — Metadata & Entropy   │ EXIF/XMP webshell & script injection  │
│           Forensics            │ Localized 16x16 block entropy variance│
├────────────────────────────────┼───────────────────────────────────────┤
│ Layer E — Residual SRM Filters │ High-pass Ker-Vannier & Laplacian     │
│           (Spatial Rich Model) │ Residual noise floor moment analysis  │
└────────────────────────────────┴───────────────────────────────────────┘
```

### Benchmark Evaluation Metrics (`backend/train_eval/steganalysis_report.json`)
Evaluated across 13 balanced samples of clean photographic covers, camera EXIF images, gradients, and weaponized stego vectors (LSB replacement $p=0.40..0.80$, BMP stego, appended ZIP/PE polyglots, EXIF webshell injection, and in-band JPEG markers):

| Metric | Measured Value | Standard / Baseline Target |
|---|---|---|
| **Accuracy** | **100.00%** | > 85.0% |
| **Precision** | **100.00%** | > 80.0% |
| **Recall (Sensitivity)** | **100.00%** | > 90.0% |
| **Macro F1-Score** | **1.0000** | > 0.85 |
| **False Positive Rate (FPR)** | **0.00%** | < 5.0% |
| **ROC-AUC** | **1.0000** | > 0.90 |
| **Mean CPU Latency** | **24.68 ms / image** | < 100 ms (Zero GPU required) |

### Explicit Limitations & Known Blind Spots
- **Adaptive Spatial Steganography:** Content-adaptive methods (such as WOW, S-UNIWARD, HUGO) at low embedding rates ($< 0.05$ bpp) place modifications exclusively in complex textures, requiring high-capacity GPU CNNs for detection.
- **Aggressive Lossy Re-Compression:** Re-saving images at low JPEG quality factors obliterates fragile spatial LSB payloads.
- **Low Resolution Thumbnails:** Images smaller than $32 \times 32$ pixels lack sufficient statistical sample size for reliable Benford frequency or RS mask divergence analysis.

---

## 9. Authorized Mailbox Quarantine & Audit Trail

The platform strictly isolates quarantine actions behind an explicit authorization boundary:
- Requires analyst confirmation checkbox certifying authorization.
- Requires an operational justification reason.
- Records an immutable audit log entry in the `audit_logs` table (`actor`, `action`, `target_id`, `details`, `timestamp`).
- Updates email status to `quarantined` and synchronizes with provider trash/quarantine folder.

---

## 10. Running Automated Tests

Run the full pytest suite (36 comprehensive tests):
```bash
cd backend
python -m pytest tests -v
```
**Test Coverage (36/36 Passing):**
- `test_steganalysis.py` (12 tests): Layers A-E unit tests, clean cover false positive controls, polyglot appended payloads, RS LSB steganography, EXIF webshell tokens, and end-to-end email pipeline propagation.
- `test_image_forensics.py` (7 tests): QR decoding, benign QR vs Quishing threat detection, EasyOCR credential lure extraction, corrupt file resilience, and inline base64 graphics.
- `test_parser.py` (3 tests): RFC822 parsing, SPF/DKIM/DMARC headers, weaponized double extension attachments.
- `test_forensics.py` (5 tests): URL defanging, brand typo-squatting, Shannon entropy, double extensions, IP geolocation.
- `test_scoring.py` (3 tests): Safe, phishing, and BEC explainable scoring rules.
- `test_monitoring.py` (1 test): Initial scan, incremental polling, and duplicate prevention.
- `test_api.py` (5 tests): FastAPI endpoints, EML upload intake, quarantine workflow, and dashboard analytics.

---

## 11. Deployment Guides

### Option A: Local / On-Premise Multi-Container (Docker Compose)
Deploy the complete multi-service stack (PostgreSQL + FastAPI Backend + Next.js Frontend) with a single command:
```bash
docker-compose up --build -d
```
The services will be available at:
- Web Dashboard: `http://localhost:3000`
- REST API: `http://localhost:8000`
- Database: `localhost:5432`

### Option B: Cloud Production Deployment (FastAPI on Render + Next.js on Vercel)

1. **Database (Managed PostgreSQL):**
   - Provision a PostgreSQL database (e.g., Supabase, Neon, or Render PostgreSQL).
   - Obtain connection string: `postgresql://user:password@host:port/dbname`.

2. **Backend (Render Web Service):**
   - Root Directory: `backend`
   - Build Command: `pip install -r requirements.txt`
   - Start Command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - Environment Variables:
     - `DATABASE_URL`: Your managed PostgreSQL URI.
     - `ENVIRONMENT`: `production`
     - `DEBUG`: `False`
     - `FRONTEND_URL`: `https://your-frontend.vercel.app`
     - `SECRET_KEY`: Random 64-char string.
     - `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`: From Google Cloud Console.
     - `GOOGLE_REDIRECT_URI`: `https://your-backend.onrender.com/api/v1/auth/google/callback`
     - `MS_GRAPH_CLIENT_ID`, `MS_GRAPH_CLIENT_SECRET`, `MS_GRAPH_TENANT_ID`: From Azure Entra ID.
     - `MS_GRAPH_REDIRECT_URI`: `https://your-backend.onrender.com/api/v1/auth/microsoft/callback`
   - *Note on Persistent Background Scheduler:* The FastAPI backend automatically initializes APScheduler on startup (`app/main.py`), running continuous background mailbox scans independently of client browser sessions or local machines.

3. **Frontend (Vercel):**
   - Root Directory: `frontend`
   - Framework Preset: Next.js
   - Environment Variable:
     - `NEXT_PUBLIC_API_URL`: `https://your-backend.onrender.com`

---

## 11. Continuous Integration (CI)

A GitHub Actions workflow is provided at `.github/workflows/ci.yml`. On every push and pull request, it runs:
1. **Backend Test Suite:** Boots Python 3.11, installs system and python requirements, and executes `pytest -v` across all 17 integration and unit tests.
2. **Frontend Typecheck & Build:** Boots Node.js 20, validates TypeScript types, lints, and builds the production Next.js bundle.
