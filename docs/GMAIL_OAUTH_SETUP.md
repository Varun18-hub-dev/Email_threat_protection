# Step-by-Step Guide: Connecting Your Personal Gmail Account via OAuth 2.0

**Project:** SIH26106 — AI-Powered Email Threat Detection, Geolocation and Forensic Intelligence Platform  
**Target:** Local testing with a personal Gmail account using official Google OAuth 2.0 and least-privilege read-only permissions (`gmail.readonly`).

---

## 1. Google Cloud Console Configuration

### Step 1.1: Create or Select a Google Cloud Project
1. Log in to [Google Cloud Console](https://console.cloud.google.com/).
2. In the top navigation bar, click the Project dropdown and select **New Project**.
3. Name your project (e.g., `SIH26106-Email-Threat-Intel`) and click **Create**.
4. Make sure your new project is selected in the top bar.

### Step 1.2: Enable the Gmail API
1. Navigate to **APIs & Services** → **Library** (or search for `Gmail API` in the search bar).
2. Click **Gmail API** from the results.
3. Click **Enable**.

---

## 2. Configure OAuth Consent Screen & Test Users

Google requires all OAuth apps to configure a consent screen before creating credentials.

### Step 2.1: OAuth Consent Screen Setup
1. Navigate to **APIs & Services** → **OAuth consent screen** (or **Google Auth Platform**).
2. Under **User Type**, choose **External** (this allows connecting personal `@gmail.com` accounts).
3. Click **Create**.
4. Fill in the required fields:
   - **App name:** `SIH26106 Email Threat Platform`
   - **User support email:** Select your personal Gmail address.
   - **Developer contact information:** Enter your personal Gmail address.
5. Click **Save and Continue**.

### Step 2.2: Add Least-Privilege Scopes
1. On the **Scopes** page, click **Add or Remove Scopes**.
2. Filter for `Gmail API` and select:
   - `.../auth/gmail.readonly` (*View your email messages and settings*)
   - `.../auth/userinfo.email` (*View your email address*)
3. Do **NOT** select any write, send, delete, or manage scopes.
4. Click **Update** and then **Save and Continue**.

### Step 2.3: Authorize Your Gmail as a Test User
> [!IMPORTANT]
> Because the application publishing status is set to **Testing**, Google will block any Google accounts not explicitly registered as test users.
1. On the **Test users** screen (or **Google Auth Platform → Audience → Test users**), click **Add Users**.
2. Enter your personal Gmail address (the exact account you will use for testing).
3. Click **Add**, then click **Save and Continue**.
4. Review the summary and return to Dashboard.

---

## 3. Create OAuth 2.0 Client Credentials

1. Navigate to **APIs & Services** → **Credentials**.
2. Click **+ Create Credentials** at the top, and select **OAuth client ID**.
3. Under **Application type**, select **Web application**.
4. Set **Name** to: `SIH26106 Local Dev Client`.
5. Under **Authorized redirect URIs**, click **+ Add URI** and enter the exact callback URL:
   ```
   http://localhost:8000/api/v1/auth/google/callback
   ```
   *(Note: Do not use `127.0.0.1` unless configured in both `.env` and Google Console; standard `localhost` is recommended).*
6. Click **Create**.
7. A dialog will appear displaying your **Client ID** and **Client Secret**. Keep this window open or copy them securely.

---

## 4. Local Environment Configuration

In your project root directory, ensure `.env` is configured with your newly generated credentials.

1. Open or create `.env` in the root repository folder (`c:\Users\Varun S\OneDrive\Desktop\smart\.env`).
2. Add your Google OAuth credentials:
   ```ini
   ENVIRONMENT=development
   DEBUG=True
   DATABASE_URL=sqlite:///./email_threat_platform.db
   SECRET_KEY=sih26106-local-dev-secret-key-32-bytes-secure

   # Google Workspace / Gmail OAuth 2.0 Credentials
   GOOGLE_CLIENT_ID=your-actual-client-id.apps.googleusercontent.com
   GOOGLE_CLIENT_SECRET=GOCSPX-your-actual-client-secret
   GOOGLE_REDIRECT_URI=http://localhost:8000/api/v1/auth/google/callback

   # Web Endpoints & CORS
   FRONTEND_URL=http://localhost:3000
   NEXT_PUBLIC_API_URL=http://localhost:8000/api/v1
   MONITORING_DEFAULT_INTERVAL_MINUTES=15
   ENABLE_IN_APP_SCHEDULER=True
   ```
3. Verify that `.env` is listed in `.gitignore` (already confirmed; Git ignores all `.env` files).

---

## 5. Starting the Platform & Connecting Your Mailbox

### Step 5.1: Start Backend API
Open a PowerShell terminal in the repository:
```powershell
cd backend
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```
You should see in the console logs:
```
INFO:     Application startup complete.
INFO:     Starting SIH26106 Threat Platform In-App Background Scheduler...
INFO:     Uvicorn running on http://0.0.0.0:8000
```

### Step 5.2: Start Next.js Frontend
Open a second PowerShell terminal in the repository:
```powershell
cd frontend
npm run dev
```
The frontend is available at `http://localhost:3000`.

### Step 5.3: Authorize Your Mailbox
1. Open your browser and navigate to: [http://localhost:3000/settings](http://localhost:3000/settings).
2. Under **Google Workspace / Gmail**, click **Authorize Google Mailbox**.
3. You will be redirected to Google's OAuth consent screen:
   - Select your personal Gmail account (the one registered as a test user in Step 2.3).
   - If Google displays the screen *"Google hasn’t verified this app"*, click **Advanced** → **Go to SIH26106 Email Threat Platform (unsafe)**. This warning is standard for all apps in Testing mode.
   - On the permissions screen, verify that only *"View your email messages and settings"* is requested.
   - Click **Continue**.
4. Google redirects back to:
   `http://localhost:8000/api/v1/auth/google/callback`
   which exchanges the authorization code for tokens, initializes your mailbox account in the database, and redirects back to:
   `http://localhost:3000/settings?connected=gmail`.
5. You will see a green banner:
   *"Google Workspace / Gmail account successfully connected! Incremental synchronization scheduled."*
6. Your Gmail account will now appear in the **Active Connected Mailboxes** table with status `idle` and mode `LIVE OAUTH`.

---

## 6. Verifying Ingestion, Threat Scoring, & Case Creation

### Step 6.1: Force an Initial Scan
In the **Active Connected Mailboxes** table on the Settings page, click the **Sync** button next to your Gmail account.
- The status indicator will transition to `syncing` (with pulsing amber indicator).
- The backend fetches the initial batch of messages via the Gmail API, parses raw RFC822 MIME data, runs the DistilBERT threat classifier, checks images for QR codes/OCR/steganography, and calculates composite risk scores.
- Once finished, status returns to `idle`, and `Last Synced` updates with the current timestamp.

### Step 6.2: Inspect Detected Emails & SOC Cases
1. Go to the **Live Monitor / Investigation** tab (`http://localhost:3000/investigation`).
   - All retrieved messages appear with threat scores (Safe, Low, Medium, High, Critical).
2. Click any email to view forensic telemetry:
   - BERT Classification (Probabilities for Phishing, BEC, Legitimate)
   - Extracted URLs, Domain reputation, Shannon Entropy, and typo-squatting
   - Image Forensics (QR quishing analysis, OCR text, Steganalysis structural markers)
   - Originating IP Geolocation (City, Country, ISP, Proxy/VPN flag)
   - Explainable Threat Score breakdown
3. Go to **Incident Cases** (`http://localhost:3000/cases`):
   - Any emails scoring $\ge 0.55$ automatically create an active SOC incident ticket with correlated IOCs.
4. Quarantine Verification:
   - Click **Quarantine Email** on any high-risk email. The modal requires confirmation and an analyst reason, enforcing audit logging.

---

## 7. Troubleshooting Common OAuth Issues

| Error | Cause | Resolution |
| :--- | :--- | :--- |
| `redirect_uri_mismatch` (Error 400) | The callback URI registered in Google Cloud Console does not match the URI in `.env`. | Ensure `http://localhost:8000/api/v1/auth/google/callback` is added under **Authorized redirect URIs** in Google Cloud Console Credentials. Avoid trailing slashes or using `127.0.0.1`. |
| `Access blocked: ... has not completed the Google verification process` | Your Gmail address is not added to the project's test users list. | In Google Cloud Console, navigate to **Google Auth Platform → Audience → Test users** (or **OAuth consent screen → Test users**), click **Add Users**, and enter your exact Gmail address. |
| `access_denied` / `user_cancelled` | You clicked "Cancel" on the Google consent page. | Click **Authorize Google Mailbox** again and approve the consent prompt. |
| `invalid_grant` / `exchange_failed` | Authorization code expired or was already used. | Clear your browser cache or re-click **Authorize Google Mailbox** to initiate a fresh OAuth session. |
| `401 Unauthorized` during sync | Token expired and refresh failed. | Verify `GOOGLE_CLIENT_SECRET` in `.env` is correct. The platform will automatically attempt token refresh; if revoked in Google Account settings, re-authorize via Settings. |
| "Google hasn't verified this app" screen | Normal for all applications in Testing status. | Click **Advanced** at the bottom left, then click **Go to SIH26106 (unsafe)** to proceed with testing. |
