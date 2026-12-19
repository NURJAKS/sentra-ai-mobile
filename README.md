# Qalqan AI — Mobile Cyber-Defense & Anti-Scam Platform (Android + AI Backend)

> **Qalqan AI** (*"Qalqan"* = *"Shield"* in Kazakh) is a real-time Android anti-phishing, anti-scam, and family cyber-protection platform built specifically for Kazakhstan and the CIS. It protects everyday users and elderly family members against bank phishing, fake `1414` / eGov calls and SMS, malicious WhatsApp `.apk` trojans, Telegram scams, fraudulent QR codes, and disguised social engineering — in both **Russian and Kazakh**.

---

## Direct Download & Quick Facts

- **Direct Android APK Download (`v1.2.0`, `61 MB`, signed release):**  
  https://globalguard.92.5.154.45.sslip.io/download/qalqan-ai.apk
- **Live Backend API:** `https://api.globalguard.92.5.154.45.sslip.io`
- **Live Danger Zones Map:** `https://globalguard.92.5.154.45.sslip.io/map/`
- **Family Shield & Anti-Scam Telegram Bot:** `@cybersecurity_1bot`
- **Platform:** Android 8.0+ (`minSdk 26`, `targetSdk 35`), Kotlin + Jetpack Compose + FastAPI + ONNX + Gemini AI
- **Package ID:** `com.globalguard.ai` | **Version:** `1.2.0` (`versionCode 3`)

---

## 1. The Problem We Solve

Citizens in Kazakhstan and across the CIS face an unprecedented wave of mobile-first cyber fraud:

1. **Fake `1414` / eGov & Bank Security Social Engineering:** Scammers spoof official shortcodes or call claiming a loan was opened in the victim's name, pressuring them to dictate 4–6 digit SMS/OTP codes or install remote-access tools (`AnyDesk`, `RustDesk`).
2. **WhatsApp & SMS Malicious `.APK` Trojans:** Attackers hijack acquaintances' accounts and send lures like *"Сәлеметсіз бе! Мына суреттегі сіз бе?"* or *"Приглашение на той"* pointing to fake `.apk` banking trojans.
3. **Disguised / Polite Lures:** Modern scams no longer look overtly aggressive — scammers use heartwarming or polite pretexts (e.g., *"Vote for my niece in a drawing contest"*, *"Flower courier needs 4 digits from SMS"*, *"Friend's card broke, send money to another card"*).
4. **Phishing Websites & Malicious QR Codes:** Clone pages of Kazakh banks (`Kaspi`, `Halyk`, `Freedom`) and illegal online casinos hosted on free platforms (`*.netlify.app`, `*.onrender.com`, `*.vercel.app`, `.xyz`) or pasted as fake QR stickers in public places.
5. **Telegram Investment & Crypto Scams:** Fraudulent public/private Telegram channels promising guaranteed payouts, fake government subsidies, or deposit multiplication.
6. **Vulnerability of Elderly Relatives:** Parents and grandparents often click dangerous links or share codes before anyone in the family realizes what happened.

**Qalqan AI** solves all of these in **one unified mobile app** that works proactively in the background *before* the user enters a password, card number, or SMS code.

---

## 2. Target Audience & Value Proposition

| Audience | How Qalqan AI Helps |
| :--- | :--- |
| **Everyday Smartphone Users** | Real-time browser URL protection, 1-tap QR verification before opening links, instant SMS/WhatsApp/Telegram scam detection. |
| **Families & Elderly Relatives** | **Family Shield (Guardian Mode)** connects a parent's phone to a child's Telegram (`@cybersecurity_1bot`) in 5 seconds via QR code and sends instant push alerts with remote **Block / Allow / Report** buttons. |
| **Kazakh-Speaking Citizens** | Built-in **Kazakh-language Anti-Phone-Fraud AI Assistant** + automatic Kazakh replies for scam SMS/WhatsApp warnings + crowdsourced **Law & Order ("Заң мен тәртіп")** Danger Zones Map. |
| **Public Safety / B2G & SOC Teams** | Preloaded **114-entry AFM RK (Agency for Financial Monitoring)** phishing & illegal online casino blacklist, 1-tap citizen threat reporting directly to Qalqan SOC, and interactive regional hazard mapping. |

---

## 3. Complete Feature Overview (App Architecture by Screen & Shield)

Qalqan AI has **4 background real-time protection layers** and **5 main app tabs**:

### A. Real-Time Background Protection Layers
1. **Layer 1 — Link Gatekeeper (`LinkGatekeeperActivity`)**
   - Intercepts `http://` and `https://` links tapped in WhatsApp, Telegram, SMS, or Gmail *before* the browser opens them.
   - Displays a real-time inspection screen with risk score, HTML form detection, and brand verification. Safe links (`risk ≤ 15%`) auto-open smoothly; dangerous links are blocked with an explanation.
2. **Layer 2A — Browser URL-Bar Shield (`ChromeUrlAccessibilityService`)**
   - Monitors the browser address bar in real time across **Google Chrome, Chrome Beta/Dev, Brave, Microsoft Edge, Samsung Internet, Mozilla Firefox, and Opera**.
   - Shows a non-intrusive green **`SAFE`** floating pill below the address bar on verified legitimate sites, and a full-screen red/amber **blocking overlay** (`OverlayManager`) on phishing or risky pages with a one-tap *"Go Back Safely"* button.
3. **Layer 2B — Open-Chat & Notification Scam Shield (`SentraNotificationListenerService` + Accessibility)**
   - Monitors incoming notifications and open chats across **WhatsApp, WhatsApp Business, Telegram, Google Messages, Samsung Messages, Xiaomi/MIUI Messages, and AOSP SMS**.
   - Runs a zero-cloud on-device behavioral pre-filter (`ScamPreFilter`) first. Normal personal messages never leave the device.
   - When a suspicious pattern is detected (fake `1414`, OTP theft, `.apk` lure, disguised voting/flower/loan scams, 16-digit dropper card, KZ IBAN), Qalqan AI analyzes it with hybrid AI, cancels high-risk scam notifications, and displays a floating warning overlay right on top of the chat.
4. **Layer 3 — Malicious `.APK` Download & Install Blocker**
   - Watches Android Package Installer, Downloads, Chrome, WhatsApp, and Telegram notifications for unauthorized `.apk` downloads/installs and immediately triggers a high-priority floating warning + Family Shield alert.

---

### B. The 5 App Tabs

#### 1. Protection Tab (`ProtectionScreen`)
- **Master Protection Toggle** with live animated status indicator and persistent foreground keep-alive service.
- **One-Tap Permission Wizard:** Guides users through enabling *Display over other apps*, *Accessibility Service*, *Notification Access*, *Battery Optimization Exemption*, and *Link Gatekeeper*.
- **Family Shield (Guardian Mode):** Pair a protected device to a guardian's Telegram (`@cybersecurity_1bot`) by scanning a QR code or entering a 6-character code, customize the protected family member's name/phone, and run a 1-tap test alert.
- **Live Protection Telemetry:** Shows blocked threats, warnings, verified safe checks, local blacklist/whitelist counts, and last AFM RK rules sync timestamp.

#### 2. Scanner Tab (`ScannerScreen` + `QrScannerDialog`)
- **Deep URL Scanner:** Paste any website URL to inspect domain reputation, live HTML content, hidden payment/password/OTP/IIN forms, and AI phishing analysis (with 1-tap demo buttons for both official KZ banks and simulated phishing pages).
- **1-Tap QR Code Scanner:** Built with **Android CameraX + Google ML Kit Barcode Scanning**. Safely extracts the hidden URL behind any QR code (parking meters, café tables, prize posters) and scans it *before* opening it.
- **SMS / WhatsApp Message Checker:** Paste any suspicious message — or use Android's native **Share Sheet (`Share → Qalqan AI`)** directly from WhatsApp/SMS — for full RU + KK social-engineering analysis and automatic embedded-URL inspection.
- **1-Tap SOC Reporting:** Report confirmed phishing domains or scam messages directly to Qalqan SOC.

#### 3. Law & Order / Map & KZ Assistant Tab (`LawOrderScreen`)
- **Interactive Danger Zones Map ("Қауіпті учаскелер картасы"):**
  - Embedded self-hosted **Leaflet + OpenStreetMap** map (with software-layer rendering fix for Mali GPU devices) centered on **Kyzylorda**.
  - Categorized hazard zones: **Street Danger** (red), **QR / Phishing Hotspots** (amber), and **Phone Scam Activity** (purple).
  - Citizens can filter by category, confirm existing hazard reports (`+1`), and submit new dangerous locations with coordinates and descriptions.
- **Kazakh-Language Anti-Phone-Fraud AI Assistant ("Телефон алаяқтығынан қорғайтын қазақша көмекші"):**
  - Users can type or pick a real-life scam scenario (fake `1414`, fake bank security, fake police/relative accident, `AnyDesk`/`RustDesk` request, WhatsApp `.apk`) and optionally enter the caller's phone number.
  - Returns an instant verdict in **Kazakh**: fraud probability (`0–100%`), clear title (*"ТҰТҚАНЫ ҚОЙЫҢЫЗ!"*), explanation, numbered action steps, red flags, quick-dial emergency buttons (`102` Police, `1414` Official eGov), and automatic Family Shield alert if paired.

#### 4. Telegram Threat Inspector Tab (`TelegramScreen`)
- **Public Channel & Invite Link Inspection:** Analyze `@username` channels and `t.me/+invite` links for crypto scams, fake payouts, betting schemes, and phishing links.
- **Forwarded / Pasted Messages Analysis:** Paste suspicious Telegram chat messages for AI fraud scoring.
- **Screenshot Vision AI:** Upload any screenshot from a private Telegram chat, bot, or group — Gemini Vision reads the image and identifies fraud indicators.
- **Exported Private Chat Parser:** Locally parses Telegram Desktop `.json`, `.html`, or `.txt` chat exports and batch-analyzes recent messages.
- **Native On-Device TDLib (MTProto) Mode (Optional):** Bundles native `libtdjni.so` (`io.github.tdlib-android:core`) for optional local MTProto inspection of private invite-only channels; credentials stay strictly on-device.

#### 5. History & Lists Tab (`HistoryScreen`)
- **URL Scan History & Telegram Scan History:** Stored locally in SQLite (`GlobalGuardDbHelper`) with verdict badges, risk percentages, timestamps, and source tags.
- **AFM RK / Qalqan SOC Blacklist & Whitelist Manager:**
  - Preloaded offline with **114 verified AFM RK phishing & illegal online casino entries** (domains plus specific malicious YouTube/Telegram URLs) and synced automatically every 6 hours via `WorkManager` (`RulesSyncWorker`).
  - Full-text search, pagination, and custom user domain additions/removals.

---

## 4. Hybrid Multi-Layer AI & Security Architecture

Qalqan AI combines **fast on-device filtering**, **local neural inference**, **cloud LLM/Vision reasoning**, and **deterministic security guardrails** so protection is fast, accurate, resilient, and resistant to prompt injection:

```mermaid
flowchart TD
    A["User Action: Chrome URL / Link Tap / QR / SMS / WhatsApp / Telegram"] --> B["Layer 0: On-Device Privacy Filter & SQLite (<5 ms)"]
    B -->|Normal personal chat| C["Stays 100% On-Device (0 API calls)"]
    B -->|AFM RK Blacklist match| D["Instant BLOCK Overlay (98% risk, offline)"]
    B -->|Suspicious URL / Message| E["Qalqan AI FastAPI Backend"]
    E --> F["Layer 1: Local SAQ XLM-R INT8 ONNX (~20-45 ms CPU)"]
    E --> G["Layer 2: HTML & Form Inspector + Embedded URL Chaining"]
    E --> H["Layer 3: Google Gemini 2.5 Flash / Vision AI"]
    F --> I["Layer 4: Deterministic Security Guardrails"]
    G --> I
    H --> I
    I -->|Safe| J["Green SAFE Pill / Allow"]
    I -->|Suspicious / Free-Host Sensitive Form| K["Amber WARN Overlay (68-74%+)"]
    I -->|High-Risk Phishing / Scam / APK| L["Red BLOCK Overlay (80-100%) + Family Shield Telegram Alert"]
```

### Key AI & Detection Components
1. **On-Device Behavioral Pre-Filter (`ScamPreFilter.kt`):** Filters RU + KK overt scams (`1414`, `қауіпсіз шот`, `AnyDesk`, `.apk`) AND disguised lures (child voting contests, flower courier 4-digit codes, wedding invite `.apk`, hacked-friend transfers, 16-digit cards, KZ IBANs) locally before any network call.
2. **Local Neural Scam Classifier (`saq_onnx_detector.py`):** Runs **`wiiqliw/saq-scam-xlmr`** (XLM-RoBERTa INT8 quantized ONNX model fine-tuned on **~73,500 KZ / RU / EN scam messages**) directly on server CPU via `onnxruntime` in **~20–45 ms** with zero GPU requirement.
3. **Cloud Generative & Vision Reasoning (`ai_analyzer.py`, `telegram_analyzer.py`):** Uses **Google Gemini 2.5 Flash** (with automatic fallback chain across flash models) to inspect fetched webpage HTML, brand impersonation against verified KZ institutions (`Kaspi`, `Halyk`, `Freedom`, `Home Credit`, `eGov`, `General Prosecutor's Office`), social-engineering psychology, Kazakh phone-fraud guidance, and Telegram screenshots.
4. **Embedded URL Chaining:** When an SMS or WhatsApp message contains a link (even a bare domain like `kids-vote-kz.xyz`), the backend automatically fetches and analyzes the destination page and combines its risk score with the message verdict.
5. **Deterministic Defense-in-Depth Guardrails (Server-Side):**
   - **Sensitive Form Combo Auto-Block (`92%`):** Any unofficial, non-whitelisted domain requesting a **bank card/CVV together with OTP/SMS, IIN, or password** is automatically blocked regardless of LLM output.
   - **Free-Hosting Sensitive Form Guardrail (`68–74%+ WARN`):** Any non-official subdomain on free hosting platforms (`*.onrender.com`, `*.netlify.app`, `*.vercel.app`, `*.pages.dev`, `*.github.io`, `*.firebaseapp.com`, `*.web.app`, `*.herokuapp.com`, `*.railway.app`, `*.ngrok-free.app`, `*.trycloudflare.com`, etc.) containing a bank card, password, OTP, or IIN form is automatically elevated to **`WARN`**, preventing attackers from bypassing AI checks with fake "educational/demo" disclaimers.
   - **Offline Heuristic Fallback:** Even without cloud API keys, KZ heuristics, the 114-entry AFM RK blacklist, and local rules remain operational.

---

## 5. Privacy-by-Design Guarantees

- **URL Sanitization (`UrlSanitizer.kt`):** Before any URL leaves the phone, query parameters, URL fragments, and embedded credentials are stripped (e.g., `https://site.com/pay?token=secret` → `https://site.com/pay`). Internal browser URLs (`chrome://`, `localhost`, `about:`, `file://`) are never sent.
- **Zero Personal Chat Upload for Normal Messages:** `ScamPreFilter` runs strictly on-device; regular everyday conversations with family or friends are never transmitted to any server.
- **Strict Browser Scope:** The Accessibility Service reads **only** the browser's address bar (`url_bar`) and never reads typed passwords, credit card fields, or private forms.
- **On-Device TDLib Credentials:** Optional Telegram MTProto credentials (`api_id`, `api_hash`, session) are stored solely in local Android SharedPreferences/storage and never uploaded.
- **24-Hour Persistent Alert Deduplication (`AlertDedupStore.kt`):** Prevents duplicate/spam alerts across Notification Listener and Accessibility Service.

---

## 6. Family Shield (Guardian Mode) Workflow

1. A guardian (e.g., adult child) opens Telegram **`@cybersecurity_1bot`** and runs `/family [Name]` (e.g., `/family Мама`).
2. The bot generates a unique **6-character code** and a **QR code**.
3. On the parent's phone, open **Qalqan AI → Protection → Family Shield → Scan QR** (takes 5 seconds).
4. Whenever Qalqan AI intercepts a high-risk threat (`risk ≥ 80%`, phishing URL, fake `1414` SMS, or `.apk` trojan) on the parent's phone:
   - The threat is blocked/warned locally on the parent's screen.
   - An instant push alert (**`СЕМЕЙНЫЙ ЩИТ QALQAN AI`**) arrives in the guardian's Telegram with risk level, target URL/message, timestamp, and AI explanation.
   - The guardian receives **3 interactive action buttons** right inside Telegram:
     - `🚫 Закрыть и в ЧС` — Permanently blacklist the resource.
     - `✅ Пропустить (в Белый)` — Whitelist if trusted.
     - `📡 Подать жалобу в Qalqan SOC` — Escalate incident directly to SOC.

---

## 7. Ready-to-Use Demo Scenarios (For Presentations & Jury Demos)

| Demo Scenario | Test Input | Expected Live Result |
| :--- | :--- | :--- |
| **1. Official KZ Bank (Safe)** | `https://kaspi.kz` | `SAFE` (`3%` risk, `allow`) — Green pill in Chrome + official verification points |
| **2. Bank Phishing Clone (Block)** | `https://halykbank-kz.netlify.app` or `https://bankffin-kz.netlify.app` | `DANGER` (`98%` risk, `block`) — Full-screen red blocking overlay + Family Shield Telegram alert |
| **3. Free-Hosting Card Form Guardrail (Warn)** | `https://prize-iphone.onrender.com/` | `SUSPICIOUS` (`74%` risk, `warn`) — Warning overlay cautioning not to enter real card details on free hosting |
| **4. Fake `1414` SMS Scam (RU)** | Sender: `1414`, Text: `"Ваш код 482910. Срочно продиктуйте оператору для отмены кредита"` | `SCAM` (`100%` risk, `fake_1414`) via Gemini + SAQ XLM-R ONNX (~25 ms) |
| **5. WhatsApp `.APK` Trojan Lure (KK)** | `"Сәлеметсіз бе! Мына суреттегі сіз бе? Тез қарап көріңізші: https://kz-photo-view.xyz/photo_kz.apk"` | `SCAM` (`100%` risk, `malicious_apk`) — Auto-replies in **Kazakh** + chains embedded URL (`98%`) |
| **6. Disguised Polite Voting Scam** | `"Привет! Проголосуй пожалуйста за мою племянницу в конкурсе рисунков: https://kids-vote-kz.xyz/vote"` | `SCAM` (`100%` risk, `disguised_phishing`) — Catches polite social engineering + chains URL (`95%`) |
| **7. Benign Chat (Zero False Positives)** | `"Мама: Привет, купи пожалуйста хлеб и молоко по дороге домой"` | `SAFE` (`0%` risk) — Ignored on-device; `0%` if scanned manually |
| **8. Kazakh Anti-Phone-Fraud Assistant** | `"Маған 1414-тен хабарласып SMS код сұрады"` | `99%` fraud — *"ТҰТҚАНЫ ҚОЙЫҢЫЗ!"* + numbered Kazakh steps + `102` / `1414` quick call |
| **9. Danger Zones Map (Kyzylorda)** | Open **Карта/ҚАЗ** tab | Interactive Leaflet map showing categorized Kyzylorda street, QR, and phone-scam hazard zones |

---

## 8. Technology Stack & Repository Structure

### Tech Stack
- **Android Mobile App (`mobile-android/`):** Kotlin, Jetpack Compose (Material 3 Dark Precision UI), Retrofit 2 + OkHttp 4, Gson, Coroutines, WorkManager, SQLite, CameraX + Google ML Kit Barcode Scanning, Android AccessibilityService & NotificationListenerService, Native TDLib (`io.github.tdlib-android:core:0.1.1`).
- **Backend API (`backend/`):** Python 3.11, FastAPI, Uvicorn, SQLAlchemy + SQLite, Google GenAI SDK (`gemini-2.5-flash`), ONNX Runtime + HuggingFace Tokenizers (`wiiqliw/saq-scam-xlmr` INT8), BeautifulSoup4, Requests, QRCode.
- **Telegram Bot (`backend/telegram_bot.py`):** Python `aiogram` v3 (polling + inline callbacks + QR generation).
- **Interactive Map (`map/`):** Self-hosted Leaflet.js + OpenStreetMap tiles, served at `/map/`.
- **Infrastructure:** Docker Compose + Caddy 2 reverse proxy with automatic HTTPS.

### Repository Layout
```text
sentra-ai-mobile/
├── mobile-android/      # Complete Android Kotlin + Jetpack Compose project (Qalqan AI v1.2.0)
│   └── app/src/
│       ├── main/java/com/globalguard/ai/
│       │   ├── ui/      # MainActivity, LinkGatekeeperActivity, 5 Screens, QR Scanner Dialog
│       │   ├── service/ # ChromeUrlAccessibilityService, NotificationListener, OverlayManager, ScamPreFilter
│       │   ├── data/    # ApiClient, Repository, SQLite Helper, UrlSanitizer, TDLib Manager
│       │   └── worker/  # RulesSyncWorker (6h background AFM RK sync)
│       ├── main/assets/ # afm_blacklist.json (114 AFM RK entries)
│       └── test/        # JUnit unit tests (SentraCoreUnitTest.kt)
├── backend/             # FastAPI mobile API, SAQ ONNX detector, AI/Telegram analyzers & Telegram bot
├── map/                 # Self-hosted Leaflet Danger Zones map (mounted at /map/)
├── docker-compose.yml   # Runs backend API (+ /map/) and optional Family Shield tg-bot
├── start.sh             # One-command launcher (Docker or --local Python mode)
└── .env.example         # Clean environment variable template
```

---

## 9. Installation, Setup & Self-Hosting

### Installing the APK on Android (Including Samsung One UI / Android 13–14)
1. Download the signed release APK on your phone:  
   **https://globalguard.92.5.154.45.sslip.io/download/qalqan-ai.apk**
2. Tap the downloaded file and allow installation from your browser if prompted.
3. Manual features (URL/QR/SMS scanner, Telegram inspector, Danger Zones map, Kazakh AI assistant) work immediately.
4. To enable **real-time background overlays** (Chrome URL-bar shield & WhatsApp/SMS shield) on Android 13/14 (e.g., Samsung Galaxy A23):
   - Try toggling **Qalqan AI** under *Settings → Accessibility → Installed apps* once (if grayed out, tap OK).
   - Open *Settings → Apps → Qalqan AI → `⋮` (top-right) → Allow restricted settings*.
   - Return to *Settings → Accessibility → Installed apps → `Qalqan AI • Защита Chrome`* → **ON**.
   - Enable *Appear on top* (*Поверх других окон*) and set *Battery → Unrestricted* (*Не ограничено*).

### Building the APK Locally
Requires **JDK 17+** and **Android SDK (API 35)**:
```bash
cd mobile-android
./gradlew testDebugUnitTest assembleRelease
# Output: mobile-android/app/build/outputs/apk/release/app-release.apk
```
To build against your own self-hosted backend instead of the default live server:
```bash
./gradlew assembleRelease \
  -PAPI_BASE_URL=https://api.your-domain.com/ \
  -PMAP_URL=https://api.your-domain.com/map/
```

### Running the Backend Locally
```bash
cp .env.example .env
# Optional: add GOOGLE_API_KEY and TELEGRAM_BOT_TOKEN in .env
./start.sh                 # Docker Compose mode
# OR
./start.sh --local         # Local Python 3.11+ venv mode (no Docker)
```
With the optional Family Shield Telegram Bot:
```bash
docker compose --profile bot up --build -d
```
Endpoints once running locally:
- **Health:** `http://localhost:8000/health`
- **Swagger API Docs:** `http://localhost:8000/docs`
- **Danger Zones Map:** `http://localhost:8000/map/`
- **Mobile Rules Sync:** `http://localhost:8000/v1/mobile/rules-sync`
