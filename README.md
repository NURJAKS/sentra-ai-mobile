# Qalqan AI — Mobile Edition (Android + Backend + Family Shield)

**Qalqan AI (Mobile Edition)** is the standalone Android anti-phishing & anti-scam suite bundled with its required FastAPI backend, Family Shield Telegram bot, and self-hosted Danger Zones Leaflet map.

> This repository packages **only the Mobile edition** (`mobile-android/`, `backend/`, and `map/`) so you can build the APK, install it on Android, or self-host its backend in minutes — without the Web landing page, Streamlit dashboard, or Chrome extension.

---

## Direct APK Download & Installation

- **Direct HTTPS download (latest verified v1.2.0 Qalqan AI release APK):**  
  https://globalguard.92.5.154.45.sslip.io/download/qalqan-ai.apk  
  (legacy alias: https://globalguard.92.5.154.45.sslip.io/download/sentra-ai.apk)
- **Built Release APK path (after `./gradlew assembleRelease`):**  
  `mobile-android/app/build/outputs/apk/release/app-release.apk`
- **Install onto a connected Android device via ADB:**
  ```bash
  adb install -r mobile-android/app/build/outputs/apk/release/app-release.apk
  ```

---

## Included Modules

| Component | Path | Description |
| :--- | :--- | :--- |
| **Android App (Kotlin / Jetpack Compose)** | `mobile-android/` | Real-time Link Gatekeeper, Chrome URL-bar Accessibility Shield, WhatsApp/SMS/Fake-1414 Notification Shield, 1-Tap QR Scanner, Telegram Channel/Screenshot/TDLib Inspector, Law & Order Danger Zones Map, KZ Anti-Phone-Fraud AI Assistant, Family Shield pairing, and offline AFM RK SQLite blacklist. |
| **FastAPI Backend** | `backend/` | Mobile API (`/v1/mobile/*`, `/v1/family/*`, `/v1/telegram/*`, `/v1/map/hazards`, `/v1/assistant/kz-fraud`), hybrid Gemini + SAQ XLM-R ONNX scam detector, SQLite storage, and AFM RK rules sync. |
| **Family Shield Telegram Bot** | `backend/telegram_bot.py` | Pairs a guardian's Telegram with a protected Android device and delivers real-time interactive threat alerts (Block / Allow / Report). |
| **Danger Zones Map (Leaflet)** | `map/` | Self-hosted Leaflet map embedded by the Android `LawOrderScreen` WebView, mounted automatically at `/map/` by the backend. |

---

## Building the Android APK

Requires **JDK 17+** and **Android SDK (API 35)** (`sdk.dir` in `mobile-android/local.properties` or `ANDROID_HOME` env var).

### 1. Default build (uses the live Sentra AI backend)
```bash
cd mobile-android
./gradlew testDebugUnitTest assembleRelease
```
Output APK:
`mobile-android/app/build/outputs/apk/release/app-release.apk`

### 2. Custom self-hosted backend build
Override `API_BASE_URL` and `MAP_URL` via Gradle properties:
```bash
cd mobile-android
./gradlew assembleRelease \
  -PAPI_BASE_URL=https://api.your-domain.com/ \
  -PMAP_URL=https://api.your-domain.com/map/
```

---

## Running the Backend Locally

### Option A: Docker Compose (Recommended)
```bash
cp .env.example .env
# Optionally set GOOGLE_API_KEY and TELEGRAM_BOT_TOKEN in .env
./start.sh
```
With the optional Family Shield Telegram Bot:
```bash
docker compose --profile bot up --build -d
```

### Option B: Local Python (Without Docker)
Requires Python 3.11+:
```bash
./start.sh --local
```

Endpoints once running:
- **Health:** `http://localhost:8000/health`
- **Swagger API Docs:** `http://localhost:8000/docs`
- **Danger Zones Map:** `http://localhost:8000/map/`
- **Mobile Rules Sync:** `http://localhost:8000/v1/mobile/rules-sync`
