# PhoneCluster Companion (Android App)

**PhoneCluster Companion** is the native Android control app (`android/`, Kotlin + Jetpack Compose + Material 3) for monitoring and operating a PhoneCluster Master from your daily phone or an Android Emulator.

It uses only AndroidX, Jetpack Compose, Kotlin Coroutines, `java.net.HttpURLConnection`, and Android's built-in `org.json` — with zero third-party HTTP/JSON runtime dependencies.

---

## Features

- **Connect & Unlock**: Strict Master URL validation (`http://` / `https://` only, strips trailing slashes, rejects embedded `user:pass@` credentials and control/whitespace characters), one-tap `Emulator (10.0.2.2:8080)` chip, masked Dashboard Token input, and opt-in `Remember connection` (off by default).
- **Fleet Tab**:
  - Summary KPI card: online phones (`online/total`), live cluster power (watts + estimated monthly cost), and sample age parsed from `X-PhoneCluster-Sample-Age`.
  - **Needs Attention** card with color-coded severity badges (`Critical`, `Warning`, `Info`) and actionable CLI fix hints.
  - **Phone Cards** displaying `Ready` / `Health unavailable` / `Offline` badges, USB / Wi-Fi active plane chips, CPU/load, RAM, temperature, and battery status. Tap any phone to inspect full diagnostics, **Cordon / Uncordon**, or toggle **No-Battery Mode**.
- **Apps Tab** (`Deployed` | `Catalog`):
  - **Deployed**: inspect running services, ports, status, and trigger `Start` / `Stop` / `Restart` or 1-tap `Upgrade` when `/api/apps/upgrades` reports an available update.
  - **Catalog**: live search and category filter chips across all 1,070 built-in homelab profiles (RAM, preferred tiers, architecture) with a 1-tap Deploy confirmation dialog.
- **Ops Tab**:
  - **Cluster Self-Test**: trigger `Run Dry-Run` or `Run Full` (`/api/selftest`) and inspect per-step `PASS` / `FAIL` / `SKIP` results with fix hints.
  - **App Storage & Quotas**: live per-app volume usage bars and quota status badges (`/api/storage/volumes`).
  - **Backups & Failover**: backup schedules, archive counts, verification state, and recent failover events (`/api/reliability`).
  - **Recent Logs**: merged cluster log stream viewer (`/api/logs/recent`) with `All` / `WARN` / `ERROR` filters.
  - Gracefully handles HTTP `404` on optional newer endpoints so the app works across both older and newer PhoneCluster Masters.
- **Settings Tab**: Night (dark slate + Ember `#E85D3F`), Daylight, and High-Contrast themes; auto-refresh interval (`3s`, `10s`, or `Manual`; it pauses while the app is not on the screen); and **Lock & Disconnect**.

---

## Prerequisites

- **JDK 17+** (tested with OpenJDK 25 / Temurin 21, targeting JVM 17 bytecode)
- **Android SDK** with `platforms;android-36`, `build-tools;36.0.0`, and `platform-tools` (`adb`)
- Point Gradle at your Android SDK via `ANDROID_HOME` (or `ANDROID_SDK_ROOT`) or an untracked `android/local.properties`:

```properties
sdk.dir=/path/to/Android/Sdk
```

> Never commit `android/local.properties`, `.gradle/`, or `android/app/build/` — they are excluded in `android/.gitignore`.

---

## Building, Testing & Installing

Run unit tests and assemble the debug APK from the `android/` directory:

```bash
cd android
./gradlew testDebugUnitTest assembleDebug
```

The built debug APK is written to:

```text
android/app/build/outputs/apk/debug/app-debug.apk
```

### Installing on an Emulator or USB Device

Using the Android CLI (`android`):

```bash
cd android
android run
```

Or directly via `adb`:

```bash
adb install -r android/app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.phonecluster.companion/.MainActivity
```

---

## Connecting to Your PhoneCluster Master

First, ensure your Master Dashboard is running and print your Dashboard Token on the Master host:

```bash
pc dashboard-login show
pc dashboard --bind 0.0.0.0 --port 8080 --require-auth
```

Then choose the right Master URL in the app:

| Environment | Example Master URL | Notes |
| --- | --- | --- |
| **Android Emulator (host Master)** | `http://10.0.2.2:8080` | Tap the **Emulator (10.0.2.2:8080)** quick-fill chip on the Connect screen. `10.0.2.2` routes to the host machine's loopback interface. |
| **Local LAN (Wi-Fi / USB router)** | `http://192.168.1.50:8080` | Cleartext HTTP is permitted by `network_security_config.xml` for local homelab Master ports. |
| **Tailscale / HTTPS Remote Access** | `https://master-box.tail1234.ts.net` | Uses Android's standard system trust anchors for TLS verification. |

### CSRF & Auth Compatibility

Non-browser native clients send:

- `Authorization: Bearer <token>` on authenticated `GET` and `POST` requests
- `Content-Type: application/json; charset=utf-8` and `X-PhoneCluster-Client: android-companion` on `POST` requests
- Zero browser cross-origin headers (`Origin`, `Referer`, `Sec-Fetch-Site`)

This cleanly satisfies PhoneCluster Master's same-origin CSRF checks and rate-limited token authentication. Note that mutating controls (cordon, no-battery, upgrades, self-test) require Master dashboard login to be enabled (`pc dashboard-login on` or `--require-auth`).

---

## Security & Lock Behavior

- **Remember connection is OFF by default**: when unchecked, the Dashboard Token exists only in memory for the active session.
- **No cloud backups**: `AndroidManifest.xml` sets `android:allowBackup="false"` and excludes `sharedpref` in both `backup_rules.xml` and `data_extraction_rules.xml`, so remembered credentials are never uploaded to cloud backup or device transfer.
- **No blind redirects**: `HttpURLConnection.instanceFollowRedirects = false` prevents `Authorization: Bearer` headers from leaking across redirects.
- **Instant Lock scrubbing**: tapping the **Lock** button in the top bar calls `SessionState.lock()`, which:
  1. Immediately clears the in-memory token, connected Master URL, live fleet snapshot, power metrics, attention items, deployed apps, catalog profiles, volume quotas, self-test results, reliability records, and recent logs.
  2. Cancels background auto-refresh and self-test poll coroutines and increments `sessionGeneration` so any late in-flight HTTP response from before locking is discarded.
  3. Returns immediately to the Connect / Unlock screen with an empty token field.
- **Lock & Disconnect** (in Settings) performs a full Lock *and* wipes any locally saved connection preferences.
