# Unified Multi-Brand 3D Print Farm Guide

**Control Prusa, Bambu Lab, Elegoo, Snapmaker (including Snapmaker U1), Sovol, Creality, Voron, QIDI, FlashForge, Anycubic, and Duet3D printers from one self-hosted PhoneCluster app — with unified cameras, direct OrcaSlicer upload, Spoolman filament tracking, and local AI failure detection running on a second phone.**

---

## Which one should I use?

Pick **one farm**, then add **add-ons** if you want them. Add-ons share no apps with a farm, so deploying one never
redeploys or moves your farm's controller.

**1. Your farm (pick one):**

| Your situation | Deploy | What you get |
| :--- | :--- | :--- |
| **Not sure, any mix of brands** (Prusa, Bambu, Elegoo, Snapmaker, Sovol, Creality, Voron, QIDI…) | **`unified-printfarm-stack`** ★ start here | PrintFarm Hub (one UI for 40+ models, `:8185`), cameras (go2rtc), Spoolman filament, and an AI failure-watch phone (`:8181`). Best on 2 phones. |
| The same, but **only one phone** | `printfarm-starter-stack` | Hub + cameras + Spoolman, without the AI phone. Add `printfarm-ai-node` on a second phone later. |
| **Every printer runs Klipper** and you like Fluidd/Mainsail | `klipper-fleet-stack` | Fluidd (`:7126`), Mainsail (`:7127`), cameras, Spoolman, PrintGuard AI (`:8187`). No Hub. |
| **Mostly Bambu Lab** (X1/P1/A1/H2D in LAN mode) | `bambu-local-farm-stack` | Hub + Bambuddy (AMS, history, timelapses, `:8189`) + cameras, Spoolman, PrintGuard AI. |
| Your printers **already run OctoPrint, Klipper or PrusaLink** and you just want one grid with batch uploads and a queue | `fdm-monster` (one app) | FDM Monster farm manager (`:8190`). |

**2. Add-ons (deploy next to your farm):**

| You also want | Deploy | What you get |
| :--- | :--- | :--- |
| To **browse models and slice in a browser** (tablet, Chromebook) | `printfarm-slicer-studio-stack` | Manyfold model library (`:3214`) + OrcaSlicer in the browser (`:3021`). About 1.8 GB RAM. Add `freecad-web` for CAD. |
| To **design parts in the browser** | `printfarm-cad-addon-stack` | FreeCAD (`:3023`, precise parametric parts) + Blender (`:3029`, sculpting and STL repair). About 3–4 GB RAM in total. |
| **Enclosure air safety** (fumes, VOC/PM2.5, exhaust fan) with Home Assistant | `printlab-smart-home-stack` | Mosquitto MQTT + Air Quality Guardian (HA discovery, `:8182`) + a light print watcher. Add `usb-pm-sds011-bridge` for a USB PM2.5 sensor. |

**Single apps you can add any time:** `cura` (UltiMaker Cura in the browser, `:3027`; the image is PC-only, so it runs
on a PC or laptop worker), `blender` (`:3029`), `freecad-web` (`:3023`), `bambustudio` (`:3025`, PC-only), `orcaslicer`
(`:3021`), `manyfold` (`:3214`), `octoprint` (`:5001`, for a USB Marlin printer), `inkscape` (`:3031`, vector design
for laser and vinyl cutters), `kicad` (`:3033`, circuit boards for the electronics in your builds), `homebox` (`:7745`,
an inventory for spare nozzles, parts, tools and where they are).

**No farm, just one printer in an enclosure?** `printfarm-ai-stack` is the standalone version of the air-safety add-on
(it includes Spoolman, since there's no farm to provide it).

**Typical setups:**

```bash
pc apps deploy unified-printfarm-stack                 # mixed farm, 2 phones
pc apps deploy printfarm-starter-stack                 # mixed farm, 1 phone
pc apps deploy unified-printfarm-stack && pc apps deploy printfarm-slicer-studio-stack   # + slicing in the browser
pc apps deploy klipper-fleet-stack && pc apps deploy printlab-smart-home-stack           # Klipper farm + air safety
pc apps credentials unified-printfarm-stack            # the generated logins
```

In the dashboard: **Deploy → Print farm & AI**. Each stack's description starts with **START HERE**, **ONE PHONE**,
**ALTERNATIVE**, **ADD-ON** or **STANDALONE**, so the same choice is visible there.

### Split AI Error Detection onto a Second Phone (Recommended)

Keep your Hub lightweight on Phone #1 (or your Raspberry Pi Master) and offload AI camera frame inspection to Phone #2 (or multiple spare phones):

```bash
# 1. Deploy the AI Vision Worker on Phone #2 (works on Tier 1 Termux, Tier 2 Debian, OR Tier 3 Docker)
pc apps deploy printfarm-ai-node --node usb2

# (Optional) Or run PrintGuard's ONNX/LiteRT detector on a Tier 3 Docker phone/SBC:
pc apps deploy printguard --node usb2 --allow-from 192.168.1.0/24

# 2. Deploy the Unified Hub on Phone #1 / Master — it auto-discovers `printfarm-ai-node`
#    via `$PHONECLUSTER_SERVICES` AND shares the cluster-derived `AI_VISION_TOKEN` automatically!
pc apps deploy printfarm-hub --node node0
```

You can also point `printfarm-hub` at multiple AI phones at once (round-robin + automatic failover) via:

```bash
pc apps deploy printfarm-hub --env AI_VISION_WORKERS="http://10.77.2.2:8181,http://10.77.3.2:8181"
```

And if you run a local vision LLM on a beefier cluster node (e.g., `ollama` with `moondream`, `llava`, or `qwen2.5vl`), point `printfarm-ai-node` at it:

```bash
pc apps deploy printfarm-ai-node --node usb2 --env ENABLE_VLM=TRUE --env VLM_URL="http://<ollama-ip>:11434" --env VLM_MODEL="moondream"
```

---

## Supported Brands & Built-In Presets (35+ Models)

Open **PrintFarm Hub** (`http://<hub-ip>:8185`), open **Add Printer**, pick a preset, enter the printer's LAN IP (and API key / access code if required), and click **Add**:

| Brand | Popular Models | Protocol / Driver | Default Port | Notes |
| :--- | :--- | :--- | :---: | :--- |
| **Snapmaker** | **Snapmaker U1** (4-toolhead CoreXY) | `moonraker` (native Klipper) | `7125` | Enable **LAN Mode** on U1; native 4-extruder telemetry + Fluidd/OrcaSlicer upload |
| **Snapmaker** | Snapmaker J1 / J1s, Artisan, 2.0 A350/A250 | `snapmaker_v1` (or `octoprint`) | `8080` | Local HTTP v1 API (accept prompt on touchscreen once) or OctoPrint over USB |
| **Prusa** | CORE One, MK4 / MK4S, XL (1–5 tools), MINI+, MK3.5 / MK3.9 | `prusalink` | `80` | Supports both **HTTP Digest** (`maker` + PrusaLink password) and **`X-Api-Key`**; `.bgcode` & `.gcode` + camera snap |
| **Prusa** | MK3S+ / legacy USB | `octoprint` | `5000` | Deploy `octoprint` (`:5001`) and paste its API key into PrintFarm Hub |
| **Bambu Lab** | X1 Carbon / X1E, P1S / P1P, A1 / A1 mini, H2D | `bambu_lan` | `8883` / `990` | Enable **LAN Only Mode** (+ Developer Mode on newer firmware); enter Serial + 8-char Access Code; local MQTTS `:8883` + FTPS `:990` (auto-uses `file:///sdcard/` on A1/A1 mini and `ftp:///` on X1/P1/H2D) |
| **Elegoo** | **Centauri Carbon** | `elegoo_sdcp` | `3030` | Native SDCP v3 WebSocket `:3030` + chunked HTTP upload + MJPEG `:3031/video` frame extraction; no cloud required |
| **Elegoo** | Neptune 4 / 4 Pro / 4 Plus / 4 Max, OrangeStorm Giga | `moonraker` | `7125` | Native Klipper/Moonraker + `:8080/?action=snapshot` camera |
| **Elegoo** | Neptune 3 / 3 Pro / 3 Plus / 3 Max | `octoprint` | `5000` | USB host via `octoprint` (`:5001`) |
| **Sovol** | **SV08 / SV08 Max**, **SV06 ACE / Plus ACE**, **Sovol Zero**, SV07 / Plus | `moonraker` | `7125` | Native Klipper/Moonraker + built-in webcam |
| **Sovol** | SV06 / SV06 Plus | `octoprint` | `5000` | USB host via `octoprint` (`:5001`) |
| **Creality** | K2 Plus / Hi (CFS), K1 / K1C / K1 Max, Ender-3 V3 / KE / Plus | `moonraker` | `7125` | Moonraker/Fluidd (port `7125` or `4408` with helper script); legacy Ender-3 uses `octoprint` |
| **Voron / Custom** | Voron 2.4, Trident, V0.2, RatRig, VzBot | `moonraker` | `7125` | Standard Klipper/Moonraker + crowsnest webcam |
| **QIDI Tech** | Plus4, Q1 Pro, X-Max 3, X-Plus 3 | `moonraker` | `7125` | Native Moonraker + chamber heater telemetry |
| **FlashForge** | Adventurer 5M / 5M Pro / AD5X | `flashforge` (or `moonraker`) | `8899` | Native TCP `:8899` / HTTP `:8898`, or pick `moonraker` with Klipper-Mod |
| **Anycubic** | Kobra 3 / Kobra S1 (ACE Pro) | `moonraker` (or `octoprint`) | `7125` | Rinkhals Klipper/Moonraker firmware or OctoPrint |
| **Duet3D / RRF** | Duet 2 / Duet 3 / RepRapFirmware | `duet_rrf` | `80` | Native HTTP `/rr_model`, `/rr_gcode`, `/rr_upload` |

---

## Uploading Sliced Files Directly from OrcaSlicer

You can use **desktop OrcaSlicer** (Windows/Linux/macOS) **OR** PhoneCluster's built-in browser container (`pc apps deploy orcaslicer` -> `https://<host-ip>:3022`).

`printfarm-hub` exposes an **OrcaSlicer-compatible upload gateway** for every registered printer — **even if the printer itself is Bambu LAN, PrusaLink, Elegoo Centauri Carbon, FlashForge, or Snapmaker!**

1. In `printfarm-hub` (`http://<hub-ip>:8185`), copy the printer's **OrcaSlicer URL**:
   ```
   http://<hub-ip>:8185/slicer/<printer_id>
   ```
   *(For example: `http://192.168.1.50:8185/slicer/snapmaker-u1` or `http://192.168.1.50:8185/slicer/bambu-x1c`.)*
2. In **OrcaSlicer** -> click the Wi-Fi icon next to your printer -> set:
   - **Host Type:** `OctoPrint` *(or `Octo/Klipper` / `Moonraker` — both protocols work!)*
   - **Hostname, IP or URL:** `http://<hub-ip>:8185/slicer/<printer_id>`
   - **API Key:** the `APP_API_TOKEN` from `pc apps credentials printfarm-hub`
3. Click **Test** -> **OK**, then slice and hit **Print Plate** (or **Upload**)!
   - `printfarm-hub` archives the `.gcode` / `.bgcode` / `.3mf`, parses OrcaSlicer filament grams / material / ETA metadata, pushes the file to that printer using its **native brand driver** (Moonraker, PrusaLink, Bambu FTPS+MQTT, Elegoo SDCP chunked upload, OctoPrint, Snapmaker, FlashForge, Duet), updates Spoolman/material tracking, and begins AI camera monitoring!

---

## Cameras (`go2rtc-camera-hub` + Phone Cameras)

- **Built-in printer webcams** (Snapmaker U1, Sovol SV08/SV06 ACE/Zero, Elegoo Neptune 4 & Centauri Carbon MJPEG, PrusaLink, Creality K1/K2, Voron): paste the snapshot or MJPEG stream URL directly into the printer's **Camera URL** field (`printfarm-hub` extracts single frames automatically from `multipart/x-mixed-replace` MJPEG streams).
- **Bambu Lab X1C/H2D RTSPS (`:322`), LAN RTSP cameras, or spare Android phones as cameras**: add them to `go2rtc-camera-hub` (see [examples/go2rtc/go2rtc.example.yaml](../examples/go2rtc/go2rtc.example.yaml)); when deployed in the same stack, `printfarm-hub` automatically authenticates to `go2rtc-camera-hub` using the cluster-derived `GO2RTC_PASSWORD`! (For Bambu P1S/P1P/A1/A1 mini TCP `:6000` cameras, pair with `bambuddy` or a `go2rtc` stream.)
- **Spoolman filament tracking:** Set optional `spool_id` on a printer (or query `GET /api/spoolman/spools`) and `printfarm-hub` automatically deducts parsed OrcaSlicer filament grams via `PUT /api/v1/spool/<id>/use` whenever a print starts.
- `printfarm-hub` proxies snapshots safely through `/api/printers/<id>/snapshot` without exposing camera credentials to your browser.

---

## Safety Defaults

- **`AUTO_PAUSE=FALSE` by default:** AI failure detection starts in **alert-only** mode so you can verify camera lighting and false-positive rate before enabling automatic printer pausing (globally or per printer).
- **SSRF & Credential Isolation:** All printer URLs, camera URLs, and AI worker URLs are restricted to private LAN/cluster ranges; printer API keys and Bambu access codes are stored `0600` on disk and redacted from all GET APIs and logs.
- **Zero Cloud Required:** Every component (`printfarm-hub`, `printfarm-ai-node`, `orcaslicer`, `manyfold`, `spoolman`, `fluidd`, `mainsail`, `octoprint`, `printguard`, `bambuddy`, `go2rtc-camera-hub`) runs 100% locally on your LAN/USB cluster.
