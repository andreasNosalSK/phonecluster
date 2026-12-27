# Unified Multi-Brand 3D Print Farm Guide

**Control Prusa, Bambu Lab, Elegoo, Snapmaker (including Snapmaker U1), Sovol, Creality, Voron, QIDI, FlashForge, Anycubic, and Duet3D printers from one self-hosted PhoneCluster app — with unified cameras, direct OrcaSlicer upload, Spoolman filament tracking, and camera checks by a local AI model running on a second phone.**

---

## Which one should I use?

Pick **one farm**, then add **add-ons** if you want them. Add-ons share no apps with a farm, so deploying one never
redeploys or moves your farm's controller.

**1. Your farm (pick one):**

| Your situation | Deploy | What you get |
| :--- | :--- | :--- |
| **Not sure, any mix of brands** (Prusa, Bambu, Elegoo, Snapmaker, Sovol, Creality, Voron, QIDI…) | **`unified-printfarm-stack`** ★ start here | PrintFarm Hub (one UI for 40+ models, `:8185`), cameras (go2rtc), Spoolman filament, and an AI failure-watch phone (`:8181`). Best on 2 phones. |
| **Everything at once**, already connected (Raspberry Pi 5, or 2–3 phones) | **`printlab-complete-stack`** | The farm above, plus Mosquitto MQTT and Air Quality Guardian (`:8182`). The hub tells the air hub what is printing, so the exhaust fan follows the prints, and Home Assistant can read both over MQTT. |
| The same as the first, but **only one phone** | `printfarm-starter-stack` | Hub + cameras + Spoolman, without the AI phone. Add `printfarm-ai-node` on a second phone later. |
| **Every printer runs Klipper** and you like Fluidd/Mainsail | `klipper-fleet-stack` | Fluidd (`:7126`), Mainsail (`:7127`), cameras, Spoolman, PrintGuard AI (`:8187`). No Hub. |
| **Mostly Bambu Lab** (X1/P1/A1/H2D in LAN mode) | `bambu-local-farm-stack` | Hub + Bambuddy (AMS, history, timelapses, `:8189`) + cameras, Spoolman, PrintGuard AI. |
| Your printers **already run OctoPrint, Klipper or PrusaLink** and you just want one grid with batch uploads and a queue | `fdm-monster` (one app) | FDM Monster farm manager (`:8190`). |

**2. Add-ons (deploy next to your farm):**

| You also want | Deploy | What you get |
| :--- | :--- | :--- |
| To **browse models and slice in a browser** (tablet, Chromebook) | `printfarm-slicer-studio-stack` | Manyfold model library (`:3214`) + OrcaSlicer in the browser (`:3021`). About 1.8 GB RAM. Add `freecad-web` for CAD. |
| To **design parts in the browser** | `printfarm-cad-addon-stack` | FreeCAD (`:3023`, precise parametric parts) + Blender (`:3029`, sculpting and STL repair). About 3–4 GB RAM in total. |
| **Enclosure air safety** (fumes, VOC/PM2.5, exhaust fan) with Home Assistant | `printlab-smart-home-stack` | Mosquitto MQTT + Air Quality Guardian (HA discovery, `:8182`) + a light print watcher. Add `usb-pm-sds011-bridge` for a USB PM2.5 sensor. Then run `pc apps deploy printfarm-hub` again, so that the hub finds the air hub and its prints steer the fan. |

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
pc apps deploy printlab-complete-stack                 # farm + air safety + MQTT, Pi 5 or 2-3 phones
pc apps deploy unified-printfarm-stack && pc apps deploy printfarm-slicer-studio-stack   # + slicing in the browser
pc apps deploy klipper-fleet-stack && pc apps deploy printlab-smart-home-stack           # Klipper farm + air safety
pc apps credentials unified-printfarm-stack            # the generated logins
```

In the dashboard: **Deploy → Print farm & AI**. Each stack's description starts with **START HERE**, **ONE PHONE**,
**ALL IN ONE**, **ALTERNATIVE**, **ADD-ON** or **STANDALONE**, so the same choice is visible there.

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

You can also name several AI phones. Each printer keeps its own one, and another steps in if it fails:

```bash
pc apps deploy printfarm-hub --env AI_VISION_WORKERS="http://10.77.2.2:8181,http://10.77.3.2:8181"
```

And if you run a local vision LLM on a beefier cluster node (e.g., `ollama` with `moondream`, `llava`, or `qwen2.5vl`), point `printfarm-ai-node` at it:

```bash
pc apps deploy printfarm-ai-node --node usb2 --env ENABLE_VLM=TRUE --env VLM_URL="http://<ollama-ip>:11434" --env VLM_MODEL="moondream"
```

---

## Your First Print

1. Open `http://<hub-ip>:8185`; `pc apps deploy` shows the address below `printfarm-hub`.
2. Enter the **access token**: the `APP_API_TOKEN` that `pc apps credentials printfarm-hub` shows, or the dashboard under **Logs &
   logins**. A stack has several tokens with this name; the page needs the one of `printfarm-hub`.
3. **Add a printer**: choose the model, type its address, and its key, password or access code if it has one. Give each printer
   a fixed address in your router, or another device may get it one day.
4. Under **Queue**, choose the sliced file and the printer, then "Add to the queue".
5. Under **Printers**, look at the bed and press the large key. If the file was sliced for another printer, the page says so and
   asks again. A print sent from the slicer starts without this question, but you get a message.
6. When the print has ended, take it off and press "Bed is clear". The print is then in the **History**.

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
   - `printfarm-hub` archives the `.gcode` / `.bgcode` / `.3mf`, parses OrcaSlicer filament grams / material / ETA metadata, pushes the file to that printer using its **native brand driver** (Moonraker, PrusaLink, Bambu FTPS+MQTT, Elegoo SDCP chunked upload, OctoPrint, Snapmaker, FlashForge, Duet), follows the print to its end, and begins AI camera monitoring!

**File names** may contain letters of every language. A printer gets a name in plain letters (`Würfel.gcode` becomes
`Wurfel.gcode`), because many firmwares cannot show or open others; the hub goes on showing yours.

**Who can see and do what.** Everyone in your network can look at the page and the cameras; every change needs the token. If you
open the hub under an internet name of your own (a reverse proxy), it shows nothing without the token, because foreign web pages
could read along. Allow your name with `--env ALLOWED_HOSTS=prints.example.org`.

---

## What the Camera Check Can Do

- **Without a vision model** the hub and the AI phone only compare pictures. They tell you when a camera is dark, frozen or
  gone, and they notice some sudden tangles. **They miss many failures**, among them an object that came off the bed.
- **To recognise failures, connect a vision model** (`ENABLE_VLM=TRUE` above, or an OpenAI-compatible server added on the hub's
  page). Only an answer that agrees with itself counts.
- **Pausing** needs `AUTO_PAUSE=TRUE` and the switch of the printer. It then also applies to the plain comparison, which can be
  wrong, mostly with prints that grow very fast. Use it with a vision model.
- **Camera size:** 1280x720 JPEG is enough. Larger pictures cost a phone much more work.

---

## Queue, Bed Check and History

**The queue.** Send a file with "Add to queue", for one printer or for **any printer** with the right material (and model,
if you name one). Drag jobs into another order, or print one again. A job sliced for another known printer model never
starts by itself on the wrong machine.

**The next job after a look at the bed.** Turn on "Start the next job" for a printer. When a print ends, the page asks
whether the bed is clear and names the job that then starts. Nothing starts without this, and one press starts at most one
job. Nothing starts either if the queue has changed since, if the printer does not answer, or if it reports anything but
being free.
"Print" in OrcaSlicer is no such confirmation: while the last print may still lie on the bed, the file waits in the queue, and
you get a message.

**When in doubt, no start.** No print starts on a printer that does not answer or does not say what it is doing. Press stop
while a large file is still on its way to a printer, and the hub neither sends the rest nor starts it.

**How a print ended.** The hub follows every print, also one started at the printer:

| Result | Meaning |
| :--- | :--- |
| finished, failed, cancelled | What the printer said, or what its last progress shows |
| unknown | The hub could not see the end, for example because the printer was switched off. Please look at the print. |

A printer that stops answering in mid-print keeps its print open; after two minutes you get one message. If it never comes
back, the print is closed as unknown a day after it should have ended.

**History and costs.** The last 1,000 prints are kept with time, filament and cost, and can be saved as a CSV file. Enter
the price per kg and per kWh under Settings, and the watts of a printer in its own form. A cost of 0 means unknown. With
"service every … hours", the hub reminds you when a printer has worked that long.

| For scripts (writes need the token) | |
| :--- | :--- |
| `GET /api/history?limit=50&printer_id=`, `GET /api/history.csv` | Past prints and totals |
| `GET` / `POST /api/settings` | Currency and prices |
| `POST /api/printers/any/upload?queue=1&material=PETG` | A job for any printer |
| `POST /api/queue/<job>/move` `{"to": 0}`, `POST /api/queue/<job>/again` | Order, and print again |
| `POST /api/printers/<id>/bed-clear` `{"print_id", "job_id"}` | The bed is clear. With the two ids, nothing starts if either has changed. |
| `POST /api/printers/<id>/serviced` | Starts counting the hours again |

---

## Messages on Your Phone and Home Assistant

**ntfy or Gotify.** Give the hub the address of your topic, and finished, failed and cancelled prints, a dark camera or a due
service arrive as readable messages. While the receiver is off, up to 50 messages wait for as long as 12 hours.

```bash
pc apps deploy printfarm-hub --env ALERT_WEBHOOK_URL="http://:<ntfy-token>@<ntfy-ip>:8094/printfarm"
```

For Gotify the address is `http://<gotify-ip>:8070/message?token=<app-token>`. Any other address gets the alert as JSON. The public
ntfy.sh also needs `ALLOW_PUBLIC_URLS=TRUE`.

**Home Assistant.** With `MQTT_HOST` set (`printlab-complete-stack` does this), every printer appears by itself as a device with its
state, progress, time left, temperatures and file. This is for looking only: nothing can command a printer over MQTT. A printer that
loses its Wi-Fi in mid-print stays "printing", so an automation that switches the power off does not cut a print. Turn it off with
`HA_MQTT_DISCOVERY=FALSE`.

---

## Fumes and the Exhaust Fan (`air-quality-ai-guardian`)

- **Its page** (`:8182`) starts with **Safe to enter**, **Do not enter** or **Not known**, and says why. "Not known" means
  that no sensor measured what matters, for example only dust after an ABS print.
- **Put the sensor in the room, not in the enclosure**: the question is what people breathe. A temperature sensor in the
  enclosure is useful too: with it and a gas sensor, the fan runs slower during ABS as long as the room air stays clean.
- **After a print** the fan goes on: one hour after ABS, ASA and similar materials, 15 minutes after the others. It speeds
  up at once and slows down after five quiet minutes. A sensor that falls silent while the air is bad keeps the fan running.
- **A strong fan on the enclosure cools it.** Large ABS parts may then warp; let it draw air from the room instead.
- **The fan has to be registered** as a device of the air hub (Home Assistant, WLED, Tuya, a plain web address), or listen
  to the MQTT topic `printfarm/fan/cmd`. Without either, the hub only shows what it would do.
- **Ozone and UV-C devices** start only while the room is reported empty. After a lost MQTT connection the room must be
  reported empty again, and a running cycle ends after a minute without it. With several sensors, all that saw somebody must
  say "empty"; one that fell silent does not count. **Never rely on this alone to protect people or animals**: use a door
  switch or a key as well.
- **Use either the print hub or `printfarm-ai-watcher` for your printers.** If both report to one air hub, the last one wins.

---

## Cameras (`go2rtc-camera-hub` + Phone Cameras)

- **Built-in printer webcams** (Snapmaker U1, Sovol SV08/SV06 ACE/Zero, Elegoo Neptune 4 & Centauri Carbon MJPEG, PrusaLink, Creality K1/K2, Voron): paste the snapshot or MJPEG stream URL directly into the printer's **Camera URL** field (`printfarm-hub` extracts single frames automatically from `multipart/x-mixed-replace` MJPEG streams).
- **Bambu Lab X1C/H2D RTSPS (`:322`), LAN RTSP cameras, or spare Android phones as cameras**: add them to `go2rtc-camera-hub` (see [examples/go2rtc/go2rtc.example.yaml](../examples/go2rtc/go2rtc.example.yaml)); when deployed in the same stack, `printfarm-hub` automatically authenticates to `go2rtc-camera-hub` using the cluster-derived `GO2RTC_PASSWORD`! (For Bambu P1S/P1P/A1/A1 mini TCP `:6000` cameras, pair with `bambuddy` or a `go2rtc` stream.)
- **Spoolman filament tracking:** Set optional `spool_id` on a printer (or query `GET /api/spoolman/spools`) and `printfarm-hub` deducts the filament when a print ends: all of it after a finished print, only the used part after a cancelled or failed one. While Spoolman is off, up to 50 bookings wait for it. If Klipper already reports to the same Spoolman, leave `spool_id` at 0, or every print counts twice.
- `printfarm-hub` proxies snapshots safely through `/api/printers/<id>/snapshot` without exposing camera credentials to your browser.

---

## Safety Defaults

- **`AUTO_PAUSE=FALSE` by default:** the camera check starts in **alert-only** mode so you can verify camera lighting and false-positive rate before enabling automatic printer pausing (globally or per printer).
- **SSRF & Credential Isolation:** All printer URLs, camera URLs, and AI worker URLs are restricted to private LAN/cluster ranges; printer API keys and Bambu access codes are stored `0600` on disk and redacted from all GET APIs and logs.
- **Zero Cloud Required:** Every component (`printfarm-hub`, `printfarm-ai-node`, `orcaslicer`, `manyfold`, `spoolman`, `fluidd`, `mainsail`, `octoprint`, `printguard`, `bambuddy`, `go2rtc-camera-hub`) runs 100% locally on your LAN/USB cluster.
