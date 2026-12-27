# Field Test: PhoneCluster on Real Hardware

A hands-on pass over everything that so far has only run in tests and demos. Each step says what to **do**, what you
should **see**, and what to note if you don't. Plan about an hour; parts F to I can be done another day.

**You need:** the Master (Pi or PC) with this repository, at least one worker phone (two to test failover), your own
phone for notifications and remote access, and access to your router's settings. A Zigbee stick only for part I.

**The guided way:** `pc fieldtest` on the Master walks you through parts A, B, D and E. It shows one step at a time,
checks by itself what it can and asks you about the rest. Stop with `q`; the next `pc fieldtest` continues there.

**How to report back:** `pc report` writes one file with the results of the guided test, versions, settings, states and
recent errors. Passwords, keys, addresses and names are removed; still, look through it before you send it. For each step
of the other parts that doesn't match, add the step number (e.g. `F3`) and what you saw. Things that worked need no notes.
"Confusing" counts as a finding too: if you had to guess what a screen meant, write that down.

Commands run on the Master unless the step says otherwise.

---

## A. Master basics (10 min)

| # | Do | You should see |
|---|----|----------------|
| A1 | `pc update --sync`, then `sudo systemctl restart phonecluster-dashboard` (or stop and start `pc dashboard` if you run it by hand) | It reports the new version or "already up to date", with no signature error. Until there is a signed release it warns that the code is unsigned. Without the restart the dashboard keeps running the old version. |
| A2 | `pc doctor` | Mostly green. Note every red or yellow line, even if you know why. |
| A3 | `pc dashboard-login on`, then `pc dashboard-login show` | Login is on and the token is printed. |
| A4 | `pc dashboard install-service --apply` (skip if the dashboard already runs as a service) | The service is installed and started. Backups, failover and alerts run inside it, so it must stay running. |
| A5 | Open `http://<master-ip>:8080` on a laptop and log in with the token | The Overview tab, with **Needs attention** and **Get set up** at the top. |
| A6 | `pc sync --node node0` (without sudo; use your Master's own name if it differs), then restart the Pi, wait two minutes and run `pc status` | The sync says "It starts again after a reboot", or gives one `sudo loginctl` command to run first. After the restart the Master's own node is online without you starting anything. Skip this if the Master should not run jobs itself. |

## B. Phones (15 min)

| # | Do | You should see |
|---|----|----------------|
| B1 | Plug a phone in with USB debugging on: `pc adb setup` | Per-phone progress ending in OK, and the phone answers over pinned TLS. Note any step that needed a retry. |
| B2 | `pc selftest` | PASS for every step. It deploys and removes a throwaway app; note any FAIL with its fix text. |
| B3 | `pc btop` | The phone appears with CPU, memory and temperature. The bottom border shows "⚠ N problems" if anything needs attention. |
| B4 | Dashboard → Health → the phone's card → **Phone page** | Live stats; history charts fill in over a few minutes; the apps list is "None." or your apps. |
| B5 | Leave the phone page open for 2 minutes | The numbers update by themselves. |
| B6 | With two or more phones plugged in, one of them on Android 7 to 9 if you have it: `pc adb setup` | Up to four are prepared at a time, each line starts with the phone's name, and the summary says OK for each. |
| B7 | On an Android phone with an app, download something larger than 1 MB from the app, then look in the phone's log | "Kernel relaying (splice) works on this phone" or "is not available on this phone". Both are fine; tell us which, with the phone's model and Android version. |

## C. Dashboard basics (10 min)

| # | Do | You should see |
|---|----|----------------|
| C1 | Read **Get set up** on Overview | Ticks match reality: login ✓, phone ✓, the rest open. The highlighted step is the first open one. |
| C2 | Read **Needs attention** | Each item is something real. Note anything wrong, or a real problem that's missing. |
| C3 | Press Ctrl+K and type a phone's name, then Enter | Its phone page opens. |
| C4 | Ctrl+K, type `backup`, Enter | The Apps tab opens with the Backups card highlighted. |
| C5 | Open the dashboard on your phone's browser (same Wi-Fi) | Everything fits the screen without sideways scrolling; buttons are big enough to tap. |

## D. Apps and backups (10 min, plus overnight)

| # | Do | You should see |
|---|----|----------------|
| D1 | Deploy a small app with data: `pc apps info uptime-kuma` to check it fits your phones, then `pc apps deploy uptime-kuma` (or another small app with data from the Deploy tab) | It lands on a phone and is reachable on its port. |
| D2 | Get set up → **Turn on backups** | The step ticks off. `pc backup status` lists the app. |
| D3 | `pc backup run uptime-kuma`, then `pc backup verify uptime-kuma` | A backup is made and the check passes. |
| D4 | Next morning: `pc backup status` | Last backup is from last night and verified. Nothing about it in Needs attention. |
| D5 | Open the app's phone page and look at **If this phone fails** | The app shows the backup a restore would use (from D3 or last night), the last check, and "needs you" with the reason (an app with data is restored by hand unless you set `auto_restore` and `"fencing": "operator"`). |
| D6 | `pc apps upgrade`, then `pc apps upgrade <app> --dry-run` for an app it lists as outdated (skip D6 and D7 if there is none) | A list of running and available versions, then the planned steps. Nothing changes. |
| D7 | `pc apps upgrade <app>`, best with an app whose data you can lose. When it is done: `pc apps rollback <app>` | The app is only away for a moment, its data is still there, and the rollback brings the old version back. |
| D8 | Follow "Offsite copies" in the [setup guide](SETUP_GUIDE.md) with a USB drive, up to `pc backup offsite test` and `pc backup offsite push` | The key is shown for you to save, the test passes, and `pc backup offsite status` lists the app from D1. **Never send us the key.** |
| D9 | Dashboard → Health → **Cluster map** | Every phone with its apps, and lines between apps that need each other. Tapping an app shows what depends on it. |

## E. Failover (15 min, needs two worker phones)

Use the test app from D, not something you care about.

| # | Do | You should see |
|---|----|----------------|
| E1 | Turn off Wi-Fi (or power) on the phone running the app | Within a few minutes: Needs attention shows the phone offline; **Open phone** opens its page with the reason. |
| E2 | Wait for the failover grace time (`pc failover status` shows it) | Needs attention shows "uptime-kuma is down and waiting for a restore", with a **Copy fix** command. |
| E3 | Run the copied `pc failover restore …` command | The app comes back on the other phone with its data. |
| E4 | Turn the first phone back on | It returns to Ready; the old copy is stopped, not running twice. |
| E5 | On a phone plugged in by USB with Wi-Fi as well: unplug the USB cable for a minute, then plug it back in | Its phone page's **Connection** shows "Using Wi-Fi only" with the reason while unplugged, then the recovery time; the timeline lists the switch, any USB watchdog step and the recovery once each. No app restarted. |
| E6 | `pc ups status` should say it is on. Then switch off the power strip with the **phones'** chargers for 3 minutes (the Master and router stay on) | After about a minute: Needs attention shows the power cut, and heavy apps pause. `pc ups status` lists them. No failover starts. |
| E7 | Switch the power strip on again | The paused apps start by themselves within a few minutes, and the notice clears. |

## F. Notifications (5 min)

| # | Do | You should see |
|---|----|----------------|
| F1 | Install the free **ntfy** app on your phone | |
| F2 | Settings → **Notify my phone** → **Set up notifications**, scan the QR code with the phone's camera, subscribe in ntfy | The card says On. |
| F3 | **Send a test** | A notification on your phone within seconds, and "Sent" on the dashboard. |
| F4 | Repeat E1 (turn a worker phone off) | An "offline" notification arrives without opening the dashboard. |

## G. Remote access (15 min)

Do **one** of these. Tailscale is easier; WireGuard needs a router port and a public IPv4 address.

**Tailscale**

| # | Do | You should see |
|---|----|----------------|
| G1 | On the Master: install Tailscale, `sudo tailscale up`, then `pc remote setup tailscale --apply` | It prints `https://<master>.<tailnet>.ts.net/`. |
| G2 | On your phone: install Tailscale, log in, **turn Wi-Fi off** (mobile data), open that address | The dashboard, over HTTPS. |
| G3 | `pc remote status` | No Funnel warning. |

**WireGuard**

| # | Do | You should see |
|---|----|----------------|
| G1 | `pc remote setup wireguard --endpoint <your public address or dynamic-DNS name>`, then `pc remote setup wireguard --apply` | It names the UDP port to forward. |
| G2 | Forward that UDP port on the router to the Master | |
| G3 | `pc remote add phone`, scan the QR code with the WireGuard app | The tunnel imports. |
| G4 | Turn Wi-Fi off on your phone, enable the tunnel, open `http://10.77.0.1:8080` | The dashboard. `pc remote status` shows the phone online. |
| G5 | Try opening a worker phone's address directly over the tunnel | It does **not** load: only the Master is reachable. |

## H. Phone app (5 min, after Tailscale in G)

| # | Do | You should see |
|---|----|----------------|
| H1 | Open the `.ts.net` dashboard on your phone → Settings → **Phone app** | It explains how to install: a button on Android, Share → Add to Home Screen on iPhone. |
| H2 | Install it and open it from the home screen | It opens in its own window, without the browser bar. |
| H3 | Long-press the icon | Shortcuts: Apps, Deploy, Logs, Remote access. |
| H4 | With a problem in Needs attention, look at the icon | A badge with the number (iPhone and some Android launchers; others show a dot or nothing). |
| H5 | Turn Tailscale off, open the app | "Can't reach the Master", not a browser error. |

## I. Zigbee stick (optional)

| # | Do | You should see |
|---|----|----------------|
| I1 | Plug the stick into the Master's hub: `pc serial-bridge list` | It appears with a `/dev/serial/by-id/…` name. |
| I2 | `pc serial-bridge add zigbee <that name>`, then `pc serial-bridge service --apply` | The Apps tab's USB radios card shows it ready. |
| I3 | Point Zigbee2MQTT or Home Assistant ZHA on a phone at `tcp://<master-ip>:6638` / `socket://<master-ip>:6638` | It talks to the stick; pairing a device works. |
| I4 | Unplug the stick for 10 seconds, plug it back | Needs attention shows it unplugged, then clears; the app reconnects by itself. |

## J. After the test

- Run `pc doctor` again and compare with A2.
- Run `pc report`, look through the file and send it, with the numbers of the steps from the other parts that didn't
  match and anything that was confusing.

When everything here passes, cut the first signed release (`scripts/release.sh 0.2.0`) so phones update to a verified
version instead of plain `main`.
