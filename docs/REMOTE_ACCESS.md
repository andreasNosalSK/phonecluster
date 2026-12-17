# Remote Access (`pc remote`)

Reach the dashboard and your exposed apps from outside home, without opening them to the internet. There are two ways in:

| | **Tailscale** | **WireGuard on the Master** |
| :--- | :--- | :--- |
| Router changes | none | forward one UDP port |
| Works behind CGNAT (no public IPv4) | yes | no |
| Account needed | a Tailscale account | none |
| Dashboard address | `https://<master>.<tailnet>.ts.net/` (real HTTPS) | `http://10.77.0.1:8080` inside the tunnel |
| Adding a phone or laptop | log it in to your tailnet | `pc remote add phone`, then scan the QR code |

Both require dashboard login, so anyone who reaches the dashboard still needs the Master token:

```bash
pc dashboard-login on
```

## Tailscale

Install Tailscale on the Master and log in once:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up            # open the link it prints
```

Then publish the dashboard inside your tailnet:

```bash
pc remote setup tailscale            # shows what it will run
sudo pc remote setup tailscale --apply
```

This runs `tailscale serve --bg --https=443 http://127.0.0.1:8080`. Only devices logged in to your tailnet can open it.
PhoneCluster never turns on **Funnel**, which would make the dashboard public. If Funnel is on, `pc remote status` and the
dashboard card warn about it. Turn it off with `sudo tailscale funnel reset`.

## WireGuard

You need your home's public address. A dynamic-DNS name, for example from DuckDNS, keeps working when your provider
changes your IP.

```bash
pc remote setup wireguard --endpoint myhome.duckdns.org
sudo pc remote setup wireguard --apply      # needs: sudo apt install wireguard-tools nftables
```

`--apply` does the following:

- Writes `/etc/wireguard/pcwg0.conf` and enables `wg-quick@pcwg0`.
- Installs `phonecluster-remote-sync.service`. It runs as root and keeps the tunnel in step with your device list, so
  adding or removing a device later needs no `sudo`.
- Prints which UDP port to forward on your router (51820 by default, set with `--listen-port`).

Add a device:

```bash
pc remote add phone              # prints a QR code: WireGuard app → + → Scan from QR code
pc remote add laptop --out laptop.conf
pc remote status                 # who is connected, and when each device was last seen
pc remote remove phone           # revokes it within a few seconds
```

The dashboard does the same under **Network → Remote access**. It shows each device online or last seen, with
**Add a device** (QR code plus a `.conf` download) and **Revoke**.

### What a device on the VPN can reach

- **Only the Master:** the client's `AllowedIPs` is the Master's tunnel address (`10.77.0.1/32`), so the rest of your
  traffic doesn't go through home.
- **Only the dashboard and the ports you exposed with `pc expose`:** nft rules on `pcwg0` drop everything else (table
  `phonecluster_remote`). They are rebuilt when the exposed ports change.
- **Never the phones directly:** forwarding out of the tunnel is dropped. Apps on phones are reached through the Master's
  ingress relays.

### Keys

- **Generated locally:** keys are Curve25519, made by PhoneCluster itself (RFC 7748, checked against its test vectors), so
  no extra tools are needed to make them.
- **Each device has its own key pair and preshared key.**
- **A device's private key is shown once, in the QR code and config, and never stored.** Lost it? Remove the device and
  add it again.
- **The server's keys** are in `~/.phonecluster/remote_access.json` (mode 0600). Re-running `setup` keeps them, so
  changing the endpoint doesn't break existing devices.
- **The root sync service checks every field of that file before writing `pcwg0.conf`** (names, keys, addresses inside
  the VPN range, endpoint). An edited or damaged file is refused and logged, not applied.
- **Live handshake times** go to `/run/phonecluster-remote/status.json` (tmpfs, no SD-card wear). The file holds no keys.

### Firewall

If you use `pc netguard`'s firewall, re-apply it after setup. It lets in the `pcwg0` interface and, while WireGuard remote
access is set up, the WireGuard UDP port.

## The dashboard as a phone app

Over Tailscale the dashboard is HTTPS, so phones can install it: open `https://<master>.<tailnet>.ts.net/` and use
**Settings → Phone app → Install the app** (Android, desktop Chrome or Edge), or **Share → Add to Home Screen** on
iPhone. The app shows a badge with the number of problems on its icon. Opened while the Master can't be reached, it shows
a page saying so instead of a browser error. Plain `http://` addresses on the home network can't be installed, only
bookmarked.

## Turning it off

```bash
pc remote off               # shows the commands
sudo pc remote off --apply  # stops the tunnel, the sync service and the tailnet publishing; devices are kept
```

## Troubleshooting

- **The phone connects but the dashboard doesn't load:** check that the router forwards the UDP port to the Master, and
  that `pc remote status` shows the tunnel up. Mobile data is a better test than home Wi-Fi, because many routers can't
  loop back to their own public address.
- **"never connected":** check the endpoint is your public address (`pc remote status` warns about home-network
  addresses), and look at `journalctl -u wg-quick@pcwg0 -u phonecluster-remote-sync`.
- **No public IPv4 (CGNAT):** port forwarding can't work. Use Tailscale.
