# Uninstall PhoneCluster

How to remove PhoneCluster from one phone, or from everything. Work in this order: **apps, then phones, then the
Master**. The Master can only clean up a phone while both are still running.

- [Remove just one phone](#remove-just-one-phone)
- [Remove everything](#remove-everything): [save your data](#1-save-what-you-want-to-keep) ·
  [apps](#2-remove-the-apps) · [phones](#3-clean-the-phones) · [Master](#4-remove-the-master) ·
  [extras](#5-undo-the-extras-you-used) · [check](#6-check-that-nothing-is-left)
- [Start over but keep the data](#start-over-but-keep-the-data)

> **Deleting is final.** Steps marked 🗑 delete app data, backups or keys for good. Save what you need first (step 1).

---

## Remove just one phone

On the Master (`usb1` is the phone's name in `pc status`):

```bash
pc node drain usb1                 # move its apps to other phones
pc node remove usb1 --purge-udev   # forget the phone; --purge-udev also frees its USB network name
```

`pc node drain` lists any app it could not move. Move or [remove](#2-remove-the-apps) those before the second command.
Then [clean the phone itself](#3-clean-the-phones), or it keeps starting its worker at every boot.

---

## Remove everything

### 1. Save what you want to keep

Backups are stored **on the Master and the phones themselves**, so uninstalling deletes them too. Copy these to a computer
or drive that is not part of the cluster:

| What | Where |
| :--- | :--- |
| App backups, saved secrets and their key | `~/.local/share/phonecluster/` on the Master, plus any other backup folder you chose |
| Cluster settings, app list | `config/` inside the PhoneCluster folder (normally `~/phonecluster/config/`) |
| Key for encrypted backups, if you use them | the path you chose: `backup_key_file` in `config/cluster.json` |
| App logins | print them with `pc apps credentials <app>` |

Make a fresh backup first:

```bash
pc backup run
pc backup status
```

`config/cluster.json` contains your cluster's token, so keep the copy private. The archives are in
`backups/pre-update/apps/<app>/` inside that folder. A new cluster can't restore them with one command; see
[Start over but keep the data](#start-over-but-keep-the-data) before you delete anything.

### 2. Remove the apps

List what runs, then remove the apps one by one:

```bash
pc apps ps
pc apps remove <app>                 # stop and remove the app, keep its data folder
pc apps remove <app> --purge-data    # 🗑 also delete its data
```

If an app was open to the network with `pc expose`, close the port with `pc unexpose`.

App images stay on the phone. To free that space, list them with `docker images` on the phone and remove the ones you
no longer need with `docker image rm <image>`. (On Tier 2 phones use `podman` instead of `docker`.)

### 3. Clean the phones

Pick the kind of phone you have. **If you don't need the phone's data any more, a factory reset also removes everything
on this list**, on any phone except its Magisk/bootloader changes.

#### Android with Termux (no root)

Uninstall the three apps **Termux**, **Termux:Boot** and **Termux:API** in Android's settings. 🗑 This deletes
PhoneCluster, its apps and everything else you keep in Termux.

If you use Termux for other things, keep it and run this inside Termux instead:

```bash
rm -f ~/.termux/boot/00-start-cluster.sh ~/.termux/boot/01-phonecluster.sh
pkill -f phonecluster_cli.py
rm -f "$PREFIX/bin/pc" "$PREFIX/bin/phonecluster"
rm -rf ~/phonecluster ~/.phonecluster ~/.cache/phonecluster ~/.cache/phonecluster-setup   # 🗑
```

Then open `~/.ssh/authorized_keys` and delete the line with the Master's key.

The SSH server and the wake lock stay on until the phone restarts. To end them now: `pkill sshd; termux-wake-unlock`.

Setup also told Android not to stop background apps. To undo that, connect the phone by USB and run on the Master:

```bash
adb shell settings delete global settings_enable_monitor_phantom_procs
adb shell device_config delete activity_manager max_phantom_processes
adb shell device_config set_sync_disabled_for_tests none
```

The last two apply to Android 12 and newer; an error on older phones is harmless.

#### Rooted Android with Debian (Tier 2)

> ⚠️ **Never delete the Debian folder while it is in use.** The phone's own `/dev` and `/sys` are connected inside it, and
> deleting them can crash the phone or worse. Do the steps in this order; the restart is what disconnects them.

1. Remove the start scripts and restart:

   ```bash
   adb shell "su -c 'rm -f /data/adb/service.d/99-phonecluster-*.sh'"
   adb reboot
   ```

2. When the phone is back, check that nothing is connected any more:

   ```bash
   adb shell "su -mm -c 'grep -E \"/data/local/(debian|linux/debian13)\" /proc/mounts || echo CLEAR'"
   ```

   **Go on only if this prints `CLEAR`.** If it lists folders, something still starts Debian: look in `/data/adb/service.d/`,
   remove that script and restart again.

3. 🗑 Delete Debian with everything in it (only one of the two folders exists on most phones):

   ```bash
   adb shell "su -c 'rm -rf /data/local/debian /data/local/linux/debian13'"
   adb shell "su -c 'rm -f /data/local/linux/mount_debian13.sh /data/local/linux/enter_debian13.sh /data/local/tmp/pc-usb-boot.log'"
   ```

If you locked USB debugging with `pc usb-hub disable-adb`, switch it on again in the phone's developer options first.

**The battery still stops charging at 60 %?** That is the separate Magisk module *Advanced Charging Controller (acc)*. Remove
it in the Magisk app and restart. If you leave the phone plugged in all the time, the limit is worth keeping.

#### Ubuntu Touch

```bash
systemctl --user disable --now phonecluster-worker.service
systemctl --user disable --now phonecluster-dashboard.service   # only if this phone was the Master
rm -f ~/.config/systemd/user/phonecluster-*.service
systemctl --user daemon-reload
rm -f ~/.local/bin/pc ~/.local/bin/phonecluster
sudo rm -rf ~/phonecluster ~/.phonecluster ~/.cache/phonecluster   # 🗑 sudo: some apps' files belong to another user
```

Docker stays installed. To remove it too, with every container in it: 🗑 `sudo snap remove docker`.

#### postmarketOS and other phones with OpenRC

```bash
sudo rc-service phonecluster-worker stop
sudo rc-update del phonecluster-worker default
sudo rm -f /etc/init.d/phonecluster-worker
rm -f ~/.local/bin/pc ~/.local/bin/phonecluster
sudo rm -rf ~/phonecluster ~/.phonecluster ~/.cache/phonecluster   # 🗑
```

(Use `doas` if the phone has no `sudo`.)

#### Mobian, Droidian, Raspberry Pi and other Linux workers

Use the [Master steps](#4-remove-the-master) below. They skip whatever is not there.

#### Android 16 Linux Terminal

In Android's settings, clear the **Terminal** app's storage, or switch off the Linux development environment in the
developer options. 🗑 This deletes the whole Linux system inside it.

### 4. Remove the Master

**Turned on remote access, USB isolation or the firewall?** Do [step 5](#5-undo-the-extras-you-used) first: it needs `pc`.

Stop and remove the services. This finds only the ones that exist:

```bash
for u in $(ls ~/.config/systemd/user | grep '^phonecluster'); do systemctl --user disable --now "$u"; done
rm -f ~/.config/systemd/user/phonecluster-* ~/.config/systemd/user/*.wants/phonecluster-*
systemctl --user daemon-reload
```

```bash
for u in $(ls /etc/systemd/system | grep '^phonecluster'); do sudo systemctl disable --now "$u"; done
sudo rm -rf /etc/systemd/system/phonecluster*
sudo systemctl daemon-reload
```

Check that no PhoneCluster container is left. This should list nothing (skip it if you don't use Docker):

```bash
docker ps -a --filter name=pc-app-
```

Remove the `pc` command:

```bash
rm -f ~/.local/bin/pc ~/.local/bin/phonecluster
sudo rm -f /usr/local/bin/pc /usr/local/bin/phonecluster
for f in ~/.profile ~/.bashrc ~/.zshrc; do [ -f "$f" ] && sed -i '/added by the PhoneCluster installer/d' "$f"; done
```

Installed from the `.deb` package? Then use `sudo apt remove phonecluster` as well.

🗑 Delete the program with its settings, the data of apps that ran on this computer, all backups and the keys:

```bash
sudo rm -rf ~/phonecluster ~/.phonecluster ~/.config/phonecluster ~/.local/share/phonecluster ~/.local/state/phonecluster ~/.cache/phonecluster
```

Did you install into another folder (`--dir`, or a git checkout)? Delete that one instead of `~/phonecluster`.

### 5. Undo the extras you used

Only needed if you switched these on. Run them **before** deleting `pc`. It asks for your `sudo` password when it needs it.

| You used | Undo it with |
| :--- | :--- |
| Remote access (`pc remote`) | `pc remote off --apply`, then `sudo rm -f /etc/wireguard/pcwg0.conf`. Remove the port forwarding in your router |
| USB network names and isolation (`pc usb-hub`) | `pc usb-hub isolate --remove`, `sudo bash ~/phonecluster/scripts/07_usb_hub_router.sh teardown`, then `sudo rm -f /etc/udev/rules.d/75-phonecluster-usb.rules /etc/udev/rules.d/85-phonecluster-phone-usb.rules /usr/local/libexec/phonecluster-usb-*` and `sudo udevadm control --reload` |
| Update after `apt upgrade` (APT hook) | `sudo bash ~/phonecluster/scripts/install_apt_hook.sh --uninstall` |
| Internet through the Master (`pc gateway`) | on each phone that used it: `sudo rm -f /etc/apt/apt.conf.d/99-phonecluster-proxy` |
| App ports below 1024 | `sudo rm -f /etc/sysctl.d/99-phonecluster-ports.conf`, then restart |
| More file watchers (`pc doctor` advice) | `sudo rm -f /etc/sysctl.d/60-phonecluster-watchers.conf`, then restart |
| `pc ssh --write-ssh-config` | `rm -f ~/.ssh/config.d/phonecluster` |
| Files under `/etc/phonecluster` | `sudo rm -rf /etc/phonecluster` 🗑 (may hold a backup key) |

**The firewall from `setup_pi_master.sh`** replaced `/etc/nftables.conf` and kept your old file. Put it back:

```bash
sudo nft delete table inet phonecluster_master
sudo mv /etc/nftables.conf.pre-phonecluster.bak /etc/nftables.conf
sudo rm -f /etc/nftables.phonecluster.conf
```

If there is no `.pre-phonecluster.bak`, you had no firewall file before: run `sudo rm -f /etc/nftables.conf` instead.

**In your router**, remove what you set up for the cluster: fixed addresses, port forwarding, and the DNS server entry
if a cluster app such as AdGuard Home or Pi-hole answered DNS. **Change the DNS entry before you remove that app, or your
home loses internet access.**

**Left alone on purpose**, because other programs may use them: Docker, Python, git, `adb`, WireGuard, Tailscale, the SSH
key `~/.ssh/id_ed25519`, your membership in the `docker` group, and starting your services at boot
(`sudo loginctl disable-linger $USER` turns that off).

### 6. Check that nothing is left

On the Master:

```bash
ls -d ~/phonecluster ~/.phonecluster ~/.config/phonecluster ~/.local/share/phonecluster 2>/dev/null
ls /etc/systemd/system ~/.config/systemd/user 2>/dev/null | grep phonecluster
pgrep -af phonecluster
```

All three should print nothing. Restart the computer once and check again.

---

## Start over but keep the data

**To repair a broken installation, don't uninstall.** Run the [installer](../README.md#get-started) again on the Master:
it replaces the program and keeps your settings, token, phones and apps.

**After a real uninstall,** a new cluster does not accept the old backups with `pc apps restore`, because each backup belongs
to the installation that made it. You can still put the files back by hand. Deploy the app again, stop it, and unpack the
backup you saved:

```bash
pc apps stop <app>
mkdir -p ~/restore && tar xzf <backup>.tar.gz -C ~/restore
ls ~/restore/appdata/<app>
```

On the phone that runs the app, copy what you find there:

| In the backup | Goes to |
| :--- | :--- |
| `service-home/` | `~/.phonecluster/services/<app>/` |
| `docker-data/` | the app's folder in `~/phonecluster/docker-data/`, with `sudo cp -a` and the same owner as the files already there |

Then run `pc apps start <app>`. This works only for backups that are **not** encrypted (`.tar.gz`). If your backups are
encrypted, turn encryption off and make a new backup before you uninstall.
