# Set Up a Phone

Every phone joins the cluster the same way: the **Master** (a Raspberry Pi, a PC or one phone) sends it the
PhoneCluster code, pairs with it using a one-time PIN, and from then on talks to it over an encrypted, pinned
connection. What differs between phones is only how the Master reaches it the first time. Find your phone below and
follow its section. Each one ends with how to check it worked.

> **The Master first.** If you don't have one yet, run this on the Pi or PC that will be the Master:
>
> ```bash
> curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --master --non-interactive --service
> ```
>
> **The quick way for any phone:** run `pc add` on the Master. It sets up every phone plugged in with USB debugging or
> on Wireless debugging, or opens Wi-Fi pairing when none is connected (`pc add user@<phone-ip>` for SSH phones). The
> sections below explain each phone type and what to switch on first.
>
> Give the Master and every phone a fixed address in your router (DHCP reservation). Phones on changing addresses are
> the most common reason a phone "disappears".

## Which phone do you have?

| Your phone | What it runs | Set it up with | Root needed? |
| :--- | :--- | :--- | :--- |
| [Android, not rooted](#android-not-rooted) | Termux app | `pc adb setup` (USB cable or Wi-Fi debugging) | No |
| [Android, rooted (Magisk)](#android-rooted) | Termux, plus a battery charge limit | `pc adb setup`, then optionally `pc onboard` | Yes |
| [Android, rooted, full Debian](#android-full-debian) | Debian 13 in a chroot (real `apt`, more apps) | `pc onboard usb --mode tier2-debian` | Yes |
| [Android 16 with the Linux Terminal](#android-16-linux-terminal) (Pixel and others) | Android's built-in Debian VM | the Terminal app + one command | No |
| [Ubuntu Touch](#ubuntu-touch) | Ubuntu Touch itself (Docker optional) | `pc adb setup` | No |
| [postmarketOS](#postmarketos) | postmarketOS itself (Docker optional) | `pc ssh-setup user@phone` | No |
| [Another Linux phone](#other-linux-phones) (Mobian, Droidian, Manjaro ARM…) or a board/old laptop | that Linux | `pc ssh-setup user@phone` | No |

**Not sure?** Unrooted Android is the safe choice for any Android phone: nothing is flashed and it takes about five
minutes. You can move a phone to a "bigger" setup later; the cluster keeps its name and apps.

**What each choice can run.** All of them run jobs and the lighter apps. Docker apps need Ubuntu Touch, postmarketOS,
another Linux phone, or rooted Android with Debian. Each app in the catalog says which it needs (`pc apps info <app>`).

---

## Android, not rooted

**On the phone, once:**

1. Settings → About phone → tap **Build number** 7 times to unlock Developer options.
2. Developer options → turn on **USB debugging**. On Android 14 and newer also turn on **Disable child process
   restrictions**. On Xiaomi/MIUI also turn on **USB debugging (Security settings)**.
3. Connect the phone to the same Wi-Fi as the Master.

**Then, on the Master:**

```bash
pc adb setup
```

Plug the phone into the Master with a USB cable and tap **Allow** on the phone when it asks. Keep the screen on and
unlocked until it finishes. It does everything else for you:
- it installs the Termux apps (Termux, Termux:Boot, Termux:API) from checksum-verified builds,
- it switches off Android's background-app killing for them,
- it installs PhoneCluster, pairs the phone, and makes the worker start again after a reboot.

With several phones plugged in, it sets them all up one after another.

**No cable?** On Android 11+, use Wireless debugging instead: Developer options → **Wireless debugging** → **Pair device
with pairing code**, then on the Master:

```bash
pc adb pair 192.168.1.50:37123      # the address and port the phone shows; it asks for the 6-digit code
pc adb connect 192.168.1.50:41235   # the address shown on the Wireless debugging screen itself
pc adb setup
```

**No computer access to the phone at all?** Install Termux, Termux:Boot and Termux:API from
[F-Droid](https://f-droid.org/packages/com.termux/) (all three from the same place, never mixed with Google Play). Run
`pc pair` on the Master; it shows a **join code** and a **PIN**. In Termux:

```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --join 192.168.1.20:8767/A4F2-91C8
```

The phone installs for several minutes first, longer than a PIN is valid. If it then asks for a **new join code**, run
`pc pair` on the Master again and type the code it shows now. Type the PIN when asked, then open the **Termux:Boot** app
once so Android lets it start the worker after a reboot.

**Check it:** `pc adb list` shows the phone with its node name, and the dashboard's Health tab shows it **Ready**.

| Problem | Fix |
| :--- | :--- |
| `unauthorized` in `pc adb list` | Unlock the phone and tap **Allow USB debugging** (tick *Always allow*). |
| "Termux did not run the setup command" | Open Termux once, wait for its first-start install to finish, keep the screen on, run `pc adb setup` again. |
| The phone goes offline after a while or after a reboot | Settings → Apps → Termux → Battery → **Unrestricted**; open **Termux:Boot** once; run `pc adb setup` again. |
| In Termux, almost every command says `CANNOT LINK EXECUTABLE` | The phone went off while a library was being replaced. Type `cd $PREFIX/lib; for f in *.dpkg-tmp; do sed '' "$f" > "${f%.dpkg-tmp}"; done`, then run the setup command again. |

**Battery:** a phone on a charger all the time should stay between 45% and 60%. Without root, that needs a smart plug
or a switchable USB hub port: see `pc charge-loop`. Or [remove the battery](#phones-without-a-battery).

---

## Android, rooted

Rooted phones (Magisk) can use everything above, plus:
- a charge limit in the kernel, so the battery stays at 45–60% with no smart plug,
- a wired network over the USB cable.

1. Do the [unrooted steps](#android-not-rooted) (`pc adb setup`).
2. For the charge limit and USB networking, also run:

   ```bash
   pc onboard usb --mode rooted-termux --verify-reboot
   ```

   It installs the [ACC](https://github.com/VR-25/acc) charge limiter (stops charging at 60%, resumes at 55%). It also
   sets up a private network over the USB cable, then reboots the phone once to check everything comes back.

**Check it:** as above. After the reboot the phone should come back **Ready** by itself.

---

## Android, full Debian

A rooted phone can run a real Debian 13 next to Android (a "chroot"). You get `apt`, glibc and the apps that don't run
in Termux, with no Termux apps at all.

```bash
pc onboard usb --mode tier2-debian --verify-reboot
```

This builds the Debian system on the phone (a large download the first time; the Master keeps a cached copy
for the next phones). It installs PhoneCluster inside it, pairs the phone, and adds a Magisk boot hook so the worker starts after
a reboot. Add `--dry-run` first to see what it would do.

Already have a Debian chroot at `/data/local/debian`? `pc adb setup` finds it and uses it.

**Check it:** the dashboard shows the phone as tier 2. `pc doctor` shows its chroot. Reboot the phone once to make sure
it comes back by itself.

Details: [Debian 13 & Docker guide](DEBIAN13_AND_DOCKER.md), [3 Android setup paths](INSTALL_PATHS.md).

---

## Android 16 Linux Terminal

Android 16 phones with the **Linux development environment** (Pixel and some others) can run a Debian VM without root.

1. Settings → System → Developer options → turn on **Linux development environment**, then open the **Terminal** app
   and let it download Debian.
2. On the Master run `pc pair`. In the Terminal app:

   ```bash
   sudo apt-get install -y curl git python3 openssl
   curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --join 192.168.1.20:8767/A4F2-91C8
   ```

   Type the PIN shown on the Master. The worker is set to start again by itself (a `systemd --user` service).
3. The VM sits behind the phone's own network, so the Master can't reach it yet. In the Terminal app open **Settings →
   Port control** and allow port **8765**. Or put the VM on [Tailscale](REMOTE_ACCESS.md).

**Check it:** the dashboard shows the phone **Ready**. If it shows offline, the port in step 3 is not open.

---

## Ubuntu Touch

1. On the phone: Settings → About → Developer mode → turn on **Developer mode** (it needs a screen lock PIN set).
2. Connect it to the Master with a USB cable and to the same Wi-Fi, then on the Master:

   ```bash
   pc adb setup
   ```

It installs PhoneCluster in your home folder, so nothing changes on the read-only system. It pairs the phone and
starts the worker as a `systemd --user` service that comes back after a reboot. It also keeps the phone from sleeping
while the worker runs.

**No cable?** Open the Terminal app on the phone, run `pc pair` on the Master and:

```bash
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --join 192.168.1.20:8767/A4F2-91C8
```

**Docker apps:** `sudo snap install docker` on the phone first. See the [Ubuntu Touch Docker guide](UBUNTU_TOUCH_DOCKER.md)
for the details Snap Docker needs.

**Check it:** the dashboard shows the phone **Ready**. `systemctl --user status phonecluster-worker` on the phone shows it
running.

---

## postmarketOS

postmarketOS phones are reached over SSH, so the Master sets them up over SSH.

1. On the phone: make sure SSH is on (`doas rc-update add sshd default && doas rc-service sshd start`) and the phone is
   on the same Wi-Fi as the Master. Note its address (`ip addr`).
2. On the Master:

   ```bash
   pc ssh-setup user@192.168.1.60
   ```

   Use your phone's user name instead of `user`. It asks for the phone's password when it needs to (to log in, and once
   for `doas` to install packages). Then it does the rest:
   - installs what's missing with `apk` (Python, OpenSSL),
   - copies PhoneCluster over and pairs the phone,
   - adds an OpenRC service so the worker starts at boot and runs as your user, never as root.

   Add `--docker` to also install and enable Docker for Docker apps.

**Prefer to do it on the phone?** Install the basics, run `pc pair` on the Master, then:

```sh
doas apk add bash curl git python3 openssl
curl -fsSL https://raw.githubusercontent.com/andreasNosalSK/phonecluster/main/install.sh | bash -s -- --join 192.168.1.20:8767/A4F2-91C8
doas sh ~/phonecluster/scripts/09_postmarketos_node_setup.sh --node-id <name it got> --no-docker
```

The last line installs the start-at-boot service. Drop `--no-docker` to also set up Docker.

**Check it:** the dashboard shows the phone **Ready**; `rc-service phonecluster-worker status` on the phone shows it
started. Reboot once to be sure it comes back.

---

## Other Linux phones

Mobian, Droidian, Manjaro ARM, Ubuntu on a board, an old laptop: anything running Linux with SSH.

```bash
pc ssh-setup user@192.168.1.61
```

It works out which package manager the phone uses (`apt`, `apk`, `dnf` or `pacman`). It installs what's missing,
copies PhoneCluster over, pairs it, and starts the worker as a `systemd --user` service (or OpenRC) that comes back
after a reboot.

No SSH? Use the join code instead, as in [Ubuntu Touch → No cable](#ubuntu-touch). On Linux, `pc join` now also sets the
worker to start at boot.

**Check it:** the dashboard shows it **Ready**; reboot once to be sure it comes back.

---

## After setup

- **Names:** every phone gets a node name (`pixel`, `node2`…). `pc status` lists them, and the dashboard shows each one's
  phone page.
- **Check everything:** `pc doctor`, and the dashboard's **Get set up** checklist on the Overview tab.
- **Phones without a battery:** if you removed a phone's battery and power it from a regulator, tick **Runs without a
  battery** on its phone page (or `pc node no-battery <name> on`). Battery alerts and charge limiting then skip it, and the
  cluster never switches its power off.
- **Keep them cool:** stand phones upright with gaps between them; never stack them flat.
- **Updating:** `pc update` on the Master, then `pc sync` to update every phone.
- **Removing a phone:** `pc node drain <name>` moves its apps away, then `pc node remove <name>`.
  To clean the phone itself, or remove everything: [Uninstall PhoneCluster](UNINSTALL.md).
- **Try it all on real hardware:** the [field test checklist](FIELD_TEST.md).

## Phones without a battery

Removing a swollen or tired battery and powering the phone from a regulator (a "dummy battery") is a good way to run a
phone 24/7. A few things matter:
- Use an **adjustable buck regulator set to about 3.9–4.0 V, rated 3 A or more**, not a diode from 5 V.
- Many phones won't boot without the battery's temperature sensor: keep that wire, or fit a 10 kΩ resistor in its
  place.
- When USB is plugged in, the phone tries to charge "the battery". Make sure your regulator can't be fed backwards, or
  use the USB cable for data only.

Then mark the phone as described above.
