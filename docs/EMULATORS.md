# Console Emulators

Play console games in a browser tab, from an emulator running on one of the cluster's machines. Each emulator is a full
desktop app streamed to your browser and protected by a generated login.

```bash
pc apps deploy dolphin                 # pick one from the table
pc apps credentials dolphin            # the login
```

Then open `http://<that machine>:<port>/` and sign in. In the dashboard: **Deploy → Gaming**.

## Which emulator, and where it runs

| Console | Profile | Port | Runs on | How well, without a graphics card |
| :--- | :--- | :--- | :--- | :--- |
| PlayStation 1 | `duckstation` | 3043 | phones and PCs | Well, even on a phone |
| PSP | `ppsspp` | 3041 | PCs only | Most games are fine |
| PlayStation 2 | `pcsx2` | 3037 | PCs only | Lighter games are playable on a fast PC |
| GameCube and Wii | `dolphin` | 3039 | PCs only | Lighter games are playable on a fast PC |
| PlayStation 3 | `rpcs3` | 3035 | PCs (phones only for homebrew) | Slow; needs a strong PC |
| Retro consoles (NES, SNES, Mega Drive, GBA…) | `emulatorjs` | 8125 | phones and PCs | Great |

**"PCs only"** means the emulator's image exists only for x86 PCs, so PhoneCluster places it on a PC or laptop worker,
never a phone.

**Be realistic about PS2, Wii and PS3.** These emulators normally use a graphics card. Inside the cluster's containers
they draw everything on the CPU, so they need a fast PC and still won't run every game at full speed. PS1, PSP and the
retro consoles are the comfortable choices.

## Your games and BIOS files

PhoneCluster ships no games and no console BIOS or firmware. Use only files from consoles and games you own.

- **Where files go:** `~/phonecluster/docker-data/<profile>/config/` on the machine running the emulator, then open
  them from the emulator's own file browser.
- **BIOS and firmware:**
  - **PS1 and PS2** need a BIOS dumped from your own console.
  - **PS3** needs Sony's official PS3 system software (RPCS3: File → Install Firmware).
  - **Dolphin and PPSSPP** need none.
- **Saves:** they stay in the same folder, so the cluster's backups cover them if you turn backups on.

## Tips

- **Controllers:** a gamepad connected to the computer or phone you're playing *from* works through the browser. Map it
  in the emulator's controller settings.
- **Heat:** emulators are heavy, so they pause when a phone gets too hot, like other heavy apps. Keep the PC emulators on
  PCs.
- **One emulator per machine** at a time is plenty; each one can use most of a CPU.
