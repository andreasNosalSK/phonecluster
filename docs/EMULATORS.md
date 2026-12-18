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
| Many consoles in one app (NES to N64, PS1, GBA…) | `retroarch` | 3045 | phones and PCs | Light consoles run well; download cores in its Online Updater |
| Nintendo DS | `melonds` | 3049 | phones and PCs | Well, even on a phone |
| Arcade machines | `mame` | 3056 | phones and PCs | Classic boards run well; ROM sets go in its `roms` folder |
| Point-and-click adventures | `scummvm` | 3058 | PCs only | Very light |
| Dreamcast and NAOMI arcade | `flycast` | 3054 | PCs only | Most games are fine on a PC |
| Nintendo 3DS | `azahar` | 3051 | PCs only | Playable on a fast PC |
| Original Xbox | `xemu` | 3047 | PCs (phones too slow) | Needs a fast PC |

**"PCs only"** means the emulator's image exists only for x86 PCs, so PhoneCluster places it on a PC or laptop worker,
never a phone.

**Be realistic about PS2, Wii and PS3.** These emulators normally use a graphics card. Inside the cluster's containers
they draw everything on the CPU, so they need a fast PC and still won't run every game at full speed. PS1, PSP and the
retro consoles are the comfortable choices.

## Adding your games

PhoneCluster ships no games and no console BIOS or firmware. Use only files from consoles and games you own.

**Drag and drop (easiest).** Open the emulator's page, sign in, and drag the file onto the window, or use **Upload** in
the sidebar. It lands in the emulator's `Desktop` folder; open it from there with the emulator's **Open** or **Add game
folder**. The same sidebar downloads files back, such as save files, or a whole folder as a zip.

**Copy from the Master.** This is better for big files or many games:

```bash
pc copy "Crash Bandicoot.chd" "~/phonecluster/docker-data/duckstation/config/games/" --target <phone-or-pc>
```

Then point the emulator at that `games` folder once. It finds every game in it from then on.

**Formats:**

| Emulator | Game files | Also needs |
| :--- | :--- | :--- |
| DuckStation (PS1) | `.chd` (best: compressed, one file), `.cue` + `.bin`, `.iso`, `.img`, `.pbp`; `.m3u` for multi-disc games | A PS1 BIOS (`scph….bin`) from your own console |
| PPSSPP (PSP) | `.iso`, `.cso` (compressed), `.pbp` | Nothing |
| PCSX2 (PS2) | `.iso`, `.chd`, `.cso`, `.bin` + `.cue` | A PS2 BIOS from your own console |
| Dolphin (GameCube/Wii) | `.rvz` (best: compressed), `.iso`, `.gcm`, `.wbfs`, `.ciso`; `.wad` for WiiWare | Nothing |
| RetroArch | Depends on the core: the same formats as the matching standalone emulator, `.zip` for most cartridge consoles | Some cores need a BIOS (PS1, GBA optional) |
| melonDS (DS) | `.nds` | Nothing (built-in BIOS works for most games) |
| MAME (arcade) | ROM sets as `.zip`, unextracted, in the `roms` folder | Matching ROM set version for MAME 0.289 |
| ScummVM | The game's original data files, in a folder | Nothing |
| Flycast (Dreamcast) | `.gdi`, `.chd`, `.cdi` | Optional Dreamcast BIOS |
| Azahar (3DS) | Decrypted `.3ds`, `.cci`, `.cxi` | Nothing |
| xemu (Xbox) | `.xiso` | Xbox BIOS, MCPX boot ROM and HDD image from your own console |
| RPCS3 (PS3) | A disc dump as a folder (with `PS3_GAME` inside), or `.pkg` for digital games (File → Install Packages, plus its `.rap` licence) | Sony's official PS3 system software (File → Install Firmware) |

**Saves** stay in `~/phonecluster/docker-data/<profile>/config/`, so the cluster's backups cover them if you turn
backups on.

## Tips

- **Controllers:**
  - **Browser pads:** plug a PlayStation, Xbox or Switch controller into the computer or phone you're playing *from*; the
    browser passes it through. The game sees a standard Xbox-style pad, so map it once in the emulator's controller
    settings.
  - **More players:** up to four players; the sidebar can share player 2–4 slots with friends.
  - **Vibration** works.
  - **Phones and tablets** get an on-screen touch gamepad.
- **Heat:** emulators are heavy, so they pause when a phone gets too hot, like other heavy apps. Keep the PC emulators on
  PCs.
- **One emulator per machine** at a time is plenty; each one can use most of a CPU.
