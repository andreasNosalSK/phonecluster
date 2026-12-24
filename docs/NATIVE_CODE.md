# Native code (Rust) in PhoneCluster

**Decision, December 2026: not now.** PhoneCluster stays pure Python. A Rust helper was built and measured. It works, but
nobody would notice it on a phone, and it would bring binaries to build, sign and deliver for four processor types.

## The bar

Native code had to bring a gain a phone owner notices or that adds up over a day: at least 3 times less processor time on
something that is a real share of the phone's load, or at least 20 MB less memory per phone. It also had to work on all
four architectures, never be required, and not weaken security.

## Where a worker spends its time

Measured on a laptop (Ryzen 5650U, Python 3.12, throwaway containers, loopback only). Phone cores are slower, but the
proportions are what matters here. No real phone was measured.

| What | Cost | What Rust could change |
|---|---|---|
| Idle worker, nobody asking | about 60 ms of processor time per minute (0.1 % of one core) | almost nothing left to save |
| Asked every 15 s / every 4 s over TLS | about 70 / 120 ms per minute | the same |
| Start | 0.15 s of processor time, once per start | only by replacing the whole worker |
| Process list with 400 processes | 6.7 ms, of which 4.4 ms is the kernel | at most a third, every 30 s while nobody watches |
| Memory | 25 to 27 MB (PSS); an empty Python takes 5 MB | only by replacing the whole worker |

Hashing, compression and TLS already run in C libraries.

## The prototype: a port relay

The best candidate was the relay behind `allow_from` and `pc expose`, because there the bytes pass through our own code. The
prototype (about 350 lines, `libc` as its only dependency) had the source allowlist, half-close, back pressure, connection
limit, idle timeout and counters. It left out TLS and UDP. Processor time of the relay process, average of four alternating runs:

| | Python with `splice` (Linux) | Python without (Android) | Rust, no `splice` |
|---|---|---|---|
| Large transfer, per GB | **0.18 s** | 0.60 s | 0.41 s |
| Small request on an open connection | 56 µs | 62 µs | 30 µs |
| New connection with one request | 560 µs | 623 µs | 140 µs |
| 100 open idle connections | 3 MB | 3 MB | under 0.1 MB |

- **Large transfers are kernel work.** Rust saves about a third against plain Python, and Python with `splice` beats both.
- **New connections are 4 times cheaper,** but 10,000 of them a day are only about 5 seconds of processor time.
- **Memory goes up, not down:** the helper runs next to the Python worker (0.3 MB extra per relay).
- **TLS relays** (on the Master): 1.9 s per GB, and about 1.2 s of that is what Python needs just to send through OpenSSL. Even a
  perfect helper stays far below 3 times, and it would need a TLS library of its own.

**A full rewrite of the worker** is the only way to the 20 MB. That means replacing 11 modules with about 15,700 lines, among them
login checks, TLS pinning, signed updates, backups and the battery and heat protection, to save about half a percent of
the memory of a 4 GB phone. The Python version would still be needed as the fallback, so every fix would be made twice.

## What works on Android

The static `musl` binaries are 350 to 405 KB each (about 650 KB for all four when compressed). All four passed the same
relay test: x86_64 and i686 directly, aarch64 (with 4 KB and 16 KB pages) and armv7 under `qemu-user`. That is an
emulator, not a phone. Known traps:

- **System calls that kill the process.** Android 8 and later stop an app that uses a system call outside their list. On 32-bit
  phones, current `musl` (and so Rust's `Instant`) can use `clock_gettime64`, which the lists of Android 8, 9 and 10 do not contain;
  Android 12's does. The prototype called the old `clock_gettime` directly. A silent fallback must also handle a helper that
  is killed later, not only one that does not start.
- **Termux from Google Play.** Apps built for Android 10 or later may not start programs from their own folder. Termux works
  around that with the system linker, which cannot start static binaries. A helper would not run there. The Termux builds from
  F-Droid and GitHub are not affected.
- **16 KB pages** (Android 15 and later): segments must be aligned to at least 16 KB. The prototype used 64 KB.
- **No `/etc/resolv.conf`:** name lookups fail in `musl`. A helper should only be given IP addresses.
- **32-bit x86:** the older lists route socket calls through `socketcall`. Not tested with a real filter.

## What delivery would take

- **`pc sync`** copies `phonecluster/` and `scripts/` whole, so a binary there reaches every phone. It would carry all four.
- **Signed updates** accept only a fixed list of paths, checked by the worker already on the phone. An old worker rejects an
  update with an unknown path, so the binaries would have to travel inside a `.py` file, or a release later than the new rule.
  Size is no obstacle: 152 files and 6 MB today, with limits of 512 files, 4 MB per file and 18 MB in total.
- **The `.deb`** is built as one package for every architecture and would also carry all four.
- **Verification:** the SHA-256 of each binary in signed Python code, checked right before each start.
- **Reproducible builds:** two builds in different folders gave identical files with a pinned toolchain, one codegen unit and
  remapped paths. CI would have to repeat that and compare the hashes.
- **Upkeep:** a second language, four targets, Rust and `libc` updates, and `unsafe` code that reads from the network, for one maintainer.

## When to look again

- A real phone shows a relay or the worker using more than about 5 % of a core for hours, and a profile blames Python code
  rather than the kernel, OpenSSL or programs that were started.
- PhoneCluster has to run on phones with 1 GB of memory or less, where 25 MB counts.
- A new feature must handle a lot of data itself (video, audio, packets) and no container or existing program can do it.

Start with the Python code even then: `splice` made large transfers 3 times cheaper with a few lines.
