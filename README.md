# airgeddon-plugins

Community plugins for [airgeddon](https://github.com/v1s1t0r1sh3r3/airgeddon),
maintained independently so that plugins can be fixed here and re-submitted
upstream regardless of airgeddon's release timing. Each plugin is also
submitted upstream to airgeddon's own `plugins/` directory via pull request;
this repository is the canonical home where development happens first.

---

## EvilQR

**A WiFi join QR code generator for airgeddon's Evil Twin attacks.**

### What the plugin does

airgeddon's Evil Twin attacks traditionally rely on deauthentication to herd
victims onto the rogue access point: kick the client off the real network
and hope it (or its user) wanders onto your twin. EvilQR adds an additional
way to associate by scanning a QR code. After airgeddon launches the fake access
point, the plugin renders a scannable QR code (directly in the terminal,
plus a PNG file) containing the standard `WIFI:` network-configuration
payload that the built-in cameras of Android and iOS understand:

```
WIFI:S:<evil twin ESSID>;T:nopass;;
```

A victim can scan the code with a compatible phone camera to join the Evil
Twin without entering a password, because the fake access point is open.
The phone may ask for confirmation before joining. The plugin does not
disable or replace airgeddon's existing deauthentication flow; QR scanning
provides an additional way to associate. The PNG can be printed or displayed
on another screen for scanning.

Technical details worth knowing:

- **The fake access point's ESSID is preserved.** EvilQR uses `et_essid`
  directly, including the invisible zero-width space (U+200B) added by
  airgeddon's `generate_fake_essid` when ESSID stripping is enabled. On
  versions with `AIRGEDDON_EVIL_TWIN_ESSID_STRIPPING`, disabling that option
  also leaves the character out of the QR payload. The plugin does not
  append another character or change the ESSID selected by airgeddon.
- **Special characters are escaped.** The `WIFI:` payload format reserves
  `\ ; , : "` — all are backslash-escaped, so twin ESSIDs cloned from
  real-world SSIDs decode correctly.
- **PNG output.** The QR is also saved as `evilqr_<filtered_essid>.png` in
  airgeddon's current working directory. The filename retains only
  alphanumeric characters, underscores and hyphens from the ESSID. The
  success message displays the absolute path. With tmux startup, the
  working directory can be airgeddon's script directory rather than the
  original launch directory. Existing files with the same name are overwritten.
- **WPA-Enterprise awareness.** airgeddon's enterprise (hostapd-wpe) evil
  twin mode doesn't fit the `WIFI:` join format, so the plugin detects it
  and skips generation with a notice instead of producing a broken code.
- **Multilingual.** Strings are provided through airgeddon's plugin language
  hook in all 13 supported languages: English, Spanish, French, Catalan,
  Portuguese, Russian, Greek, Italian, Polish, German, Turkish, Arabic and
  Chinese. Translations other than English and Spanish retain the
  `pending_of_translation` marker for review.

### How to use it

1. **Install the plugin** (see the distro table below). It is enabled by
   default; ensure airgeddon's `AIRGEDDON_PLUGINS_ENABLED` setting is `true`.
2. **Install `qrencode`** — the only dependency. If it's missing, the
   plugin prints a warning and the attack proceeds normally without the QR.
3. Run `sudo airgeddon` and walk your normal Evil Twin flow, for example:
   - select your attack interface
   - menu `7` → *Evil Twin attacks menu*
   - `4` → *Explore for targets* → select the target network to clone
   - back at the Evil Twin menu → `5` → *Evil Twin attack only AP*
     (or another non-Enterprise Evil Twin mode)
   - pick a deauth attack as prompted (airgeddon requires this choice in
     its flow; the plugin leaves that flow unchanged)
   - select the internet-sharing interface when asked
4. When the attack windows launch, you'll see the **EvilQR banner**, the
   QR code rendered in ANSI in airgeddon's main terminal, and a notice
   showing the absolute path of the PNG file after successful generation.
   The plugin does not open a separate QR window or add the QR to the captive
   portal page.
5. Have the target scan it — point a phone camera at your terminal or the
   PNG, then confirm the connection if prompted by the phone.

**What success looks like on the wire:** the hostapd window shows the
phone's MAC in `AP-STA-CONNECTED` / association lines, and airgeddon's
Evil Twin control window lists it as a connected client.

**Expected behavior notes:**

- The phone will show the network name as the cloned SSID (the invisible
  trailing character is invisible by design).
- Internet connectivity for the victim depends on the attack mode you
  chose (an only-AP attack with an internet interface shares routing;
  captive-portal modes intercept instead).
- If terminal QR rendering fails, PNG generation is not attempted. If
  rendering or PNG generation fails, the plugin does not display the PNG
  success message, and airgeddon's normal flow continues. Enterprise mode
  is skipped with a notice and does not produce a PNG success message.
- Test against networks you own or are authorized to test. EvilQR makes
  association *easier*, which makes authorization *more* important.

### Requirements per distro

The plugin requires **airgeddon 11.51 or later**. Its language hook was
introduced in 11.41, and the `et_essid` variable it uses was introduced in 11.51.

It adds one dependency to airgeddon's existing requirements: `qrencode`.
Package names and airgeddon's plugin location vary:

| Distro | Install qrencode | Plugin directory |
|---|---|---|
| **Gentoo / Pentoo** | `emerge media-gfx/qrencode` | `/usr/share/airgeddon/plugins/` |
| **Kali** | `apt install qrencode` | `/usr/share/airgeddon/plugins/` (packaged airgeddon) or `<clone>/plugins/` |
| **Parrot** | `apt install qrencode` | `/usr/share/airgeddon/plugins/` or `<clone>/plugins/` |
| **Debian / Ubuntu** | `apt install qrencode` | `<airgeddon-clone>/plugins/` |
| **Arch / BlackArch** | `pacman -S qrencode` | `<airgeddon-clone>/plugins/` |

Installation is copying one file:

```bash
cp plugins/evilqr/evilqr.sh /usr/share/airgeddon/plugins/   # or your clone's plugins/ dir
```

The plugin **ships enabled** (`plugin_enabled=1`). Start or restart airgeddon
after copying the file so its hooks are loaded. To disable it, set
`plugin_enabled=0` in the plugin file and restart airgeddon. Remove the file
to uninstall.

### Phone compatibility

| Platform | Native camera joins `WIFI:` QRs |
|---|---|
| Android 9+ (stock camera / Google Lens) | yes — older versions and some OEM camera apps vary; any ZXing-based scanner app works |
| iOS 11+ | yes — Camera app recognizes and joins |

The QR describes an open network (`T:nopass`), so no password is required.
Recognition and connection prompts depend on the phone and scanner app;
scanning does not guarantee an automatic connection without confirmation.

### Verified

- airgeddon **12.02** on Gentoo/Pentoo (kernel 7.2.7, bash 5.x)
- QR payload verified byte-exact with `zbarimg`, including the zero-width
  space and escaped special characters
- **Live end-to-end test:** a phone scanned the plugin-generated QR during a
  real airgeddon Evil Twin attack and associated with the fake access point

### Development

- The plugin hooks airgeddon's `launch_fake_ap` via the posthook mechanism
  (`evilqr_posthook_launch_fake_ap`). It runs after that function returns
  and skips QR generation when Enterprise mode is active.
- User-visible strings are registered through the `hookable_for_languages`
  prehook (`evilqr_prehook_hookable_for_languages`). To add a language,
  add one `arr["<LANGUAGE>","evilqr_N"]` line per string — the pattern
  follows airgeddon's own `missing_dependencies` plugin.
- Keep runtime variables such as `\${et_essid}` and `\${qr_file}` escaped
  in language assignments so airgeddon expands them when displaying the
  message rather than when registering the strings.
- Patches and fixes land here first; upstream airgeddon PRs are cut from
  this repository.


---

## HTTPS Captive Portal

**Serving airgeddon's Evil Twin captive portal over HTTPS with a publicly-trusted certificate — zero browser warnings.**

### What the plugin does

Stock airgeddon serves the captive portal over plain HTTP, which triggers "not secure" warnings on victim devices. This plugin appends TLS termination and an HTTP-to-HTTPS redirect to the lighttpd configuration airgeddon generates, so clients land on `https://your.domain` with a lock icon and no certificate prompts.

Technical details worth knowing:

- **Zero certificate warnings.** Uses a publicly-trusted certificate (e.g. Let's Encrypt issued via DNS-01, which works without opening any ports on the attack box).
- **Automatic HTTP redirect.** Captive portal probes hitting HTTP get a 302 redirect to `https://<domain>/<path>`.
- **Non-destructive fallback.** If the domain is set but the cert/key files are missing or unreadable, the plugin logs a warning and falls back to stock plain-HTTP behavior instead of breaking the attack.
- **Two prehooks, one posthook.** `https_portal_prehook_launch_webserver` validates and announces the active portal; `https_portal_posthook_set_webserver_config` appends to `ag.lighttpd.conf`: `mod_openssl`, a `$SERVER["socket"]` block on port 443 with `ssl.pemfile` / `ssl.privkey`, and a `$HTTP["scheme"] == "http"` block issuing 302 redirects.
- **Multilingual.** Strings are registered through airgeddon's plugin language hook in all 13 supported languages: English, Spanish, French, Catalan, Portuguese, Russian, Greek, Italian, Polish, German, Turkish, Arabic and Chinese.

### How to use it

1. **Install the plugin** (see the distro table below). It is enabled by default; ensure airgeddon's `AIRGEDDON_PLUGINS_ENABLED` setting is `true`.
2. **Get a certificate** — no open ports required on the attack box using DNS-01:
   ```bash
   certbot certonly --manual --preferred-challenges dns -d portal.yourdomain.com
   ```
   Place `fullchain.pem` and `privkey.pem` in a `certs/` directory next to the plugin (or override via `AG_HTTPS_PORTAL_CERT` / `AG_HTTPS_PORTAL_KEY`). **Do not commit private keys to this repository.**
   For lab/testing, any self-signed cert/key pair works too — clients will show warnings, but the TLS redirect mechanics are identical.
3. **Configure the domain:**
   ```bash
   export AG_HTTPS_PORTAL_DOMAIN="portal.yourdomain.com"
   ```
   Leave it empty to keep stock plain-HTTP portal behavior.
4. Copy the plugin into airgeddon's plugins folder:
   ```bash
   cp plugins/https-portal/https_portal.sh /usr/share/airgeddon/plugins/   # or your clone's plugins/ dir
   ```
   Launch `sudo airgeddon` and walk your normal Evil Twin flow. When the webserver starts you will see: `HTTPS portal active: HTTP probes are redirected to https://...`
5. Have the target connect — their captive portal probe is redirected to your HTTPS domain with no warning.

**What success looks like:** an HTTP probe to the portal IP returns `302` → `https://<domain>/`, and `https://<domain>/` returns `200` over TLS with the lock icon shown.

**Expected behavior notes:**

- Port 443 on the portal IP is bound by lighttpd; run airgeddon as root as usual.
- The redirect targets your public domain, so DNS must resolve it for connected clients (airgeddon's DHCP/DNS redirection in its captive portal flow covers this).
- With no domain set, the plugin does nothing and airgeddon behaves exactly as stock.
- Test against networks you own or are authorized to test.

### Requirements per distro

The plugin requires **airgeddon 10.0 or later** (the plugins feature). lighttpd must be built with OpenSSL support (standard on Kali/Pentoo/Parrot/BlackArch).

| Distro | Install certbot | Plugin directory |
|---|---|---|
| **Gentoo / Pentoo** | `emerge app-crypt/certbot` | `/usr/share/airgeddon/plugins/` |
| **Kali** | `apt install certbot` | `/usr/share/airgeddon/plugins/` (packaged airgeddon) or `<clone>/plugins/` |
| **Parrot** | `apt install certbot` | `/usr/share/airgeddon/plugins/` or `<clone>/plugins/` |
| **Debian / Ubuntu** | `apt install certbot` | `<airgeddon-clone>/plugins/` |
| **Arch / BlackArch** | `pacman -S certbot` | `<airgeddon-clone>/plugins/` |

### Verified

- shellcheck clean; `bash -n` clean
- Plugin posthook appends the exact TLS block (`mod_openssl`, 443 socket block, HTTP→HTTPS 302) to a real airgeddon-format `ag.lighttpd.conf`
- **Live end-to-end test:** lighttpd served HTTP → `302` → HTTPS portal `200` over TLS with the plugin's cert

### Development

- The plugin hooks airgeddon's `launch_webserver` via `https_portal_prehook_launch_webserver` and `https_portal_posthook_set_webserver_config`.
- User-visible strings are registered through `https_portal_prehook_hookable_for_languages`. To add a language, add one `arr["<LANGUAGE>","https_portal_N"]` line per string — the pattern follows airgeddon's own plugins.
- Runtime variables such as `\${AG_HTTPS_PORTAL_DOMAIN}` and `\${et_ip_router}` are escaped in language assignments so airgeddon expands them at display time, not registration time.
- Patches and fixes land here first; upstream airgeddon PRs are cut from this repository.

## WPA3-SAE Formal Attacks

**The 13 formal protocol-level attacks against WPA3-SAE (from “What a Mesh,” arXiv:2603.23352v1, Metere et al., 2026) — implemented as an airgeddon plugin.**

### What the plugin does

Launches formal WPA3-SAE handshake attacks against WPA3-SAE APs: commit flooding, SAE reflection, memory exhaustion, state-machine deadlocks, zero scalar, invalid curve, group downgrade, open-authentication flood, password identifier stalls/conflicts, MAC tiebreaker deadlock, anti-clogging boundary test, and silent discard evaluation.

Technical details worth knowing:

- **Derived from the WPA3-SAE Formal Attack Suite v2 (MIT License)** by Nuseo (github.com/Nuseo1/WPA3-SAE-Formal-Attack-Suite), itself based on the paper *“What a Mesh: Formal Security Analysis of WPA3 SAE Wireless Authentication”* (arXiv:2603.23352v1) and Dragonblood research. Original copyright (c) 2026 Nuseo — retained below.
- **Single-target, single-interface design** adapted for airgeddon: select a WPA3-SAE target, put your interface in monitor mode, and run any of the 13 attacks from an interactive menu inside airgeddon’s WPA3 attacks menu.
- **Live-tested** against a hostapd-managed WPA3-SAE AP: commit flood engaged the AP’s anti-clogging (`No more room in message queue`), `zero_scalar` was answered with `SAE: Invalid peer scalar`, and `silent_discard` returned “silent discard” verdicts against a live AP.

### How to use it

1. **Install the plugin** (see distro table below). It is enabled by default; ensure airgeddon’s `AIRGEDDON_PLUGINS_ENABLED` setting is `true`.
2. Copy both files next to each other in airgeddon’s plugins folder:
   ```bash
   cp plugins/wpa3-formal-attacks/wpa3_formal_attacks.sh plugins/wpa3-formal-attacks/wpa3_formal_attacks.py /usr/share/airgeddon/plugins/
   # or, for user plugins:
   cp plugins/wpa3-formal-attacks/wpa3_formal_attacks.sh plugins/wpa3-formal-attacks/wpa3_formal_attacks.py ~/.airgeddon/plugins/
   ```
3. Install `python3-scapy` (the only dependency).
4. Run `sudo airgeddon`, select your interface in monitor mode, then menu `11` → *Evil Twin attacks menu* → `11` → *WPA3-SAE Formal attacks suite*.
5. Pick an attack from the in-window menu and run it until you press Ctrl-C.

### Requirements per distro

Requires **airgeddon 12.01+** and **python3-scapy**:

| Distro | Install python3-scapy | Plugin directory |
|---|---|---|
| **Gentoo / Pentoo** | `emerge dev-python/scapy` | `/usr/share/airgeddon/plugins/` |
| **Kali** | `apt install python3-scapy` | `/usr/share/airgeddon/plugins/` (packaged airgeddon) or `<clone>/plugins/` |
| **Parrot** | `apt install python3-scapy` | `/usr/share/airgeddon/plugins/` or `<clone>/plugins/` |
| **Debian / Ubuntu** | `apt install python3-scapy` | `<airgeddon-clone>/plugins/` |
| **Arch / BlackArch** | `pacman -S python-scapy` | `<airgeddon-clone>/plugins/` |

### Credits & License

- Plugin adaptation: skinnypuppy
- Original engine: **WPA3-SAE Formal Attack Suite v2** — **Nuseo**, github.com/Nuseo1/WPA3-SAE-Formal-Attack-Suite — **MIT License**, Copyright (c) 2026 Nuseo
- Research basis: *What a Mesh: Formal Security Analysis of WPA3 SAE Wireless Authentication* (Metere et al., arXiv:2603.23352v1); *Dragonblood* (Vanhoef & Piessens); IEEE 802.11 errata #1, #5, #M, #16, #17, #19, #23, #C, #K
- The bundled `wpa3_formal_attacks.py` is derived from Nuseo’s suite and keeps its MIT license header.
- Matching airgeddon’s own license: **GPL-3.0**.


## WPSplinter - Broadcom WPS RCE

**Pre-authentication RCE against Broadcom-based routers via the WPS EAP fragment reassembly buffer overflow (Quentin Kaiser's WPSplinter research), wrapped as an airgeddon plugin.**

### What the plugin does

WPSplinter exploits a buffer overflow in Broadcom's `wps_monitor` EAP-WSC fragment reassembly: the daemon copies fragment data into a fixed 2048-byte buffer but validates against the attacker-controlled 16-bit `declared_len` (LF TLV) instead of the real buffer size. With `declared_len = 0xFFFF` the check is meaningless, and a second fragment overwrites the reassembly state's function pointers (`STA+0x1048`), yielding root code execution before any PIN or password is involved. The plugin is a thin wrapper that launches the standalone WPSplinter tool against the selected target.

Modes (via `WPWPSPLINTER_MODE`):
- **check** (default): non-destructive vulnerability test.
- **rce**: delivers shellcode (create `/tmp/wpspwn`, bind/reverse shell).
- **oracle**: crash-verifies the per-firmware buffer address against the live AP.

Per-firmware addresses come from a **wpsplinter-ng profile** (`WPWPSPLINTER_PROFILE`), produced by the automated pipeline:

```bash
profiler.py <fw.chk>              # firmware -> static analysis -> profile
emu_harness.py <profile.json>     # emulated end-to-end exploit verification
WPSplinter.py -p <profile> ...    # live exploitation
```

The profiler recovers everything from the stripped binary without symbols: `_gp` (PIC prologue vote), the global-context pointer chain (`*(gp-0x7fe0)` → P → `STA = P+0x1ea0`), the reassembly buffer (`STA+0x814`), the vulnerable function and hijack call site, and the per-firmware `frag2_preserve` list (fields the reassembler re-reads after the copy and the payload must restore). On Netgear DGN2200v4 1.0.0.126 the pipeline statically derives buffer `0x4526B4` (the naive constant-reference heuristic's `0x448018` is a veneer-table artifact) and the emulated harness confirms the full chain: bounds-check bypass → `STA+0x1048` overwrite → `jalr` → `open("/tmp/wpspwn")` syscall from the hijacked daemon.

### How to use it

1. **Install the plugin** (see distro table below). It is enabled by default; ensure airgeddon's `AIRGEDDON_PLUGINS_ENABLED` setting is `true`.
2. Copy the plugin into airgeddon's plugins folder:
   ```bash
   cp plugins/wpsplinter/wpsplinter.sh /usr/share/airgeddon/plugins/   # or your clone's plugins/ dir
   ```
3. Ensure WPSplinter.py is installed; default path `/home/hacker/tools/wifi/WPSplinter/WPSplinter.py`, override via `WPWPSPLINTER_TOOL`.
4. Point `WPWPSPLINTER_PROFILE` at a profile for your target's firmware build (or ship the default DGN2200v4 one).
5. Run `sudo airgeddon`, select the target AP, then pick *WPSplinter - Broadcom WPS RCE (check/exploit)* from the WPA attacks menu.

### Requirements per distro

Requires **airgeddon 12.01+**, **python3-scapy**, and the **WPSplinter tool**:

| Distro | Install WPSplinter deps | Plugin directory |
|---|---|---|
| **Gentoo / Pentoo** | `emerge dev-python/scapy` | `/usr/share/airgeddon/plugins/` |
| **Kali** | `apt install python3-scapy` | `/usr/share/airgeddon/plugins/` (packaged airgeddon) or `<clone>/plugins/` |
| **Parrot** | `apt install python3-scapy` | `/usr/share/airgeddon/plugins/` or `<clone>/plugins/` |
| **Debian / Ubuntu** | `apt install python3-scapy` | `<airgeddon-clone>/plugins/` |
| **Arch / BlackArch** | `pacman -S python-scapy` | `<airgeddon-clone>/plugins/` |

**Tooling for the wpsplinter-ng pipeline** (only needed when building a profile for a new firmware build — the DGN2200v4 profile ships ready):

| Tool | Stage | Why |
|---|---|---|
| `binwalk3` | firmware extraction | unwraps `.chk`/`.img`/`.bin` containers and carves filesystems (recursive extraction is built into the profiler) |
| `jefferson` | firmware extraction | binwalk's extractor backend for JFFS2 rootfs (most Broadcom builds) |
| `sasquatch` | firmware extraction | needed only for squashfs-lzma rootfs builds |
| `capstone` | static analysis | disassembly for symbol-free address recovery (profiler) |
| `unicorn` | verification | emulated end-to-end exploit check (emu_harness) |
| `scapy` | live exploitation | frame injection/sniffing in WPSplinter itself |

Ghidra is **not** required — the static analysis is fully automated with capstone.
Firmware container format does not matter: `.chk`, `.img` (zip-wrapped), and raw
`.bin` images all go through the same `profiler.py <image> -o profile.json` entry point.

**Gentoo/Pentoo note: emerge everything, never pip install into the system.**
`emerge app-misc/binwalk app-arch/sasquatch sys-fs/jefferson dev-libs/capstone dev-util/unicorn dev-python/scapy`
(`dev-libs/capstone` and `dev-util/unicorn` ship the python bindings the
scripts import). If `sys-fs/jefferson` gives you trouble, `uv tool install
jefferson` is a clean fallback that stays off the system python and on `PATH`.

### How the targets were tested — and how you profile YOUR router

The exploit offsets in a WPSplinter profile are **per firmware build**, not
per router model. To attack a given router you must have **that router's
firmware image** — the exact version it runs (shown on its web UI status
page or the label) — downloaded from the vendor's support site. The firmware
is where every address the exploit needs lives; nothing is guessed from the
model number.

The full workflow we used, end to end:

1. **Get the firmware** for the exact build (e.g. Netgear's download portal
   provides `DGN2200v4-V1.0.0.126_1.0.126.chk`, `DGND3700v2-V1.1.00.26.zip`;
   D-Link ships raw `cfe_fs_kernel` images). Any container format works —
   the profiler unwraps nested layers (`.img` → zip → `.bin` → JFFS2 /
   squashfs) automatically.
2. **Profile it** — this extracts everything the exploit needs from the
   binaries inside the image, with no symbols and no Ghidra:
   ```bash
   cd wpsplinter-ng
   python3 profiler.py /path/to/firmware -o profiles/myfw.json
   ```
   You will see the recovered values: `_gp`, the global-context pointer
   chain, the session-struct (STA) base, the reassembly buffer address, the
   vulnerable function, and the hijack `jalr` call site. This is exactly how
   `0x4526B4` was recovered for the DGN2200v4 build and `0x452674` for the
   DGND3700v2.
3. **Verify in emulation before touching a radio** — the harness maps the
   real firmware code in a Unicorn engine and executes the exploit chain
   against it:
   ```bash
   python3 emu_harness.py profiles/myfw.json
   ```
   `[+] EXPLOIT CHAIN EXECUTED UNDER EMULATION` means the profile addresses
   were exercised against the actual bytes that will run on the router:
   bounds-check bypass → buffer overflow → function-pointer overwrite →
   `jalr` into shellcode → syscall. Both Netgear builds pass this.
4. **Live, against your own lab AP** — non-destructive first:
   ```bash
   sudo python3 WPSplinter.py -i wlan1mon -b <BSSID> \
        -p profiles/myfw.json --mode check
   ```
   then `--mode rce` if you want the payload, or `--mode oracle` if the
   profiler could not derive the buffer address statically.

That is precisely how the two verified targets were done: download →
`profiler.py` → `emu_harness.py` → live check. The D-Link DSL-2740NRU in our
log is the counter-example: its 2012-era SDK delegates reassembly to
`libwps.so` with a runtime-assigned buffer, so the profiler correctly
refuses to emit a profile instead of guessing (see the wpsplinter-ng README
for the full architecture notes).

### Important caveats

- **Test against networks you own or are authorized to test.** Oracle mode intentionally crashes the AP on wrong-address probes.
- **Profiles are per firmware build.** Run the wpsplinter-ng profiler against the target's firmware image; struct offsets are SDK-family constants but the base and the post-copy preservation requirements are not.
- **Unverified profiles**: without `buffer_addr` verified (static analysis or oracle), check/rce modes use the first candidate and may crash the target.

### Verified

- shellcheck clean; `bash -n` clean
- Full pipeline validated on Netgear DGN2200v4 1.0.0.126: static analysis matches manual RE, and the Unicorn harness executes the real reassembly code end-to-end to shellcode + syscall

### License

Plugin adaptation by skinnypuppy, **GPL-3.0**, matching airgeddon. WPSplinter is separate (github.com/ricardojoserf/WPSplinter); wpsplinter-ng tooling is separate as well.


---

### License

---

## Multi-band WPA Deauth

**Deauthenticates clients from every AP sharing the target ESSID across 2.4 GHz, 5 GHz and 6 GHz — the band-steering counter-measure.**

### What the plugin does

Modern clients roam between bands (band steering): deauth them off 2.4 GHz and they jump to 5 GHz or 6 GHz almost instantly. Mesh and multi-AP deployments make it worse: one ESSID = many BSSIDs across bands, so single-BSSID deauth is whack-a-mole.

This plugin scans all bands for every AP sharing the target ESSID, then channel-hops and broadcasts deauth frames against each one, so clients have nowhere to roam to.

### How to use it

1. **Install the plugin** (see distro table below). It is enabled by default; ensure airgeddon's `AIRGEDDON_PLUGINS_ENABLED` setting is `true`.
2. Copy both files next to each other in airgeddon's plugins folder:
   ```bash
   cp plugins/multiband-deauth/multiband_deauth.sh plugins/multiband-deauth/multiband_deauth.py /usr/share/airgeddon/plugins/
   # or, for user plugins:
   cp plugins/multiband-deauth/multiband_deauth.sh plugins/multiband-deauth/multiband_deauth.py ~/.airgeddon/plugins/
   ```
3. Install `python3-scapy` (the only dependency).
4. Run `sudo airgeddon`, select your target network (any WPA/WPA2/WPA3 AP), then menu `11` → *WPA3 attacks menu* → *Multi-band WPA deauth (all bands)*.
5. The plugin scans for all APs sharing your target's ESSID across all bands, then deauths on each channel in turn until you stop it.

### Requirements per distro

Requires **airgeddon 12.01+** and **python3-scapy**:

| Distro | Install python3-scapy | Plugin directory |
|---|---|---|
| **Gentoo / Pentoo** | `emerge dev-python/scapy` | `/usr/share/airgeddon/plugins/` |
| **Kali** | `apt install python3-scapy` | `/usr/share/airgeddon/plugins/` (packaged airgeddon) or `<clone>/plugins/` |
| **Parrot** | `apt install python3-scapy` | `/usr/share/airgeddon/plugins/` or `<clone>/plugins/` |
| **Debian / Ubuntu** | `apt install python3-scapy` | `<airgeddon-clone>/plugins/` |
| **Arch / BlackArch** | `pacman -S python-scapy` | `<airgeddon-clone>/plugins/` |

### Important caveats

- **PMF (802.11w) blocks deauth.** WPA3-SAE and 6 GHz networks require Protected Management Frames, so unencrypted deauth frames are dropped by those clients. Deauth works on WPA/WPA2 networks without PMF. Against WPA3/6 GHz targets, pair this plugin with the *WPA3-SAE Formal Attacks* plugin instead (it hits the SAE state machine, which PMF does not protect).
- **Clients may still reconnect.** Deauth causes temporary disconnection; determined clients reconnect automatically. This is a disruption/herding tool, not a permanent removal.
- **Legal:** test only on networks you own or are authorized to test.

### Verified

- shellcheck clean; `bash -n` clean
- Live scan test: discovered the same ESSID on two BSSIDs across 2.4 GHz (ch 6) and 5 GHz (ch 36)
- Live frame-injection test: deauth bursts sent on each target channel, AP received the SAE commits

### License

Original work by skinnypuppy, **GPL-3.0**, matching airgeddon.


GPL-3.0, matching airgeddon.
