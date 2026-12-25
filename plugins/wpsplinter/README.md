# WPSplinter plugin — self-contained kit

| File | Role |
|---|---|
| `wpsplinter.sh` | the airgeddon plugin (menu entry, dependency validation, launcher) |
| `profiler.py` | firmware → profile: extracts every exploit address from the router's firmware image |
| `emu_harness.py` | verifies the exploit chain against the real firmware code in Unicorn emulation |
| `profiles/DGN2200v4-V1.0.0.126_1.0.126.chk.json` | ready-made, emu-verified profile (Netgear DGN2200v4) |
| `requirements.txt` | python deps: `capstone`, `unicorn`, `scapy` |

**Canonical home of the tooling:** [skinnypuppy/wpsplinter-ng](https://github.com/skinnypuppy/wpsplinter-ng)
(WIP status, findings log, per-firmware notes). The copies here are a
convenience snapshot so this directory is self-contained; `wpsplinter.py`
itself (the live exploit tool) is separate — see
[skinnypuppy/WPSplinter](https://github.com/skinnypuppy/WPSplinter) (branch
`ng-profiles`) / upstream ricardojoserf/WPSplinter.

Quick start (details in the main README and the wpsplinter-ng README):

```bash
# deps: distro packages first (Gentoo/Pentoo: emerge; Debian/Kali: apt).
# Only if your distro does NOT package them - modern distros are PEP 668
# externally-managed, so plain pip will refuse. Use uv/pipx:
uv venv .venv && uv pip install -r requirements.txt && source .venv/bin/activate
# (or: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt;
#  jefferson is a CLI tool, so `uv tool install jefferson` / `pipx install jefferson`)

# profile a router's firmware, verify in emulation, then attack your own lab AP
python3 profiler.py /path/to/router-firmware.chk -o profiles/myfw.json
python3 emu_harness.py profiles/myfw.json
sudo python3 ../WPSplinter/WPSplinter.py -i wlan1mon -b <BSSID> \
     -p profiles/myfw.json --mode check
```

The plugin reads two env vars — `WPWPSPLINTER_TOOL` (path to WPSplinter.py)
and `WPWPSPLINTER_PROFILE` (profile JSON) — and defaults `WPWPSPLINTER_MODE`
to non-destructive `check`.
