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
```

Inside airgeddon the plugin runs the whole flow for you:

1. **scan** — no target selected? It launches WPSplinter analyze to list
   Broadcom WPS-enabled routers, then you pick the target with airgeddon's
   normal target exploration.
2. **profile** — if a `static-verified` profile for the target's firmware
   build already exists (in `WPWPSPLINTER_NG_DIR/profiles/`) you pick it from
   a menu and **no firmware is needed**. Otherwise the plugin prompts you for
   the path to the router's exact firmware image (download from the vendor;
   never searched from your drive automatically) and runs `profiler.py` on it.
3. **emulation gate** — `emu_harness.py` executes the exploit chain against
   the real firmware code in Unicorn. Pass → proceed. Fail → refuse to attack
   (wrong layout would crash or silently fail). `unicorn` missing → warning,
   non-destructive `check` mode only.
4. **attack** — mode prompt (`check` default / `rce`), launched in a tmux
   window against the selected target.

Env vars: `WPWPSPLINTER_TOOL` (WPSplinter.py), `WPWPSPLINTER_NG_DIR`
(profiler/harness), `WPWPSPLINTER_PROFILE` (force a specific profile),
`WPWPSPLINTER_MODE`.

### Where an attack can fail, and what to do

| Failure point | Symptom | Fix |
|---|---|---|
| WPS disabled / PBC-only / registrar locked on the target | no EAP-WSC session; analyze shows nothing usable | enable WPS (PIN) on your lab AP; wait out any PIN lockout; nothing to fix in the code — no surface |
| wrong firmware build for the profile | `check` gets no valid response, or oracle crashes the AP | confirm the exact build (web UI status page); profile that build instead |
| emulation gate fails (`layout-mismatch`) | different SDK generation | manual RE session per generation (see D-Link notes in wpsplinter-ng README) |
| profiler refuses (`status: layout-mismatch` / `unverified`) | static derivation impossible (runtime buffer, moved globals) | extend profiler; or live `--mode oracle` on your own device |
| `check` passes but `rce` gets no shell | payload/shellcode issue on-device (emu stubbed libc, real one differs) | adjust shellcode (syscalls/ABI), re-verify in harness |
| `unicorn` not installed | gate skipped, check only | install it (distro package or venv) to unlock full verification |

### Runtime unknowns the emulator could not see — and their real odds

The emulation gate runs the real reassembly code but stubs its surroundings.
Before you burn an evening debugging "what went wrong", know what is and is
not likely to bite:

| Unknown | Real-device risk | Failure mode | Cost if it hits |
|---|---|---|---|
| FRAG_ACK callback was stubbed | **low** — the live tool (original WPSplinter protocol handling) already paces the real exchange: frag1 → wait AP's FRAG_ACK → frag2. The stub only affected *verification*, not the attack | frag2 never sent (AP ACK handled differently than assumed) | clean: no response, no crash. One retry |
| concurrent WPS session (another client mid-handshake) | **near zero on a lab AP** — the session struct is a global singleton, so sessions can't overlap anyway; the risk is the session being *busy* | interleaved/inconsistent state, check behaves oddly | clean. Air the target alone, retry once |
| real daemon scheduling/timers vs. emulation | **low** — reassembly+memcpy completes in microseconds, no timeout race at that timescale; the pre-set `declared_len` is set by real code paths that run identically on-device | none observed in the code paths we mapped | — |

**Pre-flight checklist (prevents 90% of wasted time):**
1. Target runs the **exact firmware build** of the profile (web UI status page / label) — this, not the mechanics, is the #1 failure source
2. WPS is **enabled with PIN method** on the target and **not locked** (failed PIN attempts lock the registrar for a window)
3. Target is aired **alone** — no other WPS clients mid-session
4. `--mode check` first, always — it is non-destructive and proves the bounds-check bypass live; only then `rce`
5. A failed check = clean silence (state machine, not a crash). If it fails twice with a verified profile, the problem is almost certainly precondition #1/#2, not the exploit — do not start rewriting payloads before re-checking those

The mechanical unknowns above are single-attempt, clean-failure items. The
genuinely dangerous unknowns (wrong struct layout, payload fields the
firmware re-reads) are already gated: the emulator refuses and the profiler
refuses before you ever transmit.
