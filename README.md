# hshield — Linux Kernel Containment & Supply-Chain Security Engine

[![CI](https://github.com/Hephaestus-Zero/hshield/actions/workflows/ci.yml/badge.svg)](https://github.com/Hephaestus-Zero/hshield/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Hephaestus-Zero/hshield)](https://github.com/Hephaestus-Zero/hshield/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`hshield` is a zero-runtime-overhead C11 defensive security toolkit for Linux workstations, CI runners, and AI coding agents operating on untrusted repositories, build hooks, and serialized ML artifacts. It combines unprivileged Linux **Landlock LSM** (`ABI v1–v6`) filesystem, TCP port, and IPC isolation with **seccomp-bpf** syscall/socket confinement, a strict `$HOME` allowlist, private per-invocation `TMPDIR`, FD/environment scrubbing, coding-agent `.mcp.json` and Trojan-Source repository auditing, zero-import **Pickle VM (Protocols 0–5) / PyTorch ZIP** static RCE scanning, and optional `fanotify`/`CN_PROC` runtime execution containment.

![hshield Landlock sandbox animated terminal demo](assets/demo.svg)

## Quick Install

- **Homebrew (Linuxbrew):**
  ```bash
  brew install Hephaestus-Zero/tap/hshield
  ```
- **Agent Skill / Claude Code Plugin:**
  ```bash
  npx skills add Hephaestus-Zero/hshield
  # or in Claude Code:
  # /plugin marketplace add Hephaestus-Zero/hshield
  ```
- **Prebuilt Binary (`x86_64` Linux):**
  ```bash
  curl -fsSL https://raw.githubusercontent.com/Hephaestus-Zero/hshield/main/install.sh | sh
  ```

Or build locally with `gcc`, `libcrypto`, and `zlib`:

```bash
make
make test
sudo make install   # or: make install PREFIX="$HOME/.local"
```

## Coding-Agent & Sandbox Usage (`v0.3.0` — Policy v2)

`hshield sandbox` runs **secure-by-default** using a layered **Landlock LSM + seccomp-bpf** policy: strict `$HOME` allowlist (nothing under `$HOME` is exposed except read-only developer toolchains, safe project `cwd`, and explicit `--allow-read`/`--allow-write`), private `0700` `TMPDIR` auto-cleaned on exit (no shared `/tmp` or `/dev/shm`), `AF_UNIX` and `AF_INET`/`AF_INET6` (TCP & UDP) denied by default, `io_uring`/keyring syscalls denied, inherited FDs `>= 3` closed via `close_range()`, and secret/agent-socket environment variables scrubbed.

```bash
# 1. Default offline sandbox: strict $HOME allowlist, private TMPDIR, no AF_UNIX, no TCP/UDP
hshield sandbox --allow-write ./build -- python3 untrusted_setup.py

# 2. Agent preset: RW on cwd, strict $HOME allowlist, allow only outbound TCP 443 (pass --keep-env for API keys)
hshield agent --keep-env -- claude
hshield sandbox --agent --allow-write ./workspace -- pytest -q

# 3. Granular filesystem & TCP port allowlists (Landlock ABI v4+)
hshield sandbox --allow-read ./data --allow-write ./out --allow-tcp-connect 443,8443 -- npm test
hshield sandbox --allow-tcp-bind 8080 -- python3 -m http.server 8080
hshield sandbox --net -- curl -fsSI https://example.com

# 4. Audit a freshly cloned repo before opening it in an IDE or AI coding agent
hshield audit /path/to/cloned-repo --json

# 5. Statically inspect PyTorch checkpoints, Pickle files, or disguised archives without importing Python
hshield-supply-scan --json model_weights.pt dataset.pkl archive.zip
```

### Red-Team Hardening Changelog (`v0.3.0` Sandbox Policy v2)

Internal red-team testing against `v0.2.1` identified **11/15** reproducible escape/leak vectors under default Landlock confinement (most critically, Landlock does not mediate `connect()` on pathname UNIX domain sockets, allowing D-Bus -> `systemd-run` sandbox escape and `docker.sock` access; the `$HOME` denylist also left `~/.config/Claude`, `~/.mozilla`, and sibling project `.env` files readable, while UDP and `/tmp` remained open). Policy v2 reduces findings from **11/15 to 1/15**:

- **`seccomp-bpf` socket & syscall filter:** Denies `socket(AF_UNIX)` by default (closing D-Bus, `docker.sock`, `gpg-agent`, keyring, and PipeWire escapes while keeping unnamed `socketpair()` working; opt-in `--allow-unix`), denies `AF_INET`/`AF_INET6` (both TCP and UDP) unless `--net` or TCP port allowlists are passed, denies `io_uring_*` and kernel keyring (`keyctl`/`add_key`/`request_key`) syscalls, rejects non-native architectures and x32 ABI syscalls, and blocks exotic socket families (`AF_PACKET`, `AF_VSOCK`, `AF_ALG`).
- **Strict `$HOME` allowlist:** Replaces the v1 `$HOME` denylist. Only read-only OS dirs (`/usr`, `/bin`, `/lib*`, `/etc`, `/opt`, `/proc`, `/sys`, `/run/systemd/resolve` — never blanket `/run`), read-only developer toolchains under `$HOME`, safe project `cwd` (never `$HOME`, ancestors, or direct children of `$HOME`; disable via `--no-cwd`), and explicit `--allow-read`/`--allow-write` paths are exposed. Refuses protected paths with exit code `2`.
- **Private `TMPDIR` & minimal `/dev`:** Forks a confined child with a dedicated `/tmp/hshield-XXXXXX` directory removed on exit (with `SIGTERM`/`SIGHUP` forwarding). Shared `/tmp` and `/dev/shm` are hidden by default (opt-in `--allow-shm`).
- **FD & environment hygiene:** Closes inherited file descriptors `>= 3` via `close_range(3, ~0U)` (`--keep-fds` to opt out) and strips secret-looking (`*TOKEN*`, `*SECRET*`, `*API_KEY*`, `*PASSWORD*`, `*CREDENTIAL*`, `*COOKIE*`) and agent-socket (`DBUS_*`, `SSH_AUTH_SOCK`, `DOCKER_HOST`, `XAUTHORITY`) environment variables (`--keep-env` to opt out).
- **Documented trade-offs:** `memfd_create` execution (the remaining 1/15 red-team check) is intentionally left permitted for compatibility with JIT runtimes and dynamic toolchains. Python 3.14 `multiprocessing` (`forkserver`) requires `--allow-unix --allow-shm`.

## GitHub Actions Usage

Drop `hshield` directly into any repository CI workflow to catch `.mcp.json` / `.claude` hook traps, invisible Unicode Trojan-Source overrides, disguised ELFs, and Pickle RCE payloads on pull requests:

```yaml
- uses: Hephaestus-Zero/hshield@v0.3.0
  with:
    path: .
    scan-artifacts: 'true'
```

## How `hshield` Compares

| Capability | `hshield` (C11) | `landrun` (Go) | `bubblewrap` / `srt` | `picklescan` (Python) |
|---|---|---|---|---|
| **Landlock FS (`ABI v1–v5`) + Strict `$HOME` Allowlist** | Yes | Yes | Mount namespaces | No |
| **Landlock TCP Port Rules (`ABI v4+`)** | Yes (`--allow-tcp-*`, default offline) | Yes | Network ns / proxy | No |
| **`seccomp-bpf` (`AF_UNIX`, UDP, `io_uring`, `keyctl`)** | Yes (default-on) | No | Optional | No |
| **Landlock Signal & Abstract Socket Scope (`ABI v6`)** | Yes | Kernel-dependent | PID/net namespaces | No |
| **Private `TMPDIR`, `close_range` FD & Env Scrubbing** | Yes | No | Manual | No |
| **Unprivileged (No `CAP_SYS_ADMIN` / SUID / `CLONE_NEWUSER`)** | Yes | Yes | Often needs userns | N/A |
| **AI Agent Trap Audit (`.mcp.json`, hooks, Trojan Unicode)** | Yes (`hshield audit`) | No | No | No |
| **Zero-Import Pickle VM (P0–P5) & ZIP Header Scan** | Yes (`hshield-supply-scan`) | No | No | Python-based |
| **Optional Root `fanotify` + `CN_PROC` Quarantine** | Yes (`hshield --daemon`) | No | No | No |

## Threat Model & Components

| Component | Privilege | Primitives | Purpose |
|---|---|---|---|
| `hshield sandbox` / `hshield agent` | Unprivileged (`PR_SET_NO_NEW_PRIVS`) | Landlock LSM `ABI v1–v6` + `seccomp-bpf` + `close_range` + private `TMPDIR` | Isolates untrusted scripts and coding agents with a strict `$HOME` allowlist, blocked pathname `AF_UNIX` & default-off TCP/UDP, scrubbed env/FDs, and optional TCP port allowlists. |
| `hshield audit` | Unprivileged | Deterministic file & UTF-8 codepoint scanner | Flags rogue `.mcp.json`, `.claude` / `.codex` / `.gemini` workspace hooks, git/build hooks, symlink escapes, invisible `U+202A..U+202E` / `U+200B..U+200D` bidirectional overrides, and `/etc/ld.so.preload` hooks. |
| `hshield-supply-scan` | Unprivileged | Zero-extract `zlib` Central Directory parser + Pickle Proto 0–5 opcode VM scanner | Detects `GLOBAL` / `STACK_GLOBAL` + `REDUCE` / `NEWOBJ` code execution chains (`posix.system`, `subprocess`, `eval`, `exec`) inside `.pkl`, `.pt`, `.pth`, `.ckpt`, and disguised ELF binaries. |
| `hshield --daemon` | `CAP_SYS_ADMIN` (optional) | `fanotify` (`FAN_OPEN_PERM`), `NETLINK_CONNECTOR` (`CN_PROC`), `timerfd`, OpenSSL AES-256-GCM | Optional background daemon for canary traps, `memfd_create` / anonymous `RWX` detection, and encrypted forensic quarantine. |

## License

MIT License — Copyright (c) 2026 Onur Eşer (Hephaestus-Zero).
