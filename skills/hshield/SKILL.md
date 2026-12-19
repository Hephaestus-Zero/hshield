---
name: hshield
description: Zero-overhead Linux Landlock LSM filesystem and TCP network sandbox plus AST supply-chain auditor for AI coding agents. Use before running untrusted scripts, third-party repositories, build hooks, or autonomous agent commands.
---

# `hshield` — Zero-Overhead Kernel Containment & Supply-Chain Auditor

Protect local secrets (`~/.ssh`, `~/.aws`, browser profiles, dotfiles) and catch repository traps before running untrusted code or AI coding tools on Linux (`Landlock ABI v1–v6` + `seccomp-bpf`).

## Core Commands

1. **Default offline sandbox (strict `$HOME` allowlist, private `TMPDIR`, no `AF_UNIX`, no TCP/UDP, scrubbed env/FDs)**:
   ```bash
   hshield sandbox --allow-read ./data --allow-write ./out -- python3 setup.py
   ```
2. **Coding-agent sandbox preset (`RW` current directory + strict `$HOME` allowlist + outbound HTTPS `TCP 443`)**:
   ```bash
   hshield agent --keep-env -- claude
   hshield sandbox --agent --allow-write ./workspace -- pytest -q
   ```
3. **Custom TCP port allowlists (`Landlock ABI v4+`) or unrestricted network (`--net`)**:
   ```bash
   hshield sandbox --allow-tcp-connect 443,8443 -- npm test
   hshield sandbox --allow-tcp-bind 8080 -- python3 -m http.server 8080
   hshield sandbox --net -- curl -fsSI https://example.com
   ```
4. **Pre-open repository supply-chain & prompt-trap audit**:
   ```bash
   hshield audit /path/to/cloned-repo --json
   ```
5. **Zero-import Pickle VM (Protocols 0–5) & PyTorch ZIP RCE scanner**:
   ```bash
   hshield-supply-scan --json model.pt dataset.pkl archive.zip
   ```

## Installation

- **Homebrew (Linuxbrew):** `brew install Hephaestus-Zero/tap/hshield`
- **Quick Binary / Source Script (`x86_64`):** `curl -fsSL https://raw.githubusercontent.com/Hephaestus-Zero/hshield/main/install.sh | sh`
- **Build from Source:** `make && make test && sudo make install`
