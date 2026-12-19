# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.3.x` (`main`, Sandbox Policy v2) | Yes |
| `<= 0.2.x` | Upgrade to `0.3.0+` (Policy v2 closes `AF_UNIX`/D-Bus & `$HOME` denylist escapes) |

## Reporting a Vulnerability

Please report sandbox escapes, Landlock or `seccomp-bpf` bypasses, `fanotify`/`CN_PROC` race conditions, or Pickle/ZIP parser evasion issues privately via [GitHub Private Vulnerability Reporting](https://github.com/Hephaestus-Zero/hshield/security/advisories/new) before public disclosure.

Include kernel version (`uname -r`), Landlock ABI version, minimal reproduction steps, and expected vs. observed containment behavior. Initial triage target is 72 hours.
