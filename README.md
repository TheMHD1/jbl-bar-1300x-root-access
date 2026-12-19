# JBL Bar 1300X Root Access

A self-contained, cross-platform root-access toolkit for the **JBL Bar 1300X**
(tested firmware `25.52.31.80.00`, release `20251224`).

> **Authorized testing only.** Use this only on devices you own or have
> explicit permission to test. Firmware and app reverse engineering remain
> subject to the original authors' rights.

## Features

- Pure Python 3, standard library only — no OpenSSL CLI or third-party packages.
- Runs on Linux, macOS, and Windows.
- Pure-Python DES-ECB/PKCS7 implementation (see `THIRD_PARTY_NOTICES.md`).
- Automatic speaker discovery via mDNS (`_airplay._tcp` / `_raop._tcp`), with
  optional local IPv4 `/24` scan fallback.
- Re-arms the AP2 reboot timer after `setSysSetting`, and follows the speaker
  to a new DHCP address after reboot using mDNS and serial/MAC matching.
- Restores the original license/timezone state and verifies the device UUID.
- Optional reboot-persistent, token-gated root listener with verification.
- Includes full firmware research notes and a reproduction guide.

## Files

| File | Purpose |
|---|---|
| `jbl1300x_root.py` | Main access tool |
| `jbl1300x_shell.py` | Interactive/one-shot client for the root listener |
| `jbl_rootd_generic.c` | Source for the embedded ARM listener |
| `ACCESS-GUIDE.md` | Usage, cross-platform setup, reproduction, troubleshooting |
| `FIRMWARE-NOTES.md` | Firmware architecture and protocol research notes |
| `example-run.log` | Sample run with device-specific fields replaced by placeholders |
| `THIRD_PARTY_NOTICES.md` | Third-party licenses and credits |

## Requirements

- **Target:** JBL Bar 1300X on firmware `25.52.31.80.00` (other versions may
  differ; `--strict` enforces the tested model/firmware).
- **Host:** Windows, macOS, or Linux with Python 3.8+.
- **Privileges:** Administrator/root, because the speaker fetches the bootstrap
  from TCP port 80 on the host machine.
- **Network:** The speaker must be able to reach the host's IPv4 address on
  TCP 80, and the host must reach the speaker on TCP 443.
- **Port 80:** Must be free on Windows/macOS. On Linux as root, the tool
  automatically sets up a temporary source-specific `iptables` redirect if
  port 80 is already in use.
- **DHCP:** A DHCP reservation is convenient but not required; the tool
  rediscovers the speaker if its IPv4 address changes across the reboot.

## Quick start

```bash
git clone https://github.com/TheMHD1/jbl-bar-1300x-root-access.git
cd jbl-bar-1300x-root-access
```

Run elevated (root/sudo on Linux/macOS, Administrator on Windows):

```bash
# Automatic discovery via mDNS:
sudo python3 jbl1300x_root.py --strict --verify-reboot

# Or target the speaker explicitly:
sudo python3 jbl1300x_root.py --target <SPEAKER_IP> --strict --verify-reboot
```

Windows (elevated PowerShell/CMD):

```powershell
py -3 jbl1300x_root.py --strict --verify-reboot
py -3 jbl1300x_root.py --target <SPEAKER_IP> --strict --verify-reboot
```

Discovery only:

```bash
python3 jbl1300x_root.py --discover
python3 jbl1300x_root.py --discover --scan
```

At the end of a successful run, the tool prints the persistent listener port
and a fresh random token. Connect with:

```bash
python3 jbl1300x_shell.py --target <SPEAKER_IP> --port <PORT> --token <TOKEN>
python3 jbl1300x_shell.py --target <SPEAKER_IP> --port <PORT> --token <TOKEN> -c 'id; uname -a'
```

Every fresh run generates a new token unless `--persist-token` is supplied.

## Linux / macOS / Windows notes

- **Linux:** Bind port 80 directly, or let the tool install a temporary
  target-specific `iptables` redirect when port 80 is busy (must run as root).
- **macOS:** Run with `sudo`; port 80 must be free. Allow incoming connections
  if the firewall prompts.
- **Windows:** Run from an elevated shell; free port 80 and allow inbound
  TCP 80 for Python in Windows Defender Firewall.
- Pass `--target <SPEAKER_IP>` explicitly if multicast/mDNS is blocked or
  multiple JBL devices are present.

See [`ACCESS-GUIDE.md`](ACCESS-GUIDE.md) for detailed platform instructions,
reproduction steps, troubleshooting, cleanup, and the underlying API flow.
See [`FIRMWARE-NOTES.md`](FIRMWARE-NOTES.md) for firmware research and
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for licenses and credits.

## Legal / safety

This project is provided for authorized security research and device-owner
testing only. Do not use it on devices you do not own or lack permission to
test. No warranty is provided; use at your own risk.
