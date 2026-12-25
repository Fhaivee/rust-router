# rust-router

A custom router distro: Buildroot Linux underneath, Rust userspace on top.
Started 2026-12-25. Not for the DIR-612 (8MB RAM / 2MB flash — physically
impossible); target is QEMU first, then real hardware (x86 mini PC,
Raspberry Pi, or an OpenWrt-class router).

## Architecture

```
+--------------------------------------------------+
| routerd (Rust, this repo)                        |
|  - DNS filter/forwarder (UDP 53)                 |
|  - DHCPv4 server (UDP 67, pool .100-.200)        |
|  - status web UI (TCP 8080)                      |
|  - later: firewall manager, config UI            |
+--------------------------------------------------+
| Buildroot userland (busybox, nftables, iproute2, |
| dropbear, hostapd later)                         |
+--------------------------------------------------+
| Linux kernel (C, upstream) + vendor Wi-Fi driver |
+--------------------------------------------------+
| bootloader (vendor)                              |
+--------------------------------------------------+
```

The kernel and Wi-Fi drivers stay C/upstream — that layer is not
replaceable in practice. Everything that makes the router *ours*
(userspace services, config, UI) is Rust.

## Layout

- `routerd/` — the Rust daemon (std-only, zero external crates for now)
- `buildroot-external/` — Buildroot external tree: package definition,
  board overlay (init scripts, network bring-up, NAT rules)
- `docs/ROADMAP.md` — milestones and open decisions

## Milestone 1 (current)

Boot a QEMU x86_64 image with two NICs (WAN + LAN), NAT between them,
routerd handing out LAN leases via DHCP (gateway + DNS = itself,
192.168.50.1), answering DNS with blocklist filtering, and a status
page. No Wi-Fi yet — that comes with real hardware.

## Safety rule

This is a learning project. It does not become the home's main router
until it has survived weeks of testing and has an update story,
because whoever builds the firmware is the security team for it.
