# Roadmap

## M1 — QEMU proof of boot (current)
- [x] routerd: DNS filter/forwarder + status UI, std-only Rust
- [x] routerd: DHCPv4 server (pool 192.168.50.100-200, 12h leases,
      gateway/DNS options point at routerd; no dnsmasq needed)
- [x] Buildroot QEMU image with routerd in rootfs overlay
      (aarch64 virt instead of x86_64 — build host is ARM;
      Buildroot 2026.02.3, see docs/BUILD-LOG-2026-12-25.md)
- [x] Two-NIC QEMU test: WAN (user net) + LAN (socket), NAT works
- [x] Client VM gets a DHCP lease + DNS answers, blocked domains return 0.0.0.0
- [ ] x86_64 defconfig variant (unproven; nothing arch-specific known)

## M2 — Real router services
- [ ] Firewall manager: nftables rules generated from a Rust config
- [ ] Blocklist auto-update (OISD/AdGuard lists, same as Oracle AdGuard)
- [ ] DoH upstream instead of plain UDP forwarding
- [ ] Config file + web UI to edit it, auth on the UI

## M3 — Hardware
- [ ] Pick target: x86 mini PC (easiest drivers) vs Pi vs OpenWrt router
- [ ] hostapd Wi-Fi AP mode, WPA3
- [ ] A/B rootfs updates with rollback (the security story)

## Open decisions
- Target hardware (blocks M3, not M1/M2)
- Init: busybox init (current) vs writing a tiny Rust init as PID 1
- Config format: TOML via crate vs hand-rolled parser to stay std-only
