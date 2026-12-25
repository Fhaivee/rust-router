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

## Milestone 1 (done 2026-12-25, aarch64 QEMU)

Boots in QEMU (aarch64 virt; build host is ARM, see build log) with
two NICs (WAN + LAN), NAT between them, routerd handing out LAN
leases via DHCP (gateway + DNS = itself, 192.168.50.1), answering
DNS with blocklist filtering, and a status page. Proven end-to-end
with a second client VM: lease obtained, blocked domain returns
0.0.0.0, allowed domains resolve, LAN traffic NATs to the internet.
No Wi-Fi yet — that comes with real hardware.

Full details, evidence, caveats and review questions:
[docs/BUILD-LOG-2026-12-25.md](docs/BUILD-LOG-2026-12-25.md)

## Build the QEMU image

Needs an aarch64 Linux host (or adapt the defconfig), Buildroot
2026.02.3 LTS, and host tools (flex, bison, unzip, bc, libssl-dev,
qemu-system-arm for the boot test):

```sh
mkdir -p ~/rust-router-build && cd ~/rust-router-build
curl -LO https://buildroot.org/downloads/buildroot-2026.02.3.tar.xz
tar xf buildroot-2026.02.3.tar.xz
# place this repo at ~/rust-router-build/rust-router
cd buildroot-2026.02.3
make BR2_EXTERNAL=$HOME/rust-router-build/rust-router/buildroot-external \
     rust_router_qemu_aarch64_defconfig
make -j4
# artifacts: output/images/Image, output/images/rootfs.ext4
```

Boot test (router VM + client VM, serial-console driven):

```sh
cp output/images/rootfs.ext2 /tmp/rootfs-client.ext4
RUST_ROUTER_IMAGES=$PWD/output/images \
RUST_ROUTER_CLIENT_ROOTFS=/tmp/rootfs-client.ext4 \
python3 ~/rust-router-build/rust-router/scripts/qemu-boot-test.py
```

Note: QEMU virtio-mmio enumerates NICs in reverse order — in the
boot-test script the LAN device is listed first so it lands on eth1
and WAN on eth0, matching the overlay init scripts.

## Safety rule

This is a learning project. It does not become the home's main router
until it has survived weeks of testing and has an update story,
because whoever builds the firmware is the security team for it.
