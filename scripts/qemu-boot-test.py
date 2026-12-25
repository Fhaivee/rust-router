#!/usr/bin/env python3
import os, pty, select, subprocess, sys, time

IMG = os.environ.get("RUST_ROUTER_IMAGES", os.path.expanduser("~/rust-router-build/buildroot-2026.02.3/output/images"))
LOG = open(os.environ.get("RUST_ROUTER_BOOT_LOG", "/tmp/rust-router-boot-test.log"), "wb")

class VM:
    def __init__(self, name, args):
        self.name = name
        self.master, slave = pty.openpty()
        self.proc = subprocess.Popen(args, stdin=slave, stdout=slave,
                                     stderr=subprocess.STDOUT, close_fds=True)
        os.close(slave)
        self.buf = b""
    def pump(self, timeout):
        end = time.time() + timeout
        while time.time() < end:
            r, _, _ = select.select([self.master], [], [], 0.5)
            if r:
                try:
                    data = os.read(self.master, 65536)
                except OSError:
                    break
                if not data:
                    break
                self.buf += data
                LOG.write(b"\n[" + self.name.encode() + b"] " + data); LOG.flush()
    def wait_for(self, needle, timeout=120):
        end = time.time() + timeout
        while time.time() < end:
            if needle.encode() in self.buf:
                return True
            self.pump(2)
        print(f"TIMEOUT waiting for {needle!r} on {self.name}")
        return False
    def send(self, line):
        os.write(self.master, (line + "\n").encode())
    def run(self, cmd, timeout=30):
        mark = len(self.buf)
        self.send(cmd + "; echo DONE_$?")
        end = time.time() + timeout
        while time.time() < end:
            self.pump(2)
            if b"DONE_" in self.buf[mark:]:
                break
        out = self.buf[mark:].decode(errors="replace")
        print(f"--- {self.name}: {cmd}\n{out}")
        return out
    def kill(self):
        self.proc.terminate()
        try: self.proc.wait(timeout=5)
        except Exception: self.proc.kill()

base = ["qemu-system-aarch64", "-M", "virt", "-cpu", "cortex-a53",
        "-m", "512", "-smp", "2", "-nographic",
        "-kernel", f"{IMG}/Image"]
router = VM("router", base + [
    "-append", "rootwait root=/dev/vda console=ttyAMA0",
    # NOTE: QEMU virtio-mmio enumerates devices in reverse order, so the
    # LAN device is listed first to land on eth1, WAN second -> eth0.
    "-netdev", "socket,id=lan,listen=127.0.0.1:12345",
    "-device", "virtio-net-device,netdev=lan,mac=52:54:00:12:34:02",
    "-netdev", "user,id=wan,hostfwd=tcp:127.0.0.1:18080-:8080",
    "-device", "virtio-net-device,netdev=wan,mac=52:54:00:12:34:01",
    "-drive", f"file={IMG}/rootfs.ext4,if=none,format=raw,id=hd0",
    "-device", "virtio-blk-device,drive=hd0"])
ok = router.wait_for("login:", 180)
print("router login prompt:", ok)
router.send("root")
router.wait_for("#", 30)
for cmd in ["ip link", "ip -br addr", "ip route", "nft list ruleset",
            "netstat -lun", "ps | grep routerd",
            "nslookup doubleclick.net 127.0.0.1",
            "nslookup google.com 127.0.0.1",
            "wget -qO- http://127.0.0.1:8080/api/stats",
            "cat /proc/sys/net/ipv4/ip_forward"]:
    router.run(cmd, 30)

# Client VM: same image, init=/bin/sh so its own routerd/S40 don't race;
# its only NIC is on the router's LAN socket segment.
client = VM("client", base + [
    "-append", "rootwait root=/dev/vda console=ttyAMA0 init=/bin/sh",
    "-netdev", "socket,id=lan,connect=127.0.0.1:12345",
    "-device", "virtio-net-device,netdev=lan,mac=52:54:00:aa:bb:cc",
    "-drive", f"file=" + os.environ.get("RUST_ROUTER_CLIENT_ROOTFS", "/tmp/rootfs-client.ext4") + ",if=none,format=raw,id=hd0",
    "-device", "virtio-blk-device,drive=hd0"])
client.wait_for("#", 180)
for cmd in ["mount -t proc proc /proc; mount -t sysfs sys /sys; mount -o remount,rw /",
            "ip link set eth0 up",
            "udhcpc -i eth0 -n -q -t 5",
            "ip -br addr", "ip route", "cat /etc/resolv.conf",
            "nslookup doubleclick.net 192.168.50.1",
            "nslookup google.com 192.168.50.1",
            "wget -qO- http://192.168.50.1:8080/api/stats",
            "wget -qO- http://example.com/ | head -3"]:
    client.run(cmd, 90)
router.run("wget -qO- http://127.0.0.1:8080/api/stats", 20)
client.kill(); router.kill()
print("BOOT TEST SCRIPT DONE")
