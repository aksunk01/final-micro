"""Interface discovery and packet sources.

Least privilege: raw-socket capture needs CAP_NET_RAW, so only a tiny helper
process (`python -m nids.capture`, started through `capture.privilege_command`)
opens the socket. It writes one JSON line of packet *metadata* per frame to a
pipe; the dashboard and everything else stay unprivileged.
"""

from __future__ import annotations

import argparse
import json
import logging
import queue
import select
import shlex
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path

import psutil

from nids.analyzer import parse_packet
from nids.models import PacketMeta

log = logging.getLogger(__name__)

SOL_PACKET = 263
PACKET_STATISTICS = 6
PROJECT_ROOT = Path(__file__).resolve().parent.parent


# ---- interface discovery ----------------------------------------------------
def interface_kind(name: str) -> str:
    sys_path = Path("/sys/class/net") / name
    if name == "lo":
        return "loopback"
    if (sys_path / "wireless").exists() or (sys_path / "phy80211").exists():
        return "wifi"
    if (sys_path / "device").exists():
        return "ethernet"
    return "virtual"


def list_interfaces() -> list[dict]:
    import socket

    addrs, stats = psutil.net_if_addrs(), psutil.net_if_stats()
    result = []
    for name in sorted(addrs):
        info = {"name": name, "kind": interface_kind(name), "up": bool(stats.get(name) and stats[name].isup),
                "mac": None, "ipv4": [], "ipv6": []}
        for addr in addrs[name]:
            if addr.family == socket.AF_INET:
                info["ipv4"].append(addr.address)
            elif addr.family == socket.AF_INET6:
                info["ipv6"].append(addr.address.split("%")[0])
            elif addr.family == psutil.AF_LINK:
                info["mac"] = addr.address
        result.append(info)
    return result


def choose_interface(requested: str = "auto") -> str:
    """Return the requested interface, or for "auto" the best physical Ethernet/Wi-Fi interface."""
    interfaces = list_interfaces()
    names = {i["name"] for i in interfaces}
    if requested != "auto":
        if requested not in names:
            raise ValueError(f"interface {requested!r} not found; available: {', '.join(sorted(names))}")
        return requested
    for kind in ("ethernet", "wifi"):
        for info in interfaces:
            if info["kind"] == kind and info["up"] and info["ipv4"]:
                return info["name"]
    for info in interfaces:
        if info["kind"] != "loopback" and info["up"]:
            return info["name"]
    raise ValueError("no usable network interface found; pass --interface explicitly")


# ---- privileged helper (runs as its own process) ----------------------------
def _read_kernel_stats(sock) -> tuple[int, int]:
    """PACKET_STATISTICS returns counts since the previous read (the kernel resets them)."""
    raw = sock.ins.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8)
    return struct.unpack("II", raw)


def helper_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NIDS capture helper: writes packet metadata as JSON lines")
    parser.add_argument("--interface", required=True)
    parser.add_argument("--filter", default="")
    args = parser.parse_args(argv)

    from scapy.all import conf  # scapy.all loads the Linux arch layer that provides L2listen

    conf.verb = 0
    try:
        sock = conf.L2listen(iface=args.interface, filter=args.filter or None)
    except PermissionError:
        print("capture helper: permission denied opening raw socket (needs root or CAP_NET_RAW)", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"capture helper: cannot open {args.interface}: {exc}", file=sys.stderr)
        return 2

    out = sys.stdout
    kernel_packets = kernel_drops = malformed = 0
    last_stats = time.monotonic()
    try:
        while True:
            ready, _, _ = select.select([sock], [], [], 0)
            if not ready:  # socket drained: push buffered lines now, then block (no busy wait)
                out.flush()
                ready, _, _ = select.select([sock], [], [], 1.0)
            if ready:
                pkt = sock.recv()
                meta = parse_packet(pkt) if pkt is not None else None
                if meta is None:
                    malformed += pkt is not None
                else:
                    out.write(json.dumps(meta.to_dict(), separators=(",", ":")) + "\n")
            if time.monotonic() - last_stats >= 2.0:
                last_stats = time.monotonic()
                try:
                    packets, drops = _read_kernel_stats(sock)
                    kernel_packets += packets
                    kernel_drops += drops
                except OSError:
                    pass
                out.write(json.dumps({"_stats": {"kernel_packets": kernel_packets, "kernel_drops": kernel_drops,
                                                 "malformed": malformed}}) + "\n")
                out.flush()
    except (BrokenPipeError, KeyboardInterrupt):
        return 0
    finally:
        sock.close()


# ---- packet sources used by the main application ----------------------------
class LiveCapture:
    """Starts the privileged helper and moves its metadata into the processor queue."""

    mode = "live"

    def __init__(self, config: dict, interface: str, processor, stats, system_monitor=None):
        self.interface = interface
        self.bpf_filter = config["capture"]["bpf_filter"]
        self.privilege_command = shlex.split(config["capture"]["privilege_command"])
        self.processor = processor
        self.stats = stats
        self.system_monitor = system_monitor
        self.status = "starting"
        self.error: str | None = None
        self._proc: subprocess.Popen | None = None
        self._stderr_tail: deque = deque(maxlen=5)
        self._stopping = False

    def start(self) -> None:
        command = [*self.privilege_command, sys.executable, "-m", "nids.capture",
                   "--interface", self.interface, "--filter", self.bpf_filter]
        log.info("starting capture helper on %s: %s", self.interface, " ".join(command))
        self._proc = subprocess.Popen(command, cwd=PROJECT_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      text=True, bufsize=1)
        if self.system_monitor:
            self.system_monitor.helper_pid = self._proc.pid
        threading.Thread(target=self._read_stderr, name="capture-stderr", daemon=True).start()
        threading.Thread(target=self._read_stdout, name="capture-reader", daemon=True).start()

    def _read_stderr(self) -> None:
        for line in self._proc.stderr:
            line = line.rstrip()
            if line:
                self._stderr_tail.append(line)
                log.warning("capture helper: %s", line)

    def _read_stdout(self) -> None:
        malformed_seen = 0
        for line in self._proc.stdout:
            self.status = "running"
            try:
                data = json.loads(line)
                if "_stats" in data:
                    s = data["_stats"]
                    self.stats.record_kernel_stats(int(s["kernel_packets"]), int(s["kernel_drops"]))
                    for _ in range(int(s["malformed"]) - malformed_seen):
                        self.stats.record_malformed()
                    malformed_seen = int(s["malformed"])
                    continue
                self.processor.submit(PacketMeta.from_dict(data))
            except (ValueError, KeyError, TypeError):
                self.stats.record_malformed()
        code = self._proc.wait()
        if not self._stopping:
            self.status = "capture_error"
            # Report the reason without paths or command lines.
            self.error = self._stderr_tail[-1] if self._stderr_tail else f"capture helper exited with code {code}"
            log.error("capture helper stopped unexpectedly (exit %s)", code)

    def stop(self) -> None:
        self._stopping = True
        self.status = "stopped"
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()  # sudo forwards SIGTERM to the helper
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()


class PcapReplay:
    """Feeds a PCAP file through the normal pipeline without any privileges."""

    mode = "pcap"

    def __init__(self, path: str | Path, processor, stats):
        self.path = Path(path)
        self.interface = f"pcap:{self.path.name}"
        self.processor = processor
        self.stats = stats
        self.status = "starting"
        self.error: str | None = None
        self._stop = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._run, name="pcap-replay", daemon=True).start()

    def _run(self) -> None:
        from scapy.utils import PcapReader

        self.status = "running"
        try:
            with PcapReader(str(self.path)) as reader:
                for pkt in reader:
                    if self._stop.is_set():
                        return
                    meta = parse_packet(pkt)
                    if meta is None:
                        self.stats.record_malformed()
                        continue
                    while not self._stop.is_set():  # replay is lossless: wait for queue space
                        try:
                            self.processor.queue.put(meta, timeout=0.5)
                            break
                        except queue.Full:
                            pass
            self.status = "replay_complete"
            log.info("PCAP replay complete: %s", self.path.name)
        except Exception as exc:
            self.status = "capture_error"
            self.error = f"cannot read PCAP: {exc}"
            log.error(self.error)

    def stop(self) -> None:
        self._stop.set()
        if self.status == "running":
            self.status = "stopped"


if __name__ == "__main__":
    sys.exit(helper_main())
