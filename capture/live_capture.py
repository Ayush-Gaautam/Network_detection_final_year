from collections import Counter, deque
from datetime import datetime
import ipaddress
import sys
import threading
import time


MAX_RECENT_PACKETS = 1000
MAX_TRAFFIC_SECONDS = 60


class CaptureError(RuntimeError):
    pass


def get_capture_interfaces():
    try:
        from scapy.all import conf, get_if_list
    except ImportError as error:
        raise CaptureError(
            "Scapy is required for packet capture. Install the project requirements."
        ) from error

    devices = get_if_list()
    interfaces = []

    if sys.platform == "win32":
        try:
            from scapy.arch.windows import get_windows_if_list
        except ImportError as error:
            raise CaptureError(
                "Scapy could not enumerate Windows network interfaces."
            ) from error

        for item in get_windows_if_list():
            name = item.get("name", "")
            if not name or name.startswith("Local Area Connection*"):
                continue

            guid = item.get("guid", "").strip("{}")
            device = next(
                (
                    candidate
                    for candidate in devices
                    if guid and guid.lower() in candidate.lower()
                ),
                None,
            )

            if not device:
                continue

            addresses = []
            for address in item.get("ips", []):
                try:
                    addresses.append(ipaddress.ip_address(address))
                except ValueError:
                    continue

            is_loopback = "loopback" in name.lower()
            if not is_loopback and not any(
                not address.is_link_local and not address.is_loopback
                for address in addresses
            ):
                continue

            interfaces.append(
                {
                    "id": name,
                    "name": name,
                    "description": item.get("description", name),
                    "preferred": (
                        not is_loopback
                        and "virtual" not in item.get("description", "").lower()
                        and any(
                            not address.is_link_local and not address.is_loopback
                            for address in addresses
                        )
                    ),
                }
            )

        loopback_device = next(
            (device for device in devices if device.lower().endswith("npf_loopback")),
            None,
        )
        if loopback_device and not any(
            item["id"] == loopback_device for item in interfaces
        ):
            interfaces.append(
                {
                    "id": "Loopback Pseudo-Interface 1",
                    "name": "Loopback",
                    "description": "This computer only",
                    "preferred": False,
                }
            )
    else:
        for device in devices:
            interface = conf.ifaces.dev_from_name(device)
            name = getattr(interface, "name", device)
            description = getattr(interface, "description", name)
            interfaces.append(
                {
                    "id": device,
                    "name": name,
                    "description": description,
                    "preferred": interface == conf.iface,
                }
            )

    preferred_interface = next(
        (item for item in interfaces if item["preferred"]),
        None,
    )
    if preferred_interface:
        for item in interfaces:
            item["default"] = item is preferred_interface
            del item["preferred"]
    else:
        for item in interfaces:
            item["default"] = False
            del item["preferred"]

    return interfaces


def summarize_packet(packet):
    from scapy.all import ICMP, IP, IPv6, TCP, UDP

    source = ""
    destination = ""
    protocol = "OTHER"
    source_port = 0
    destination_port = 0

    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst
    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst

    if TCP in packet:
        protocol = "TCP"
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)
    elif UDP in packet:
        protocol = "UDP"
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)
    elif ICMP in packet:
        protocol = "ICMP"
    elif IP in packet:
        protocol = "IPv4"
    elif IPv6 in packet:
        protocol = "IPv6"

    captured_at = float(getattr(packet, "time", time.time()))

    return {
        "timestamp": datetime.fromtimestamp(captured_at).astimezone().isoformat(
            timespec="seconds"
        ),
        "src_ip": source,
        "dst_ip": destination,
        "protocol": protocol,
        "src_port": source_port,
        "dst_port": destination_port,
        "packet_size": len(packet),
        "status": "Captured",
        "score": 0,
        "_epoch": captured_at,
    }


class LiveCapture:
    def __init__(self):
        self._lock = threading.RLock()
        self._sniffer = None
        self._socket = None
        self._interface = None
        self._interface_name = None
        self._started_at = None
        self._packets_seen = 0
        self._bytes_seen = 0
        self._packets = deque(maxlen=MAX_RECENT_PACKETS)
        self._traffic = deque(maxlen=MAX_TRAFFIC_SECONDS)

    def start(self, interface_id):
        interfaces = get_capture_interfaces()
        interface = next(
            (item for item in interfaces if item["id"] == interface_id),
            None,
        )
        if interface is None:
            raise ValueError("Select an available network interface.")

        from scapy.all import AsyncSniffer, conf
        from scapy.error import Scapy_Exception

        with self._lock:
            if self._sniffer is not None and self._sniffer.running:
                raise ValueError("Packet capture is already running.")

            try:
                capture_socket = conf.L2listen(iface=interface_id)
            except (OSError, Scapy_Exception, ValueError) as error:
                raise CaptureError(
                    "Could not open this interface for capture. Check that Npcap is "
                    "installed and run the API terminal as Administrator."
                ) from error

            self._interface = interface_id
            self._interface_name = interface["name"]
            self._started_at = datetime.now().astimezone().isoformat(
                timespec="seconds"
            )
            self._packets_seen = 0
            self._bytes_seen = 0
            self._packets.clear()
            now = int(time.time())
            self._traffic.clear()
            for second in range(now - MAX_TRAFFIC_SECONDS + 1, now + 1):
                self._traffic.append(self._new_traffic_bucket(second))

            sniffer = AsyncSniffer(
                opened_socket=capture_socket,
                prn=self._handle_packet,
                store=False,
            )
            self._socket = capture_socket
            self._sniffer = sniffer
            try:
                sniffer.start()
            except (OSError, Scapy_Exception) as error:
                capture_socket.close()
                self._sniffer = None
                self._socket = None
                self._interface = None
                self._interface_name = None
                self._started_at = None
                self._packets_seen = 0
                self._bytes_seen = 0
                self._packets.clear()
                self._traffic.clear()
                raise CaptureError(
                    "Could not start capture. Check that Npcap is installed and run "
                    "the API terminal as Administrator."
                ) from error

        return self.status()

    def stop(self):
        with self._lock:
            sniffer = self._sniffer
            capture_socket = self._socket

        if sniffer is not None and sniffer.running:
            from scapy.error import Scapy_Exception

            try:
                sniffer.stop(join=True)
            except (OSError, RuntimeError, Scapy_Exception) as error:
                raise CaptureError("Could not stop packet capture.") from error

        if capture_socket is not None:
            try:
                capture_socket.close()
            except OSError as error:
                raise CaptureError("Could not close the packet capture socket.") from error

        with self._lock:
            self._sniffer = None
            self._socket = None

        return self.status()

    def status(self):
        with self._lock:
            running = self._sniffer is not None and self._sniffer.running
            current_second = int(time.time())
            if self._traffic:
                self._advance_traffic(current_second)

            packets = list(reversed(self._packets))[:100]
            protocols = Counter(packet["protocol"] for packet in self._packets)
            sources = Counter(
                packet["src_ip"] for packet in self._packets if packet["src_ip"]
            )
            traffic = [
                {
                    "time": bucket["time"],
                    "packets": bucket["packets"],
                    "bytes": bucket["bytes"],
                }
                for bucket in self._traffic
            ]

            return {
                "running": running,
                "interface": self._interface_name,
                "started_at": self._started_at,
                "packets_seen": self._packets_seen,
                "bytes_seen": self._bytes_seen,
                "packets_per_second": (
                    self._traffic[-1]["packets"] if self._traffic else 0
                ),
                "bytes_per_second": (
                    self._traffic[-1]["bytes"] if self._traffic else 0
                ),
                "traffic": traffic,
                "protocols": [
                    {"name": name, "value": count}
                    for name, count in protocols.most_common()
                ],
                "top_sources": [
                    {"name": name, "value": count}
                    for name, count in sources.most_common(8)
                ],
                "packets": packets,
            }

    def _handle_packet(self, packet):
        summary = summarize_packet(packet)
        epoch = summary.pop("_epoch")
        size = summary["packet_size"]
        second = int(epoch)

        with self._lock:
            self._packets_seen += 1
            self._bytes_seen += size
            self._packets.append(summary)
            if self._traffic:
                self._advance_traffic(second)
                bucket = next(
                    (
                        item
                        for item in reversed(self._traffic)
                        if item["epoch"] == second
                    ),
                    None,
                )
                if bucket:
                    bucket["packets"] += 1
                    bucket["bytes"] += size

    def _advance_traffic(self, current_second):
        last_second = self._traffic[-1]["epoch"]
        if current_second <= last_second:
            return

        first_second = max(
            last_second + 1,
            current_second - MAX_TRAFFIC_SECONDS + 1,
        )
        for second in range(first_second, current_second + 1):
            self._traffic.append(self._new_traffic_bucket(second))

    @staticmethod
    def _new_traffic_bucket(second):
        return {
            "epoch": second,
            "time": datetime.fromtimestamp(second).strftime("%H:%M:%S"),
            "packets": 0,
            "bytes": 0,
        }


capture_manager = LiveCapture()
