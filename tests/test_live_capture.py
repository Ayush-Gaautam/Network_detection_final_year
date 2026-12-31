import unittest
from unittest.mock import patch

from scapy.all import IP, Raw, TCP, UDP

from capture.live_capture import LiveCapture, summarize_packet


class LiveCaptureTests(unittest.TestCase):
    def test_summarize_packet_extracts_tcp_metadata_without_payload(self):
        packet = (
            IP(src="192.0.2.10", dst="198.51.100.20")
            / TCP(sport=43210, dport=443)
            / Raw(load=b"payload must not be retained")
        )

        summary = summarize_packet(packet)

        self.assertEqual(summary["src_ip"], "192.0.2.10")
        self.assertEqual(summary["dst_ip"], "198.51.100.20")
        self.assertEqual(summary["protocol"], "TCP")
        self.assertEqual(summary["src_port"], 43210)
        self.assertEqual(summary["dst_port"], 443)
        self.assertEqual(summary["packet_size"], len(packet))
        self.assertNotIn("payload", summary)

    def test_capture_status_counts_packets_and_protocols(self):
        capture = LiveCapture()
        packet = IP(src="192.0.2.10", dst="198.51.100.20") / UDP(
            sport=53000,
            dport=53,
        )

        capture._handle_packet(packet)
        status = capture.status()

        self.assertEqual(status["packets_seen"], 1)
        self.assertEqual(status["bytes_seen"], len(packet))
        self.assertEqual(status["protocols"], [{"name": "UDP", "value": 1}])
        self.assertNotIn("_epoch", status["packets"][0])

    def test_capture_session_starts_stops_and_tracks_recent_rate(self):
        class FakeSniffer:
            running = False

            def __init__(self, **kwargs):
                self.callback = kwargs["prn"]
                self.socket = kwargs["opened_socket"]

            def start(self):
                self.running = True

            def stop(self, join=True):
                self.running = False

        class FakeSocket:
            closed = False

            def close(self):
                self.closed = True

        capture = LiveCapture()
        capture_socket = FakeSocket()
        interfaces = [
            {"id": "test-interface", "name": "Test adapter", "default": True}
        ]

        with patch("capture.live_capture.get_capture_interfaces", return_value=interfaces):
            with patch("scapy.all.AsyncSniffer", FakeSniffer):
                with patch("scapy.all.conf.L2listen", return_value=capture_socket):
                    started = capture.start("test-interface")
                    capture._handle_packet(
                        IP(src="192.0.2.10", dst="198.51.100.20")
                        / UDP(sport=1, dport=2)
                    )
                    status = capture.status()
                    stopped = capture.stop()

        self.assertTrue(started["running"])
        self.assertEqual(
            sum(point["packets"] for point in status["traffic"]),
            1,
        )
        self.assertFalse(stopped["running"])
        self.assertTrue(capture_socket.closed)


if __name__ == "__main__":
    unittest.main()
