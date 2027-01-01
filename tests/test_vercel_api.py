import unittest
import re
from pathlib import Path
from unittest.mock import patch

import pandas as pd
from fastapi import HTTPException

from api import main


class VercelAPITests(unittest.TestCase):
    def test_vercel_project_declares_api_runtime_dependencies(self):
        project_file = Path(__file__).resolve().parents[1] / "pyproject.toml"
        project_config = project_file.read_text(encoding="utf-8")
        project_section = re.search(
            r"(?ms)^\[project\]\s*(.*?)(?=^\[|\Z)",
            project_config,
        )

        self.assertIsNotNone(project_section)
        self.assertTrue(
            all(
                f'"{dependency}"' in project_section.group(1)
                for dependency in ("fastapi", "pandas")
            )
        )

    def setUp(self):
        self.flows = pd.DataFrame(
            {
                "src_ip": ["192.0.2.1", "192.0.2.2", "192.0.2.1"],
                "dst_ip": ["198.51.100.1", "198.51.100.2", "198.51.100.3"],
                "proto": ["TCP", "UDP", "TCP"],
                "src_port": [1000, 2000, 3000],
                "dst_port": [80, 53, 443],
                "sbytes": [100, 200, 400],
                "dbytes": [50, 300, 700],
                "prediction_label": ["Normal", "Attack", "Normal"],
                "attack_probability": [0.1, 0.9, 0.2],
            }
        )

    def test_packet_endpoint_filters_and_paginates_results(self):
        with patch.object(main, "load_classified_data", return_value=self.flows):
            result = main.get_packets(
                limit=1,
                offset=0,
                query="192.0.2.1",
                protocol="TCP",
                status="Normal",
            )

        self.assertEqual(result["total"], 2)
        self.assertEqual(result["limit"], 1)
        self.assertEqual(result["offset"], 0)
        self.assertEqual(len(result["items"]), 1)
        self.assertEqual(result["items"][0]["src_ip"], "192.0.2.1")
        self.assertEqual(result["items"][0]["packet_size"], 150)

    def test_analytics_aggregates_cover_the_entire_flow_dataset(self):
        with patch.object(main, "load_classified_data", return_value=self.flows):
            with patch.object(main, "load_anomaly_data", return_value=pd.DataFrame()):
                with patch.object(
                    main,
                    "get_isolation_anomalies",
                    return_value=pd.DataFrame(),
                ):
                    result = main.get_analytics()

        self.assertEqual(result["totalFlows"], 3)
        self.assertEqual(result["protocolData"], [
            {"name": "TCP", "value": 2},
            {"name": "UDP", "value": 1},
        ])
        self.assertEqual(result["packetSizeData"], [
            {"name": "0-256", "value": 1},
            {"name": "257-512", "value": 1},
            {"name": "513-1024", "value": 0},
            {"name": "1025+", "value": 1},
        ])

    def test_vercel_capture_endpoints_report_unavailable_without_starting_capture(self):
        with patch.object(main, "VERCEL_DEPLOYMENT", True):
            status = main.capture_status()
            interfaces = main.capture_interfaces()

            self.assertFalse(status["available"])
            self.assertFalse(status["running"])
            self.assertEqual(status["packets"], [])
            self.assertFalse(interfaces["available"])

            with self.assertRaises(HTTPException) as error:
                main.start_capture(main.CaptureStartRequest(interface="test"))

        self.assertEqual(error.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()
