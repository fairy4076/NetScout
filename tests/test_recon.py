import unittest
import csv
import tempfile
from pathlib import Path

from src.recon import (
    ReconError,
    parse_nmap_xml,
    validate_ports,
    validate_target,
    write_csv_report,
)


class TargetValidationTests(unittest.TestCase):
    def test_accepts_loopback(self):
        self.assertEqual(validate_target("127.0.0.1"), "127.0.0.1")

    def test_accepts_private_address(self):
        self.assertEqual(validate_target("192.168.1.10"), "192.168.1.10")

    def test_rejects_public_address(self):
        with self.assertRaises(ReconError):
            validate_target("8.8.8.8")

    def test_rejects_hostname(self):
        with self.assertRaises(ReconError):
            validate_target("example.com")
            
    def test_rejects_special_addresses(self):
        for target in ("0.0.0.0", "255.255.255.255", "192.0.2.1"):
            with self.assertRaises(ReconError):
                validate_target(target)


class PortValidationTests(unittest.TestCase):
    def test_accepts_range_and_list(self):
        self.assertEqual(validate_ports("22,80,443,8000-8005"), "22,80,443,8000-8005")

    def test_rejects_invalid_port(self):
        with self.assertRaises(ReconError):
            validate_ports("0")

    def test_rejects_too_many_ports(self):
        with self.assertRaises(ReconError):
            validate_ports("1-2000")


class XmlParsingTests(unittest.TestCase):
    def test_extracts_open_port_and_service(self):
        xml = '''<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="Python http.server" version="3"/></port><port protocol="tcp" portid="9"><state state="closed"/></port></ports></host></nmaprun>'''
        parsed = parse_nmap_xml(xml)
        self.assertEqual(parsed["hosts"][0]["open_ports"][0]["port"], 8080)
        self.assertEqual(parsed["hosts"][0]["open_ports"][0]["service"], "http")
        self.assertEqual(len(parsed["hosts"][0]["open_ports"]), 1)


class CsvReportTests(unittest.TestCase):

    def setUp(self):
        self.data = {
            "target": "127.0.0.1",
            "timestamp_utc": "2026-12-10T15:00:00+00:00",
            "hosts": [
                {
                    "open_ports": [
                        {
                            "port": 8000,
                            "protocol": "tcp",
                            "state": "open",
                            "service": "http",
                            "product": "SimpleHTTPServer",
                            "version": "0.6",
                        }
                    ]
                }
            ],
        }

    def test_exports_open_port_to_csv(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "report.csv"
            write_csv_report(self.data, path)

            with path.open(newline="", encoding="utf-8") as file:
                rows = list(csv.DictReader(file))

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["port"], "8000")
            self.assertEqual(rows[0]["service"], "http")

    def test_empty_scan_creates_csv_with_headers(self):
        self.data["hosts"][0]["open_ports"] = []

        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "empty.csv"
            write_csv_report(self.data, path)

            with path.open(newline="", encoding="utf-8") as file:
                reader = csv.DictReader(file)
                self.assertEqual(len(list(reader)), 0)
                self.assertIn("port", reader.fieldnames)

if __name__ == "__main__":
    unittest.main()


















