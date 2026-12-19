"""Три проверки правил анализа без сети и API-ключей."""

import unittest
from datetime import datetime, timedelta, timezone

from rules import detect_brute_force, detect_dns_anomaly, detect_port_scan


def events(source, kind, count):
    start = datetime(2026, 12, 14, tzinfo=timezone.utc)
    return [
        {"event_id": f"{source}-{i}", "source": source, "event_type": kind,
         "timestamp": (start + timedelta(seconds=i)).isoformat(),
         "src_ip": "192.0.2.10", "asset_id": "10.0.0.20", "details": {}}
        for i in range(count)
    ]


class AnalysisTests(unittest.TestCase):
    def test_brute_force(self):
        """R-01. Ошибки входа на разных хостах считаются отдельно."""
        rows = events("windows", "failed_logon", 10)
        settings = {"min_failures": 10, "window_seconds": 300}
        self.assertFalse(detect_brute_force(rows[:9], settings))
        self.assertEqual(len(detect_brute_force(rows, settings)), 1)
        rows[-1]["asset_id"] = "10.0.0.30"
        self.assertFalse(detect_brute_force(rows, settings))

    def test_port_scan(self):
        """R-02. Повторный порт не увеличивает число уникальных портов."""
        rows = events("suricata", "flow", 10)
        settings = {"min_distinct_ports": 10, "window_seconds": 300}
        for i, row in enumerate(rows):
            row["dst_ip"] = row["asset_id"]
            row["dst_port"] = 8000 + i
        result, = detect_port_scan(rows, settings)
        self.assertEqual(result["metric_value"], 10)
        rows[-1]["dst_port"] = rows[0]["dst_port"]
        self.assertFalse(detect_port_scan(rows, settings))

    def test_dns_anomaly(self):
        """R-03. Срабатывание на 51-м запросе, ответы в подсчёт не входят."""
        rows = events("suricata", "dns", 52)
        settings = {"max_normal_requests": 50, "window_seconds": 60}
        for row in rows:
            row["details"]["dns"] = {"type": "request"}
        rows[0]["details"]["dns"]["type"] = "answer"
        self.assertFalse(detect_dns_anomaly(rows[:51], settings))
        result, = detect_dns_anomaly(rows, settings)
        self.assertEqual(result["metric_value"], 51)
        self.assertNotIn(rows[0]["event_id"], result["event_ids"])
