"""Правила обнаружения Mini-SIEM."""

import re
from datetime import datetime, timedelta
from pathlib import PureWindowsPath

import pandas as pd


def detect_port_scan(events, settings):
    """R-02. Обнаружение сканирования портов."""

    limit = settings["min_distinct_ports"]
    window = timedelta(seconds=settings["window_seconds"])

    groups = {}
    detections = []

    for event in events:
        if event["source"] != "suricata" or event["event_type"] != "flow":
            continue

        src = event["src_ip"]
        target = event["asset_id"] or event["dst_ip"]
        port = event["dst_port"]

        if not src or not target or type(port) is not int or not 1 <= port <= 65535:
            continue

        # Время записи flow может отличаться от начала соединения.
        flow = event["details"].get("flow")
        start = flow.get("start") if isinstance(flow, dict) else None

        time = datetime.fromisoformat(start or event["timestamp"])

        # Группируем события по источнику и целевому активу.
        groups.setdefault((src, target), []).append((time, event))

    for (src, target), rows in groups.items():
        rows.sort(key=lambda row: row[0])

        left = 0
        ports = {}
        current = None

        for right, (time, event) in enumerate(rows):
            port = event["dst_port"]
            ports[port] = ports.get(port, 0) + 1

            # Исключаем записи, вышедшие за границы окна.
            while time - rows[left][0] > window:
                old_port = rows[left][1]["dst_port"]
                ports[old_port] -= 1

                if ports[old_port] == 0:
                    del ports[old_port]

                left += 1

            if left == right:
                current = None
            if len(ports) < limit:
                current = None
                continue

            # Формируем обнаружение при достижении порога.
            if current is None:
                current = {
                    "detection_id": f"R-02-{len(detections) + 1:06d}",
                    "rule_id": "R-02",
                    "rule_name": "Port Scanning",
                    "source": "suricata",
                    "asset_id": event["asset_id"],
                    "src_ip": src,
                    "first_seen": rows[left][0].isoformat(timespec="microseconds"),
                    "event_ids": [
                        e["event_id"] for _, e in rows[left:right]
                    ],
                    "metric_value": 0,
                    "threshold": limit,
                    "details": {
                        "dst_ip": event["dst_ip"],
                        "window_seconds": settings["window_seconds"],
                    },
                }

                detections.append(current)

            # Обновляем существующее обнаружение.
            current["event_ids"].append(event["event_id"])
            current["last_seen"] = time.isoformat(timespec="microseconds")
            current["event_count"] = len(current["event_ids"])

            if len(ports) > current["metric_value"]:
                current["metric_value"] = len(ports)
                current["details"]["peak_ports"] = sorted(ports)

    return detections


def detect_dns_anomaly(events, settings):
    """R-03. Аномальная частота DNS-запросов."""

    limit = settings["max_normal_requests"]
    window = pd.Timedelta(seconds=settings["window_seconds"])

    requests = []

    # Отбираем только DNS-запросы Suricata.
    for event in events:
        if event["source"] != "suricata" or event["event_type"] != "dns":
            continue

        dns = event["details"].get("dns")

        if isinstance(dns, dict) and dns.get("type") in ("query", "request") and event["src_ip"]:
            requests.append(event)

    return count_events(requests, limit, window, "R-03", "DNS Anomaly")


def detect_brute_force(events, settings):
    """R-01. 	Серия неудачных попыток входа."""
    rows = [e for e in events if e["source"] == "windows" and e["event_type"] == "failed_logon"
            and e["src_ip"] and e["asset_id"]]
    return count_events(rows, settings["min_failures"],
                        pd.Timedelta(seconds=settings["window_seconds"]), "R-01", "Brute Force")


def count_events(requests, limit, window, rule, name):
    """Общий подсчёт для R-01 (>=) и R-03 (>). Обе границы окна включены."""
    if not requests:
        return []

    df = pd.DataFrame(requests)
    df["time"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df = df.dropna(subset=["time"])
    df = df.sort_values("time", kind="stable")

    detections = []

    for _, group in df.groupby(["src_ip", "asset_id"], dropna=False):
        ip = group.iloc[0]["src_ip"]

        counts = group.rolling(
            window,
            on="time",
            closed="both"
        )["event_id"].count()

        current = None

        for i, count in enumerate(counts):
            if count == 1:
                current = None
            if count < limit or (rule == "R-03" and count == limit):
                current = None
                continue

            if current is None:
                first = i + 1 - int(count)

                current = {
                    "detection_id": f"{rule}-{len(detections) + 1:06d}",
                    "rule_id": rule,
                    "rule_name": name,
                    "source": group.iloc[i]["source"],
                    "asset_id": group.iloc[i]["asset_id"],
                    "src_ip": ip,
                    "first_seen": group.iloc[first]["timestamp"],
                    "event_ids": group["event_id"].iloc[first:i].tolist(),
                    "metric_value": 0,
                    "threshold": limit,
                    "details": {
                        "window_seconds": int(window.total_seconds())
                    },
                }

                detections.append(current)

            current["event_ids"].append(group.iloc[i]["event_id"])
            current["last_seen"] = group.iloc[i]["timestamp"]
            current["event_count"] = len(current["event_ids"])
            current["metric_value"] = max(current["metric_value"], int(count))

    return detections



def single(event, rule, name, details, metric=1, threshold=1):
    """Одиночное срабатывание с обратной ссылкой на запись источника."""
    return {
        "detection_id": f"{rule}-{event['event_id']}",
        "rule_id": rule, "rule_name": name, "source": event["source"],
        "asset_id": event["asset_id"], "src_ip": event["src_ip"],
        "first_seen": event["timestamp"], "last_seen": event["timestamp"],
        "event_count": 1, "metric_value": metric, "threshold": threshold,
        "event_ids": [event["event_id"]], "details": details,
    }


def detect_server_alerts(events):
    """R-06. Ответ сервера с высоким приоритетом IDS."""
    found = []
    for event in events:
        if event["source"] != "suricata" or event["event_type"] != "alert":
            continue
        row = event["details"]
        alert = row.get("alert")
        if (row.get("direction") != "to_client" or row.get("proto") != "TCP"
                or not isinstance(alert, dict) or type(alert.get("severity")) is not int
                or alert["severity"] != 1 or type(alert.get("signature_id")) is not int
                or not event["src_ip"] or not event["dst_ip"]):
            continue
        src_port, dst_port = event["dst_port"], row.get("src_port")
        if not all(type(p) is int and 1 <= p <= 65535 for p in (src_port, dst_port)):
            continue
        details = {"signature_id": alert["signature_id"], "signature": alert.get("signature"),
                   "severity": 1, "flow_id": row.get("flow_id"), "packet_direction": "to_client",
                   "src_port": src_port, "dst_port": dst_port, "proto": "TCP"}
        item = single(event, "R-06", "High priority IDS response", details)
        # В исходной записи сохранено направление пакета, в обнаружении — соединения.
        item.update(src_ip=event["dst_ip"], dst_ip=event["src_ip"])
        found.append(item)
    return found


def detect_processes(events, settings):
    """R-04. Подозрительный запуск команды."""
    found = []
    for e in events:
        if e["source"] != "sysmon" or e["event_type"] != "process_create":
            continue
        row = e["details"]
        image = PureWindowsPath(row["Image"]).name.lower()
        args = row["CommandLine"].lower().replace('"', '').split()
        for pattern in settings["patterns"]:
            arg = pattern["argument"].lower()
            if image == pattern["image"].lower() and arg in args:
                # Полная командная строка может содержать секреты.
                found.append(single(e, "R-04", "Suspicious Process", {
                    "image": image, "argument": arg, "process_guid": row.get("ProcessGuid"),
                    "parent": PureWindowsPath(str(row.get("ParentImage", ""))).name,
                }))
                break
    return found


def cve_references(events):
    """Читаем только явные ссылки из alert.metadata.cve. CVE не определяет состояние узла."""
    references = []
    for e in events:
        if e["source"] != "suricata" or e["event_type"] != "alert":
            continue
        alert = e["details"].get("alert")
        if not isinstance(alert, dict) or not isinstance(alert.get("metadata"), dict):
            continue
        metadata = alert["metadata"]
        values = metadata.get("cve", [])
        if isinstance(values, str):
            values = [values]
        if not isinstance(values, list):
            continue
        tags = metadata.get("tag")
        synthetic = True if isinstance(tags, list) and "synthetic" in tags else None
        seen = set()
        for value in values:
            if not isinstance(value, str):
                continue
            cve = value.strip().upper().replace("_", "-")
            if cve in seen or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve):
                continue
            seen.add(cve)
            references.append({
                "event_id": e["event_id"], "cve": cve, "source": "alert.metadata.cve",
                "signature_id": alert.get("signature_id"), "flow_id": e["details"].get("flow_id"),
                "synthetic": synthetic,
                "applicability": "unknown", "exploitation": "unconfirmed",
            })
    return references


def detect_cve_mentions(events, references, bulletins, minimum):
    """R-05. Обнаружение сигнатуры CVE с высоким CVSS."""
    qualifying = {}
    for ref in references:
        bulletin = bulletins.get(ref["cve"], {"status": "no_data"})
        ref["vulners"] = bulletin
        score = bulletin.get("cvss") if bulletin["status"] == "available" else None
        if type(score) not in (int, float) or not 0 <= score <= 10:
            ref["decision"] = "unscored"
        elif score < minimum:
            ref["decision"] = "below_threshold"
        else:
            ref["decision"] = "threshold_met"
            qualifying.setdefault(ref["event_id"], []).append(ref)

    found = []
    for e in events:
        matches = qualifying.get(e["event_id"])
        if not matches:
            continue
        peak = max(matches, key=lambda ref: ref["vulners"]["cvss"])
        found.append(single(e, "R-05", "CVE in Suricata alert", {
            "cve": peak["cve"], "cves": [ref["cve"] for ref in matches],
            "signature_id": peak["signature_id"], "flow_id": peak["flow_id"],
            "reference_source": peak["source"], "synthetic": peak["synthetic"],
            "applicability": "unknown", "exploitation": "unconfirmed",
            "score_source": "vulners", "vulners": peak["vulners"],
        }, peak["vulners"]["cvss"], minimum))
    return found
