"""Запуск Mini-SIEM из командной строки."""

import argparse
import json
import logging
from collections import Counter
from ipaddress import ip_network
from math import isfinite
from pathlib import Path

from correlation import correlate, identify_peers
from enrichment import lookup
from notifications import notify
from reporting import build_report, incident_card, save_charts, save_report
from risk_response import respond, score_alert
from rules import (cve_references, detect_cve_mentions, detect_brute_force, detect_dns_anomaly,
                   detect_port_scan, detect_processes, detect_server_alerts)
from sources import load_source


ROOT = Path(__file__).resolve().parent


def arguments(argv=None):
    cli = argparse.ArgumentParser(description="Mini-SIEM • анализ локальных журналов")
    cli.add_argument("--config", type=Path, default=ROOT / "config.json", help="файл настроек")
    cli.add_argument("--logs", type=Path, help="каталог входных журналов")
    cli.add_argument("--output", type=Path, help="каталог отчёта, графиков и журнала")
    cli.add_argument("--cvss", type=float, help="минимальная оценка от 0 до 10")
    cli.add_argument("--send-telegram", action="store_true", help="отправить уведомления в Telegram")
    return cli.parse_args(argv)


def validate(config):
    """Проверяем численные пределы до первого сетевого запроса."""
    def number(x, low=0, high=1000000):
        if type(x) not in (int, float) or not isfinite(x) or not low <= x <= high:
            raise ValueError

    for name in ("data", "output", "suricata", "windows", "sysmon"):
        if not isinstance(config["paths"][name], str) or not config["paths"][name].strip():
            raise ValueError
    for subnet in config["excluded_networks"]:
        ip_network(subnet)
    for service in ("virustotal", "abuseipdb", "vulners"):
        options = config["api"][service]
        if not isinstance(options["api_key"], str):
            raise ValueError
        number(options["timeout_seconds"], 0.1, 120)
        number(options["max_requests_per_run"], 0)
        if type(options["max_requests_per_run"]) is not int:
            raise ValueError
    number(config["api"]["abuseipdb"]["max_age_days"], 1, 365)
    for rule, field in (("R-01", "min_failures"), ("R-02", "min_distinct_ports"),
                        ("R-03", "max_normal_requests")):
        number(config["rules"][rule][field], 1)
        number(config["rules"][rule]["window_seconds"], 1)
    number(config["rules"]["R-05"]["min_cvss"], 0, 10)
    for pattern in config["rules"]["R-04"]["patterns"]:
        if not pattern["image"].strip() or not pattern["argument"].strip():
            raise ValueError
    for name in ("C-02", "C-03", "C-04", "C-05"):
        number(config["correlation"][name]["window_seconds"])
    number(config["correlation"]["C-05"]["connection_seconds"])
    service = config["correlation"]["C-03"]
    number(service["connection_seconds"])
    for images in service["service_images"].values():
        if not isinstance(images, list) or not all(isinstance(s, str) and s.strip() for s in images):
            raise ValueError
    dns = config["correlation"]["C-06"]
    number(dns["window_seconds"], 1)
    number(dns["min_requests"], 3)
    number(dns["jitter_seconds"])
    number(dns["min_vt"], 1)
    number(dns["min_abuse"], 1, 100)
    risk = config["risk"]
    for field in ("cvss_factor", "cvss_cap", "correlation_bonus",
                  "medium_from", "high_from", "critical_from"):
        number(risk[field], 0, 100)
    for rule in ("R-01", "R-02", "R-03", "R-04", "R-06"):
        number(risk["base"][rule], 0, 100)
    if not risk["medium_from"] < risk["high_from"] < risk["critical_from"]:
        raise ValueError
    for field in ("intensity", "virustotal", "abuseipdb"):
        for threshold, score in risk[field]:
            number(threshold)
            number(score, 0, 100)
    number(config["telegram"]["timeout_seconds"], 0.1, 120)
    limit = config["telegram"].setdefault("max_messages_per_run", 10)
    if type(limit) is not int or not 0 <= limit <= 100:
        raise ValueError
    if type(config["telegram"]["enabled"]) is not bool:
        raise ValueError
    if config["logging"]["level"] not in ("INFO", "WARNING", "DEBUG", "ERROR", "CRITICAL"):
        raise ValueError
    name = config["logging"]["filename"]
    if Path(name).name != name or not name.endswith(".log"):
        raise ValueError


def load_config(args):
    """Относительные пути в JSON считаются от каталога проекта, параметры CLI — от cwd."""
    path = args.config
    if not path.exists() and path == ROOT / "config.json":
        path = ROOT / "config.example.json"
    config = json.loads(path.read_text(encoding="utf-8-sig"))
    if args.cvss is not None:
        config["rules"]["R-05"]["min_cvss"] = args.cvss
    validate(config)
    paths = config["paths"]
    paths["data"] = args.logs or ROOT / paths["data"]
    paths["output"] = args.output or ROOT / paths["output"]
    return config


def run(config, send_telegram=False):
    """Единственный цикл анализа. Один кеш запросов на сервис за запуск."""
    paths, rules = config["paths"], config["rules"]
    output = paths["output"]
    output.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=config["logging"]["level"], format="%(asctime)s %(levelname)s %(message)s",
        handlers=[logging.FileHandler(output / config["logging"]["filename"], encoding="utf-8")],
        force=True,
    )
    logging.info("Начало анализа")
    events, errors, sources = [], [], {}
    lab = paths["data"].resolve() == (ROOT / "data").resolve()
    for name in ("suricata", "windows", "sysmon"):
        rows, info, problems = load_source(name, paths["data"] / paths[name])
        if lab:
            info["origin"] = "synthetic"
        sources[name] = info
        events.extend(rows)
        errors.extend(problems)
        logging.info("%s — %d событий, %s", name, len(rows), info["status"])

    def enrich(service, values):
        results, sent = lookup(service, values, config)
        counts = Counter(item["status"] for item in results.values())
        sources[service] = {"requests": sent, "statuses": dict(counts)}
        logging.info("%s — запросов %d, статусы %s", service, sent, dict(counts))
        for status, count in counts.items():
            if status not in ("available", "skipped", "no_data"):
                errors.append(f"{service} — {status} ({count})")
        return results

    references = cve_references(events)
    bulletins = enrich("vulners", [ref["cve"] for ref in references])
    detections = detect_brute_force(events, rules["R-01"])
    detections.extend(detect_port_scan(events, rules["R-02"]))
    detections.extend(detect_dns_anomaly(events, rules["R-03"]))
    detections.extend(detect_processes(events, rules["R-04"]))
    detections.extend(detect_cve_mentions(events, references, bulletins, rules["R-05"]["min_cvss"]))
    detections.extend(detect_server_alerts(events))

    identify_peers(detections, events, config)
    ips = [d["external_ip"] for d in detections if d["external_ip"]]
    vt = enrich("virustotal", ips)
    abuse = enrich("abuseipdb", ips)
    for d in detections:
        ip = d["external_ip"]
        status = "skipped" if d["src_ip"] else "not_applicable"
        missing = {"status": status}
        d["virustotal"] = vt.get(ip, dict(missing, malicious=None))
        d["abuseipdb"] = abuse.get(ip, dict(missing, abuseConfidenceScore=None))

    alerts = correlate(detections, config["correlation"], events)
    by_id = {d["detection_id"]: d for d in detections}
    records = {e["event_id"]: e for e in events}
    cards = []
    for alert in alerts:
        score_alert(alert, by_id, config["risk"])
        respond(alert)
        cards.append(incident_card(alert, by_id, records))
    errors.extend(notify(alerts, cards, config["telegram"], send_telegram))

    for error in errors:
        logging.warning("%s", error)

    report = build_report(sources, events, detections, cards, errors)
    saved = save_report(report, output)
    save_charts(report, output)
    levels = report["summary"]["risk_levels"]
    total = format(len(events), ",").replace(",", " ")
    print(f"Событий — {total} · Инцидентов — {len(alerts)}")
    print(f"Критических — {levels['critical']} · Высоких — {levels['high']} · "
          f"Средних — {levels['medium']} · Низких — {levels['low']}")
    print(f"Имитаций блокировки — {report['summary']['simulated_blocks']}")
    if send_telegram:
        counts = Counter(c["response"]["telegram"] for c in cards)
        logging.info("Telegram — %s", dict(counts))
        print(f"Telegram — отправлено {counts['sent']} из {len(cards) - counts['not_required']}")
    for error in errors[:3]:
        print("Предупреждение —", error)
    if len(errors) > 3:
        print(f"Ещё предупреждений — {len(errors) - 3}. Подробности в report.json")
    try:
        directory = saved.parent.relative_to(Path.cwd())
    except ValueError:
        directory = saved.parent
    print(f"Отчёт и графики сохранены в папке {directory.as_posix().rstrip('/')}/")
    logging.info("Завершено. Обнаружений %d, оповещений %d", len(detections), len(alerts))
    return report


def main():
    args = arguments()
    try:
        config = load_config(args)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
        print("Ошибка настроек. Сверьте JSON с config.example.json и проверьте пороги.")
        return 2
    try:
        run(config, args.send_telegram)
    except OSError:
        print("Не удалось записать результаты. Проверьте каталог --output и права доступа.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
