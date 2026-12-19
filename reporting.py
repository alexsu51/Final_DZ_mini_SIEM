"""Один JSON-отчёт с карточками инцидентов и два графика."""

import json
from collections import Counter
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

from notifications import event_sources, notification_summary, recommendation, source_refs


LEVELS = ("low", "medium", "high", "critical")


def incident_card(alert, by_id, records):
    """Карточка для отчёта и Telegram без исходных командных строк."""
    rows = sorted((records[key] for key in alert["event_ids"]), key=lambda e: e["timestamp"])
    host = alert["asset_id"]
    computer = next((e["details"]["Computer"] for e in rows
                     if e["source"] in ("windows", "sysmon") and e["asset_id"] == host
                     and e["details"].get("Computer")), None)
    try:
        address = str(ip_address(host))
    except ValueError:
        address = None
        computer = computer or host
    process = next((e for e in rows if e["event_type"] == "process_create"), None)
    card = {
        "incident_id": alert["incident_id"],
        "timestamp": alert["last_seen"],
        "hostname": computer, "host_ip": address,
        "src_ip": alert["src_ip"], "dst_ip": alert["dst_ip"],
        "description": "",
        "sources": event_sources(alert["sources"]),
        "rules": alert["rule_ids"], "correlations": alert["correlations"],
        "risk_score": alert["risk_score"], "risk_level": alert["risk_level"],
        "risk_components": alert["risk_components"],
        "virustotal_malicious": alert["virustotal"].get("malicious"),
        "abuseipdb_score": alert["abuseipdb"].get("abuseConfidenceScore"),
    }
    if process:
        card["process"] = PureWindowsPath(process["details"]["Image"]).name
    if alert["vulners"]:
        top = max(alert["vulners"], key=lambda x: x["cvss"])
        card.update(cve_reference=top["cve"], cvss=top["cvss"], exploitation="unconfirmed")
    card["description"] = notification_summary(alert, card, by_id)
    card["response"] = {"actions": alert["actions"]}
    if alert.get("block"):
        card["response"]["ip_block"] = alert["block"]
    card["recommendation"] = recommendation(alert)
    card["source_refs"] = source_refs(rows)
    card["event_ids"] = [e["event_id"] for e in rows]
    return {k: v for k, v in card.items() if v is not None}


def build_report(sources, events, detections, cards, errors):
    """Для графика IP каждое событие из обнаружений учитывается один раз."""
    ids = {key for d in detections for key in d["event_ids"]}
    counts = Counter(e["src_ip"] for e in events if e["event_id"] in ids and e["src_ip"])
    levels = Counter(c["risk_level"] for c in cards)
    return {
        "summary": {
            "analysis_utc": datetime.now(timezone.utc).isoformat(),
            "events": len(events), "detections": len(detections), "incidents": len(cards),
            "risk_levels": {k: levels[k] for k in LEVELS},
            "simulated_blocks": sum("ip_block" in c["response"] for c in cards),
            "top_ips": dict(counts.most_common(5)),
        },
        "incidents": sorted(cards, key=lambda c: -c["risk_score"]),
        "sources": sources,
        "errors": errors,
    }


def save_report(report, output):
    """Заменяет предыдущий отчёт только после успешной записи."""
    output.mkdir(parents=True, exist_ok=True)
    path = output / "report.json"
    temp = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", dir=output, delete=False) as file:
            temp = Path(file.name)
            json.dump(report, file, ensure_ascii=False, indent=2, allow_nan=False)
            file.write("\n")
        temp.replace(path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return path


def chart(title, subtitle):
    fig, ax = plt.subplots(figsize=(9, 5), dpi=150)
    fig.subplots_adjust(left=0.09, right=0.94, top=0.74, bottom=0.16)
    fig.text(0.06, 0.928, "MINI-SIEM", fontsize=10,
             weight="bold", color="#046B70")
    fig.text(0.06, 0.837, title, fontsize=19, weight="bold", color="#142D44")
    fig.text(0.06, 0.774, subtitle, fontsize=10, color="#536779")
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.tick_params(length=0, pad=9, labelcolor="#29445A", labelsize=10)
    ax.set_axisbelow(True)
    return fig, ax


def save_charts(report, output):
    summary = report["summary"]
    top = summary["top_ips"]
    fig, ax = chart("Топ-5 IP-адресов источника", "Уникальные события, вошедшие в обнаружения")
    if top:
        fig.subplots_adjust(left=0.24 if max(map(len, top)) <= 16 else 0.49)
        bars = ax.barh(list(top), list(top.values()), height=0.58, color="#087E83")
        ax.invert_yaxis()
        ax.set_xlim(0, max(top.values()) * 1.14)
        ax.xaxis.set_major_locator(MaxNLocator(integer=True, nbins=6))
        ax.grid(axis="x", color="#E2E9EC")
        ax.bar_label(bars, padding=6, color="#123B4B", weight="bold")
    else:
        ax.set_axis_off()
        ax.text(0.5, 0.5, "Нет событий с IP источника", ha="center", color="#536779")
    fig.savefig(output / "top_ips.png", bbox_inches="tight", pad_inches=0.3)
    plt.close(fig)

    fig, ax = chart("Распределение инцидентов по риску",
                    f"После корреляции • всего инцидентов — {summary['incidents']}")
    values = [summary["risk_levels"][level] for level in LEVELS]
    bars = ax.bar(["Низкий", "Средний", "Высокий", "Критический"], values, width=0.58,
                  color=["#25946C", "#E4B238", "#E57834", "#C0394B"])
    ax.set_ylim(0, max(1, max(values)) * 1.25)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True, nbins=6))
    ax.grid(axis="y", color="#E2E9EC")
    ax.bar_label(bars, padding=5, color="#142D44", weight="bold")
    fig.savefig(output / "risk_levels.png", bbox_inches="tight", pad_inches=0.3)
    plt.close(fig)
