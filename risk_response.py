"""Оценка риска и выбор реакции."""

import logging


def points(value, scale):
    """Выбирает максимальный достигнутый порог из настроек."""
    if value is None:
        return None
    return max([0] + [score for threshold, score in scale if value >= threshold])


def risk_level(score, settings):
    for level in ("critical", "high", "medium"):
        if score >= settings[level + "_from"]:
            return level
    return "low"


def score_alert(alert, by_id, settings):
    """Максимальные B и I, по одному бонусу каждого типа на оповещение."""
    bases, ratios = [], []
    for key in alert["detection_ids"]:
        d = by_id[key]
        rule = d["rule_id"]
        if rule == "R-05":
            bases.append(min(settings["cvss_cap"], settings["cvss_factor"] * d["metric_value"]))
        else:
            bases.append(settings["base"][rule])
        if rule in ("R-01", "R-02", "R-03"):
            ratios.append(d["metric_value"] / d["threshold"])

    vt = alert["virustotal"]
    abuse = alert["abuseipdb"]
    # R-03 характеризует частоту запросов клиента. Репутация DNS-сервера — контекст.
    resolver = alert.get("external_role") == "resolver"
    parts = {
        "B": max(bases),
        "I": points(max(ratios), settings["intensity"]) if ratios else None,
        "T": None if resolver else points(vt.get("malicious"), settings["virustotal"]),
        "C": settings["correlation_bonus"] if {"C-02", "C-03", "C-05"}.intersection(alert["correlations"]) else 0,
        "A": None if resolver else points(abuse.get("abuseConfidenceScore"), settings["abuseipdb"]),
    }
    # Не смешиваем отсутствие данных и полученную оценку 0.
    score = min(100, round(sum(x for x in parts.values() if x is not None), 2))
    alert.update(risk_components=parts, risk_score=score, risk_level=risk_level(score, settings),
                 risk_status={"I": "available" if ratios else "not_applicable",
                              "T": "context_only" if resolver else vt["status"],
                              "A": "context_only" if resolver else abuse["status"]})


def simulated_block(alert):
    """Запись решения без вызова сетевых утилит и изменения правил доступа."""
    ip = alert.get("external_ip")
    host = alert.get("asset_id")
    role = alert.get("external_role")
    if alert["risk_level"] != "critical" or not ip or ip == host:
        return None
    dns = alert.get("dns_evidence") or {}
    if role == "source" and ip == alert.get("src_ip"):
        direction = "inbound"
    elif (role == "destination" and "C-06" in alert["correlations"]
          and dns.get("suspected_c2") is True and ip == dns.get("answer_ip") == alert.get("dst_ip")
          and ip != dns.get("resolver_ip") and host == alert.get("src_ip")):
        direction = "outbound"
    else:
        return None
    return {"direction": direction, "ip": ip, "simulated": True, "applied": False}


def respond(alert):
    """Сетевые настройки не меняются. Фактическая доставка Telegram учитывается отдельно."""
    level = alert["risk_level"]
    actions = ["log"]
    block = simulated_block(alert)
    if level == "medium":
        actions.append("console_warning")
    if level == "high":
        actions.append("notify_soc")
    if level == "critical":
        actions.append("critical_notification")
        if block:
            actions.append("simulate_block")
        else:
            actions.append("recommend_asset_review")

    rules = ", ".join(alert["rule_ids"])
    text = (f"{alert['incident_id']} | {level.upper()} {alert['risk_score']} | "
            f"{rules} | хост {alert['asset_id'] or 'неизвестен'}")
    logging.info("%s | %s", " ".join(text.splitlines()), ", ".join(actions))
    alert.update(actions=actions, action_status="simulated" if block else "recorded")
    alert.pop("block", None)
    if block:
        alert["block"] = block
        route = f"{alert['src_ip']} → {alert['dst_ip']}"
        logging.info("%s | Имитация блокировки | %s | applied=false", alert['incident_id'], route)
