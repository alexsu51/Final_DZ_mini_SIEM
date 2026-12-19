"""Обогащение индикаторов. Запросы к VirusTotal, AbuseIPDB и Vulners."""

import re
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network

import requests


def parse_report(ip, body):
    """Проверяет ответ и извлекает данные последнего анализа."""

    data = body["data"]

    if data["type"] != "ip_address" or ip_address(data["id"]) != ip_address(ip):
        raise ValueError("Ответ относится к другому объекту")

    attrs = data["attributes"]
    stats = attrs["last_analysis_stats"]

    result = {"status": "available"}

    # Проверяем корректность статистики.
    for field in ("malicious", "suspicious", "harmless", "undetected"):
        value = stats[field]

        if type(value) is not int or value < 0:
            raise ValueError("Некорректная статистика")

        result[field] = value

    # Переводим Unix timestamp в UTC.
    date = datetime.fromtimestamp(
        attrs["last_analysis_date"],
        timezone.utc
    )

    result["last_analysis_utc"] = date.isoformat()

    # Дополнительная информация об IP.
    for field in ("reputation", "country", "asn", "as_owner"):
        result[field] = attrs.get(field)

    return result



TEST_NETS = [ip_network(cidr) for cidr in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def external(ip, config, *, for_simulation=False):
    """TEST-NET допускается только для локальной имитации блокировки."""
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    if "%" in str(addr) or any(addr in ip_network(net) for net in config.get("excluded_networks", [])):
        return False
    if any(addr in network for network in TEST_NETS):
        return for_simulation
    return addr.is_global and not (addr.is_multicast or addr.is_reserved or addr.is_loopback
                                   or addr.is_unspecified or addr.is_link_local
                                   or getattr(addr, "is_site_local", False))


def parse_abuse(ip, body):
    """Из ответа AbuseIPDB берём только агрегаты, без комментариев пользователей."""
    data = body["data"]
    if ip_address(data["ipAddress"]) != ip_address(ip):
        raise ValueError
    score = data["abuseConfidenceScore"]
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError
    return {"status": "available", "abuseConfidenceScore": score,
            "totalReports": data.get("totalReports"), "lastReportedAt": data.get("lastReportedAt"),
            "numDistinctUsers": data.get("numDistinctUsers")}


def parse_bulletin(cve, body):
    """Метаданные бюллетеня по известному идентификатору из сигнатуры."""
    if body.get("result") not in (None, "OK"):
        return {"status": "api_error"}
    data = body.get("data", body)
    docs = data.get("documents", data)
    aliases = ("NVD:" + cve, cve)
    record = next((name for name in aliases if docs.get(name)), None)
    if not record:
        return {"status": "no_data"}
    doc = docs[record]
    bulletin_id = doc.get("id", record)
    if bulletin_id not in aliases:
        raise ValueError
    score = None
    for field, nested in (("cvss3", "cvssV3"), ("cvss", None), ("cvss2", "cvssV2")):
        values = doc.get(field) or {}
        if isinstance(values, dict):
            if nested:
                score = (values.get(nested) or {}).get("baseScore")
            if score is None:
                score = values.get("score")
            if score is not None:
                break
    if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
        raise ValueError
    return {"status": "available" if score is not None else "no_score",
            "cve": cve, "bulletin_id": bulletin_id, "cvss": score,
            "description": str(doc.get("description") or "")[:500]}


def request_report(service, indicator, options):
    """Только чтение. В лог не попадают URL с секретами, заголовки и тела ошибок."""
    key = options["api_key"].strip()
    common = {"timeout": options["timeout_seconds"], "allow_redirects": False}
    try:
        if service == "virustotal":
            response = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}",
                headers={"x-apikey": key}, **common)
            parse = parse_report
        elif service == "abuseipdb":
            response = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": key, "Accept": "application/json"},
                params={"ipAddress": indicator, "maxAgeInDays": options["max_age_days"]}, **common)
            parse = parse_abuse
        elif service == "vulners":
            response = requests.post(
                "https://vulners.com/api/v3/search/id/",
                headers={"X-Api-Key": key},
                json={"id": "NVD:" + indicator,
                      "fields": ["id", "cvss", "cvss3", "cvss2", "description"]}, **common)
            parse = parse_bulletin
        else:
            raise ValueError
    except requests.Timeout:
        return {"status": "timeout"}
    except (requests.RequestException, ValueError):
        return {"status": "network_error"}

    if response.status_code != 200:
        codes = {401: "auth_error", 403: "forbidden", 404: "no_data", 429: "rate_limited"}
        return {"status": codes.get(response.status_code, "http_error"),
                "http_code": response.status_code}
    try:
        return parse(indicator, response.json())
    except (KeyError, ValueError, TypeError, AttributeError, OverflowError, OSError):
        return {"status": "invalid_response"}


def lookup(service, indicators, config):
    """Один пакет на сервис за запуск. Лимит включает неудачные попытки."""
    options = config["api"][service]
    reports = {}
    sent = 0
    stop = None
    for value in indicators:
        if not value or value in reports:
            continue
        result = {}
        if service == "virustotal":
            result["malicious"] = None
        reports[value] = result
        if service == "vulners":
            valid = re.fullmatch(r"CVE-\d{4}-\d{4,}", value)
        else:
            valid = external(value, config)

        if not valid:
            result["status"] = "skipped"
        elif not options["api_key"].strip():
            result["status"] = "missing_key"
        elif stop:
            result["status"] = "stopped_" + stop
        elif sent >= options["max_requests_per_run"]:
            result["status"] = "limit_reached"
        else:
            sent += 1
            result.update(request_report(service, value, options))
            if result["status"] in ("auth_error", "forbidden", "rate_limited"):
                stop = result["status"]
    return reports, sent
