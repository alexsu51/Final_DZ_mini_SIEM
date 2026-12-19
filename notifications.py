"""Настройка Telegram и отправка кратких уведомлений без сырых событий."""

import argparse
from html import escape
import json
import logging
from ipaddress import ip_address
import re
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

import requests

ROOT = Path(__file__).resolve().parent
TEST_MESSAGE = "Mini-SIEM • Уведомления Telegram работают."
SEVERITY = {"critical": "🔴 Критическая", "high": "🟠 Высокая",
            "medium": "🟡 Средняя", "low": "🟢 Низкая"}


JOURNALS = {"suricata": "Suricata", "windows": "Windows Security", "sysmon": "Sysmon"}


def event_sources(sources):
    return [label for key, label in JOURNALS.items() if key in sources]


def short(value):
    return " ".join(str(value).split())[:96]


def source_refs(rows):
    """Короткие ссылки на исходные журналы. Идентификаторы событий сохраняются в отчёте."""
    host_ids = {"windows": {}, "sysmon": {}}
    flows, signatures = set(), []
    for event in sorted(rows, key=lambda e: e["timestamp"]):
        source, row = event["source"], event["details"]
        if source in host_ids:
            code = str(row.get("EventID", ""))
            if code.isdecimal():
                host_ids[source].setdefault(code, []).append(row.get("EventRecordID"))
        elif source == "suricata":
            flow = row.get("flow_id")
            if type(flow) is int:
                flows.add(flow)
            alert = row.get("alert")
            if isinstance(alert, dict) and type(alert.get("signature_id")) is int:
                ref = f"SID {alert['signature_id']}"
                if type(flow) is int:
                    ref += f" · flow_id {flow}"
                signatures.append(ref)

    refs = {}
    if signatures:
        refs["Suricata"] = ", ".join(signatures)
    elif flows:
        first, last = min(flows), max(flows)
        if last - first + 1 == len(flows):
            refs["Suricata"] = f"flow_id {first}" + (f"–{last}" if last != first else "")
        else:
            refs["Suricata"] = f"потоков {len(flows)}, первый по номеру flow_id {first}"
    for source, codes in host_ids.items():
        parts = []
        for code, ids in codes.items():
            if len(ids) > 1:
                code += f" × {len(ids)}"
            elif str(ids[0]).isdecimal():
                code += f" (№{ids[0]})"
            parts.append(code)
        if parts:
            refs[JOURNALS[source]] = "Event ID " + ", ".join(parts)
    return refs


def notification_summary(alert, card, by_id):
    """Короткое описание для Telegram. Та же формулировка используется в отчёте."""
    links = alert.get("correlations", [])
    facts = {by_id[k]["rule_id"]: by_id[k] for k in alert.get("detection_ids", []) if k in by_id}
    process = short(card.get("process") or "процесс")
    src = f" с IP {short(alert['src_ip'])}" if alert.get("src_ip") else ""
    dst = short(alert.get("dst_ip") or "неизвестный адрес")
    if "C-03" in links:
        cve = card.get("cve_reference") or facts.get("R-05", {}).get("details", {}).get("cve")
        name = "Log4Shell (CVE-2021-44228)" if cve == "CVE-2021-44228" else short(cve or "уязвимости")
        parent = short(alert.get("service_evidence", {}).get("image") or "процесс службы")
        return (f"В HTTP-запросе{src} обнаружены признаки попытки эксплуатации {name}, "
                f"после чего {parent} запустил {process}.")
    if "C-04" in links:
        count = facts.get("R-01", {}).get("event_count")
        failures = "серии ошибок входа"
        if count:
            noun = "неудачной попытки" if count % 10 == 1 and count % 100 != 11 else "неудачных попыток"
            failures = f"{count} {noun} входа"
        return (f"После {failures}{src} зарегистрирован успешный вход, "
                f"а в том же сеансе запущен {process}.")
    if "C-06" in links:
        dns = alert["dns_evidence"]
        suffix = " (возможная связь с C2)" if dns["suspected_c2"] else ""
        return (f"{process} запросил домен {short(dns['domain'])} {dns['requests']} раз "
                f"с интервалом {dns['interval_seconds']:g} с и подключился к {dst}{suffix}.")
    if "C-05" in links:
        return f"Suricata обнаружила подозрительный ответ от {dst} на запрос {process}."
    if "R-02" in facts and "C-02" not in links:
        return f"Обнаружено сканирование портов{src} (уникальных портов — {facts['R-02']['metric_value']})."
    if "R-01" in facts and "C-02" not in links:
        return f"Обнаружена серия неудачных попыток входа{src} (всего {facts['R-01']['event_count']})."
    if "C-02" in links:
        return f"Зафиксированы сканирование портов и ошибки входа{src}."
    if "R-03" in facts:
        dns = facts["R-03"]
        return (f"За {dns['details']['window_seconds']} с на сервер {dst} "
                f"отправлено DNS-запросов — {dns['metric_value']}.")
    if "R-04" in facts:
        return f"Обнаружен запуск {process} с подозрительным параметром."
    if "R-05" in facts:
        return f"Сигнатура Suricata для трафика{src} содержит ссылку на {card['cve_reference']}."
    if "R-06" in facts:
        return f"Suricata выявила подозрительный ответ от {dst}."
    return f"Зарегистрировано событие{src}."


def recommendation(alert):
    links, rules = alert.get("correlations", []), alert.get("rule_ids", [])
    if "C-06" in links or "C-05" in links:
        return "Проверьте, должен ли процесс обращаться к этому домену и IP." if "C-06" in links else (
            "Проверьте, должен ли процесс обращаться к этому серверу.")
    if "C-04" in links:
        return "Уточните у пользователя, выполнял ли он вход и запуск процесса."
    if "C-03" in links:
        return "Проверьте журнал приложения и причину запуска дочернего процесса."
    if "R-04" in rules:
        return "Проверьте командную строку и родительский процесс в Sysmon."
    if "R-05" in rules:
        return "Проверьте применимость CVE к этому хосту."
    if "R-01" in rules:
        return "Проверьте, был ли успешный вход с того же IP."
    if "R-03" in rules:
        return "Установите, какой процесс отправлял DNS-запросы."
    return "Проверьте назначение соединений и допустимость сетевой активности."


def bot_call(options, method, **payload):
    """Токен входит в URL Telegram. Не печатаем URL, исключения и тела ошибок."""
    token = str(options.get("bot_token") or "").strip()
    if not token:
        return "missing_settings", None
    if not re.fullmatch(r"[a-zA-Z0-9_:-]+", token):
        return "invalid_token", None
    logger = logging.getLogger("urllib3.connectionpool")
    previous = logger.disabled
    try:
        # В режиме DEBUG urllib3 может записать в журнал путь запроса.
        logger.disabled = True
        response = requests.post(
            f"https://api.telegram.org/bot{token}/{method}",
            json=payload, timeout=options["timeout_seconds"], allow_redirects=False)
        if response.status_code != 200:
            codes = {401: "invalid_token", 404: "invalid_token", 403: "forbidden",
                     409: "conflict", 429: "rate_limited", 400: "bad_request"}
            return codes.get(response.status_code, "failed"), None
        body = response.json()
        if isinstance(body, dict) and body.get("ok") is True:
            return "ok", body.get("result")
    except requests.Timeout:
        return "timeout", None
    except (requests.RequestException, ValueError, TypeError):
        return "failed", None
    finally:
        logger.disabled = previous
    return "failed", None


def send_text(options, text, *, formatted=False):
    chat = str(options.get("chat_id") or "").strip()
    if not chat:
        return "missing_settings"
    formatting = {"parse_mode": "HTML"} if formatted else {}
    status, _ = bot_call(options, "sendMessage", chat_id=chat, text=text, **formatting)
    return "sent" if status == "ok" else status


def _when(value):
    try:
        return datetime.fromisoformat(value).strftime("%d.%m.%Y %H:%M:%S UTC")
    except (ValueError, TypeError):
        return short(value)


def automatic_response(alert):
    """Описываем решение SIEM до получения подтверждения доставки от Telegram."""
    actions = alert.get("actions", [])
    block = alert.get("block")
    if block and block.get("simulated") is True and block.get("applied") is False:
        route = "исходящих соединений к" if block["direction"] == "outbound" else "входящих соединений от"
        return f"Имитация блокировки {route} {block['ip']}."
    if "recommend_asset_review" in actions:
        return "Сформировано критическое уведомление. Нет подходящего IP для блокировки."
    if "notify_soc" in actions:
        return "Сформировано уведомление SOC. Блокировка предусмотрена только при критическом риске."
    if "console_warning" in actions:
        return "Предупреждение выведено в консоль."
    if "log" in actions:
        return "Инцидент записан в журнал."
    return "Нет данных о выполненных действиях."


def format_alert(alert, card, *, formatted=False):
    """В источниках отображаются только журналы, участвовавшие в инциденте."""
    def render(value, bold=False):
        if not formatted:
            return value
        text = escape(value, quote=False)
        return f"<b>{text}</b>" if bold else text

    def field(name, value):
        return render(name, True) + " — " + render(value)

    asset = alert.get("asset_id")
    host = card.get("hostname")
    try:
        address = str(ip_address(asset))
    except ValueError:
        address = "не указан"
        host = host or asset
    description = card["description"]
    logs = card["sources"]
    refs = card.get("source_refs", {})
    lines = [
        field("ID инцидента", alert["incident_id"]),
        field("Критичность", SEVERITY.get(alert.get("risk_level"), "Не определена")),
        field("Дата и время", _when(alert["last_seen"])),
        field("Имя хоста", short(host or "не указано")),
        field("IP-адрес хоста", address),
        "", render("Описание инцидента", True), render(description), "",
        field("Правила корреляции", ", ".join(alert.get("correlations", [])) or "нет"),
        "", render("Источники событий", True),
    ]
    for log in logs:
        lines.append(render(f"{log} — {refs[log]}" if log in refs else log))
    if not logs:
        lines.append("Нет данных")
    verdicts = []
    hits = card.get("virustotal_malicious")
    abuse = card.get("abuseipdb_score")
    if hits is not None:
        verdicts.append(f"VirusTotal — {hits} malicious")
    if card.get("cve_reference") and card.get("cvss") is not None:
        verdicts.append(f"Vulners — {card['cve_reference']}, CVSS {card['cvss']:g}. Эксплуатация не подтверждена.")
    if abuse is not None:
        verdicts.append(f"AbuseIPDB — {abuse}/100")
    if verdicts:
        lines.extend(["", render("Вердикты", True), *(render(v) for v in verdicts)])
    lines.extend(["", render("Автоматическое реагирование", True), render(automatic_response(alert))])
    lines.extend(["", field("Рекомендация", recommendation(alert))])
    return "\n".join(lines)


def notify(alerts, cards, options, requested):
    """Сначала самые опасные инциденты. Лимит включает неудачные попытки."""
    remaining = options["max_messages_per_run"]
    errors = []
    limited = False
    for alert, card in sorted(zip(alerts, cards), key=lambda pair: -pair[0]["risk_score"]):
        if alert["risk_level"] not in ("high", "critical"):
            status = "not_required"
        elif not requested or not options["enabled"]:
            status = "disabled"
        elif limited:
            status = "stopped_rate_limited"
        elif remaining == 0:
            status = "limit_reached"
        else:
            remaining -= 1
            text = format_alert(alert, card, formatted=True)
            status = send_text(options, text, formatted=True)
            limited = status == "rate_limited"
            if status != "sent":
                errors.append(f"Telegram — {status} — {alert['incident_id']}")
        card["response"]["telegram"] = status
    return errors


def private_chat(updates, marker):
    """Привязываем только тот личный чат, откуда пришла указанная метка."""
    matches = set()
    for update in updates:
        msg = update.get("message") if isinstance(update, dict) else None
        if not isinstance(msg, dict) or msg.get("text") != marker:
            continue
        chat, sender = msg.get("chat"), msg.get("from")
        if not isinstance(chat, dict) or not isinstance(sender, dict):
            continue
        chat_id = chat.get("id")
        if (chat.get("type") == "private" and type(chat_id) is int and chat_id > 0
                and sender.get("id") == chat_id and sender.get("is_bot") is False):
            matches.add(chat_id)
    if len(matches) == 1:
        return str(matches.pop())
    return None


def pair(path, marker):
    original = path.read_bytes()
    config = json.loads(original)
    options = config["telegram"]
    status, updates = bot_call(options, "getUpdates", timeout=0, limit=100)
    if status != "ok":
        return status
    chat = private_chat(updates, marker) if isinstance(updates, list) else None
    if not chat:
        return "no_unique_match"
    if str(options.get("chat_id") or "").strip() not in ("", chat):
        return "different_chat"
    options.update(chat_id=chat, enabled=True)
    temp = None
    try:
        with NamedTemporaryFile("w", dir=path.parent, prefix="config.json.", delete=False,
                                encoding="utf-8") as file:
            temp = Path(file.name)
            json.dump(config, file, ensure_ascii=False, indent=4)
            file.write("\n")
        if path.read_bytes() != original:
            return "config_changed"
        temp.replace(path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return "paired"


def main():
    parser = argparse.ArgumentParser(description="Настройка Telegram в локальном config.json")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="проверить токен без отправки")
    mode.add_argument("--pair", metavar="МЕТКА", help="привязать личный чат по уникальной метке")
    mode.add_argument("--test", action="store_true", help="проверить доставку одним сообщением")
    args = parser.parse_args()
    path = ROOT / "config.json"
    try:
        config = json.loads(path.read_bytes())
        options = config["telegram"]
        if args.check:
            status, bot = bot_call(options, "getMe")
            if status == "ok" and isinstance(bot, dict) and bot.get("is_bot") is True:
                print("Бот @" + str(bot.get("username", "")))
                print("Получатель настроен —", "да" if options.get("chat_id") else "нет")
            elif status == "ok":
                status = "failed"
        elif args.pair:
            if not re.fullmatch(r"siem-[A-Za-z0-9]{12,32}", args.pair):
                print("Метка должна начинаться с siem- и содержать 12–32 латинские буквы или цифры.")
                return 2
            status = pair(path, args.pair)
        elif options.get("enabled") is not True:
            status = "disabled"
        else:
            status = send_text(options, TEST_MESSAGE)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        status = "config_error"
    print("Telegram —", status)
    return 0 if status in ("ok", "paired", "sent") else 1


if __name__ == "__main__":
    raise SystemExit(main())
