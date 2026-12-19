"""Загрузка и нормализация событий Mini-SIEM."""

import json
import re
from io import BytesIO
from ipaddress import ip_address
from datetime import datetime, timezone


MAX_FILE = 16 * 1024 * 1024
MAX_RECORD = 256 * 1024
MAX_EVENTS = 50_000
MAX_DEPTH = 32


def read_log(path):
    with open(path, "rb") as file:
        data = file.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError("Превышен лимит размера файла")
    return data


def parse_json(data, *, array=False):
    """Проверяем лимиты до json.loads. Скобки и запятые внутри строк пропускаем."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    if array and not data.lstrip().startswith(b"["):
        raise ValueError("Ожидается JSON-массив")
    if not array and len(data) > MAX_RECORD:
        raise ValueError("Слишком длинная запись")
    depth = count = start = 0
    quoted = False
    for token in re.finditer(rb'\\.|["{}\[\],]', data):
        char = token.group()
        if char == b'"':
            quoted = not quoted
        elif not quoted and char in (b"{", b"["):
            depth += 1
            if array and depth == 1:
                start = token.end()
            if depth > MAX_DEPTH:
                raise ValueError("Превышена глубина JSON")
        elif array and not quoted and depth == 1 and char in (b",", b"]"):
            count += 1
            if count > MAX_EVENTS or token.start() - start > MAX_RECORD:
                raise ValueError("Превышен лимит количества или размера записей")
            start = token.end()
        if not quoted and char in (b"}", b"]"):
            depth -= 1
    return json.loads(data.decode("utf-8"))


def load_suricata(path):
    """Читает EVE JSON построчно. Возвращает записи и список ошибок."""
    records = []
    errors = []

    try:
        # Декодируем строки отдельно, чтобы ошибка UTF-8 затронула одну запись.
        with BytesIO(read_log(path)) as file:
            for number, line in enumerate(file, start=1):
                if number > MAX_EVENTS:
                    errors.append("Превышен лимит строк Suricata")
                    break
                if not line.strip():
                    continue

                try:
                    event = parse_json(line)
                except (ValueError, RecursionError):
                    errors.append(f"Строка {number} — ошибка JSON или превышен лимит записи")
                    continue

                if not isinstance(event, dict):
                    errors.append(f"Строка {number} — ожидается JSON-объект")
                    continue

                if not event.get("timestamp") or not event.get("event_type"):
                    errors.append(f"Строка {number} — нет timestamp или event_type")
                    continue

                # Сохраняем номер строки отдельно от исходных полей Suricata.
                records.append({"line": number, "data": event})

    except OSError as error:
        errors.append(f"Не удалось прочитать {path} — {error.strerror}")
    except ValueError as error:
        errors.append(str(error))

    return records, errors


def to_utc(value):
    """Переводит время EVE с указанным часовым поясом в UTC."""
    if not isinstance(value, str):
        raise ValueError("Ожидалась строка с датой")

    value = value.strip().replace(" ", "T")
    # Windows может экспортировать семь десятичных знаков долей секунды.
    value = re.sub(r"(\.\d{6})\d+(?=Z|[+-])", r"\1", value)
    fmt = "%Y-%m-%dT%H:%M:%S%z"
    if "." in value:
        fmt = "%Y-%m-%dT%H:%M:%S.%f%z"

    dt = datetime.strptime(value, fmt)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def normalize_suricata(records):
    """Приводит записи Suricata к единому формату Event."""
    events = []
    errors = []

    for record in records:
        number = record["line"]

        # Переносим общие поля из копии. Остальные останутся в details.
        details = record["data"].copy()
        details["line"] = number

        try:
            timestamp = to_utc(details.pop("timestamp"))
            kind = details.pop("event_type")
            if not isinstance(kind, str) or not kind.strip():
                raise ValueError
            src = clean_ip(details.pop("src_ip", None))
            dst = clean_ip(details.pop("dest_ip", None))

            # Нормализуем также время начала и завершения потока.
            if isinstance(details.get("flow"), dict):
                flow = details["flow"].copy()

                for key in ("start", "end"):
                    if key in flow:
                        flow[key] = to_utc(flow[key])

                details["flow"] = flow

        except (ValueError, OverflowError):
            errors.append(f"Строка {number} — некорректный тип, IP или время")
            continue

        event = {
            "event_id": f"suricata-{number:06d}",
            "timestamp": timestamp,
            "source": "suricata",
            "event_type": kind,
            "asset_id": dns_client(details, src, dst) if kind == "dns" else dst,
            "src_ip": src,
            "dst_ip": dst,
            "dst_port": details.pop("dest_port", None),
            "username": None,
            "details": details,
        }

        events.append(event)

    return events, errors


def clean_ip(value):
    """Канонический IP, включая IPv4 в IPv6-записях Windows."""
    if value in ("", "-", None):
        return None
    if not isinstance(value, str) or "%" in value:
        raise ValueError
    address = ip_address(value.strip())
    return str(getattr(address, "ipv4_mapped", None) or address)


def dns_client(details, src, dst):
    dns = details.get("dns")
    if isinstance(dns, dict) and dns.get("type") == "answer":
        return dst
    return src


def port(value):
    if type(value) not in (str, int) or not 1 <= int(value) <= 65535:
        raise ValueError
    return int(value)


def normalize_host(source, number, row):
    """Нормализует плоский JSON-экспорт Security или Sysmon."""
    if not isinstance(row, dict):
        raise ValueError
    src = user = None
    kinds = {
        "windows": {"4624": "logon", "4625": "failed_logon", "4634": "logoff",
                    "5156": "connection_allowed"},
        "sysmon": {"1": "process_create", "5": "process_end", "3": "network_connect",
                   "22": "dns_query"},
    }
    kind = kinds[source].get(str(row["EventID"]))
    if not kind:
        return None
    dst = clean_ip(row.get("ComputerIp"))
    computer = row.get("Computer", "")
    if not isinstance(computer, str) or len(computer) > 255 or not computer.isprintable():
        raise ValueError
    asset = dst or computer.strip().lower()
    if asset in ("-", "unknown"):
        raise ValueError
    if source == "windows":
        timestamp = to_utc(row["TimeCreated"])
        src = clean_ip(row.get("IpAddress"))
        user = row.get("TargetUserName")
    else:
        value = row["UtcTime"].strip()
        # Sysmon UtcTime уже задано в UTC, даже если отсутствует суффикс Z.
        if not re.search(r"(Z|[+-]\d\d:?\d\d)$", value):
            value += "Z"
        timestamp = to_utc(value)
        user = row.get("User")
        if kind == "process_create" and not all(
                isinstance(row.get(k), str) for k in ("Image", "CommandLine")):
            raise ValueError
    if not asset:
        raise ValueError
    result = {
        "event_id": f"{source}-{number:06d}", "timestamp": timestamp,
        "source": source, "event_type": kind, "asset_id": asset,
        "src_ip": src, "dst_ip": dst, "dst_port": None, "username": user,
        "details": dict(row, line=number),
    }
    if kind in ("connection_allowed", "network_connect"):
        protocol = str(row["Protocol"]).upper()
        if protocol not in ("6", "TCP"):
            return None
        src_key, dst_key, port_key = (("SourceAddress", "DestAddress", "DestPort")
                                       if source == "windows" else
                                       ("SourceIp", "DestinationIp", "DestinationPort"))
        result.update(src_ip=clean_ip(row[src_key]), dst_ip=clean_ip(row[dst_key]),
                      src_port=port(row["SourcePort"]), dst_port=port(row[port_key]), proto="TCP")
        if not result["src_ip"] or not result["dst_ip"]:
            raise ValueError
    return result


def load_source(source, path):
    """Возвращает события, статистику и ошибки одного независимого источника."""
    errors, events = [], []
    loaded = 0
    if source == "suricata":
        rows, errors = load_suricata(path)
        loaded = len(rows)
        events, invalid = normalize_suricata(rows)
        errors.extend(invalid)
    else:
        try:
            rows = parse_json(read_log(path), array=True)
            if not isinstance(rows, list):
                raise ValueError
            loaded = len(rows)
            for number, row in enumerate(rows, 1):
                try:
                    event = normalize_host(source, number, row)
                    if event:
                        events.append(event)
                except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                    errors.append(f"Запись {number} — некорректные поля")
        except OSError:
            errors.append("Файл недоступен")
        except (ValueError, RecursionError):
            errors.append("Некорректный JSON-массив или превышен лимит журнала")

    status = "ok" if events else "empty"
    if errors:
        status = "partial" if events else "unavailable"
    info = {"file": path.name, "status": status, "records": loaded, "events": len(events)}
    return events, info, [f"{source} — {msg.replace(str(path), path.name)}" for msg in errors]
