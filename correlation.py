"""Связываем обнаружения по времени и хосту, без инвентаризации."""

from datetime import datetime
from pathlib import PureWindowsPath
from statistics import median
from uuid import UUID

from enrichment import external


def identify_peers(detections, events, config):
    """Определяет внешнюю сторону. DNS-резолвер не становится источником аномалии."""
    by_id = {e["event_id"]: e for e in events}
    for item in detections:
        src = item["src_ip"]
        destinations = {by_id[k]["dst_ip"] for k in item["event_ids"]} - {None}
        dst = next(iter(destinations)) if len(destinations) == 1 else None
        if item["rule_id"] == "R-06":
            dst = item["dst_ip"]
        if item["rule_id"] == "R-02":
            item["details"]["flow_ids"] = [
                by_id[k]["details"]["flow_id"] for k in item["event_ids"]
                if by_id[k]["details"].get("flow_id") is not None
            ]
        peer, role, direction = None, None, "internal"
        if not src:
            direction = "local"
        elif item["rule_id"] == "R-06":
            direction = "outbound"
            if external(dst, config):
                peer, role = dst, "destination"
        # У входящего соединения источник может принадлежать TEST-NET.
        # Перед HTTP-запросом lookup отдельно проверяет допустимость адреса.
        elif external(src, config, for_simulation=bool(dst and dst == item["asset_id"] and src != dst)):
            peer, role, direction = src, "source", "inbound"
        elif dst and external(dst, config):
            peer, role, direction = dst, "destination", "outbound"
            if item["rule_id"] == "R-03":
                role = "resolver"
        item.update(dst_ip=dst, external_ip=peer, external_role=role, direction=direction)


def gap(a, b):
    """Расстояние между интервалами. При пересечении равно нулю."""
    start = max(a["first_seen"], b["first_seen"])
    end = min(a["last_seen"], b["last_seen"])
    return max(0, (datetime.fromisoformat(start) - datetime.fromisoformat(end)).total_seconds())


def session_id(event):
    """Security экспортирует TargetLogonId, Sysmon — LogonId. Нулевой ID не связываем."""
    field = "LogonId" if event["source"] == "sysmon" else "TargetLogonId"
    value = event["details"].get(field)
    try:
        number = int(str(value).strip(), 0)
    except ValueError:
        return None
    return number if number > 0 else None


def account(event):
    """Не связываем разные домены только из-за совпадения короткого имени."""
    name = event["username"]
    if not isinstance(name, str) or name.strip() in ("", "-"):
        return None
    name = name.strip().casefold()
    domain = event["details"].get("TargetDomainName")
    if isinstance(domain, str) and domain not in ("", "-") and "\\" not in name:
        name = domain.casefold() + "\\" + name
    return name


def session_match(network, failures, candidates, by_id, sessions, seconds):
    """C-04. Успешный вход после R-01 и создание процесса R-04 в том же сеансе."""
    start = datetime.fromisoformat(network["first_seen"])
    if network["first_seen"] > failures["first_seen"]:
        return None
    # При повторном назначении одного IP имя хоста также должно совпасть.
    def host(row):
        return str(row["details"].get("Computer") or "").strip().casefold()

    users = {(host(by_id[key]), account(by_id[key]))
             for key in failures["event_ids"] if key in by_id}
    for process in candidates:
        if process["rule_id"] != "R-04":
            continue
        event = by_id.get(process["event_ids"][0])
        if not event or not session_id(event) or not account(event):
            continue
        elapsed = (datetime.fromisoformat(event["timestamp"]) - start).total_seconds()
        if not 0 <= elapsed <= seconds:
            continue
        # Выбираем последнюю смену состояния сеанса до создания процесса.
        history = sessions.get((network["asset_id"], session_id(event)), [])
        login = next((e for e in history if e["timestamp"] <= event["timestamp"]), None)
        if not login or login["event_type"] != "logon":
            continue
        if login["timestamp"] < max(network["last_seen"], failures["last_seen"]):
            continue
        if login["src_ip"] != network["src_ip"] or (host(login), account(login)) not in users:
            continue
        if host(login) == host(event) and account(login) == account(event):
            return process, login
    return None


def process_id(event, parent=False):
    row = event["details"]
    value = row.get("ParentProcessId") if parent else row.get("ProcessID", row.get("ProcessId"))
    try:
        pid = int(str(value).strip(), 0)
    except ValueError:
        return None
    return pid if pid > 0 else None


def process_guid(event, parent=False):
    try:
        guid = UUID(str(event["details"].get("ParentProcessGuid" if parent else "ProcessGuid")))
    except ValueError:
        return None
    return guid if guid.int else None


def service_match(packet, cve, events, settings):
    """C-03. Однозначно связать входящий HTTP-поток с экземпляром службы в Sysmon 3."""
    row = packet["details"]
    flow = row.get("flow")
    signature = row.get("alert")
    ports = (row.get("src_port"), packet["dst_port"])
    if (row.get("direction") != "to_server" or row.get("proto") != "TCP"
            or not isinstance(signature, dict) or signature.get("action") != "allowed"
            or type(signature.get("signature_id")) is not int
            or row.get("app_proto") != "http" or type(row.get("flow_id")) is not int
            or not isinstance(flow, dict) or not flow.get("start")
            or not all(type(p) is int and 1 <= p <= 65535 for p in ports)):
        return None
    key = packet["src_ip"], ports[0], packet["dst_ip"], ports[1]
    if key != tuple(flow.get(k) for k in ("src_ip", "src_port", "dest_ip", "dest_port")):
        return None
    start = datetime.fromisoformat(flow["start"])
    elapsed = (datetime.fromisoformat(packet["timestamp"]) - start).total_seconds()
    if not 0 <= elapsed <= settings["window_seconds"]:
        return None
    sockets = []
    for e in events:
        if (e["source"] != "sysmon" or e["asset_id"] != packet["dst_ip"]
                or e["event_type"] != "network_connect" or e.get("proto") != "TCP"
                or str(e["details"].get("Initiated")).lower() != "false"
                or (e["src_ip"], e.get("src_port"), e["dst_ip"], e["dst_port"]) != key):
            continue
        offset = (datetime.fromisoformat(e["timestamp"]) - start).total_seconds()
        if abs(offset) <= settings["connection_seconds"] and e["timestamp"] <= packet["timestamp"]:
            sockets.append(e)
    if len(sockets) != 1:
        return None
    network = sockets[0]
    image = network["details"].get("Image")
    images = settings["service_images"].get(cve, [])
    if (not isinstance(image, str) or PureWindowsPath(image).name.lower() not in [s.lower() for s in images]
            or not process_guid(network) or not process_id(network)):
        return None
    return network


def service_child(network, child, packet, events, window):
    """Один и тот же родитель, живой на момент создания дочернего процесса."""
    src, dst = network["details"], child["details"]
    host = src.get("Computer")
    delay = (datetime.fromisoformat(child["timestamp"]) -
             datetime.fromisoformat(packet["timestamp"])).total_seconds()
    guid, pid = process_guid(network), process_id(network)
    if (not 0 < delay <= window or not isinstance(host, str) or not host.strip()
            or host.casefold() != str(dst.get("Computer", "")).casefold()
            or child["asset_id"] != network["asset_id"]
            or process_guid(child, parent=True) != guid or process_id(child, parent=True) != pid
            or src["Image"].casefold() != str(dst.get("ParentImage", "")).casefold()):
        return False
    return not any(e["source"] == "sysmon" and e["asset_id"] == network["asset_id"]
                   and e["event_type"] in ("process_end", "process_create")
                   and network["timestamp"] < e["timestamp"] <= child["timestamp"]
                   and (process_guid(e) == guid or process_id(e) == pid) for e in events)


def connection_match(item, packet, events, settings):
    """C-05. Сверяем один исходящий TCP-поток и процесс в активном сеансе."""
    data = item["details"]
    key = (item["src_ip"], data["src_port"], item["dst_ip"], data["dst_port"], data["proto"])
    flow = packet["details"].get("flow")
    if not isinstance(flow, dict) or not flow.get("start"):
        return None
    if (flow.get("src_ip"), flow.get("src_port"), flow.get("dest_ip"), flow.get("dest_port")) != key[:4]:
        return None
    start = datetime.fromisoformat(flow["start"])
    end = datetime.fromisoformat(packet["timestamp"])
    window = settings["window_seconds"]
    tolerance = settings["connection_seconds"]
    if not 0 <= (end-start).total_seconds() <= window:
        return None

    def computer(e):
        value = e["details"].get("Computer")
        return value.strip().casefold() if isinstance(value, str) else ""

    def nearby(e):
        fields = (e["src_ip"], e.get("src_port"), e["dst_ip"], e["dst_port"], e.get("proto"))
        seconds = (datetime.fromisoformat(e["timestamp"]) - start).total_seconds()
        return fields == key and abs(seconds) <= tolerance

    rows = sorted((e for e in events if e["asset_id"] == item["asset_id"]
                   and e["source"] in ("windows", "sysmon") and computer(e)
                   and 0 <= (end - datetime.fromisoformat(e["timestamp"])).total_seconds() <= window),
                  key=lambda e: e["timestamp"])
    sysmon = [e for e in rows if e["event_type"] == "network_connect" and nearby(e)
              and str(e["details"].get("Initiated")).lower() == "true"]
    security = [e for e in rows if e["event_type"] == "connection_allowed" and nearby(e)
                and str(e["details"].get("Direction")).casefold() in ("outbound", "%%14593")]
    # При неоднозначной привязке оставляем только сетевой сигнал R-06.
    if len(sysmon) != 1 or len(security) != 1:
        return None
    network, allowed = sysmon[0], security[0]
    guid, pid = process_guid(network), process_id(network)
    if not guid or not pid or pid != process_id(allowed) or computer(network) != computer(allowed):
        return None
    first, last = sorted([network["timestamp"], allowed["timestamp"]])
    if (datetime.fromisoformat(last) - datetime.fromisoformat(first)).total_seconds() > tolerance:
        return None
    history = [e for e in rows if computer(e) == computer(network) and e["timestamp"] <= last]
    processes = [e for e in history if e["event_type"] in ("process_create", "process_end")
                 and (process_id(e) == pid or process_guid(e) == guid)]
    if not processes:
        return None
    process = processes[-1]
    if (process["event_type"] != "process_create" or process["timestamp"] > first
            or datetime.fromisoformat(process["timestamp"]) > start
            or process_guid(process) != guid or process_id(process) != pid
            or not account(process) or (network["username"] and account(process) != account(network))):
        return None
    image = process["details"]["Image"]
    for row, field in ((network, "Image"), (allowed, "Application")):
        other = row["details"].get(field)
        if other and PureWindowsPath(str(other)).name.casefold() != PureWindowsPath(image).name.casefold():
            return None
    sid = session_id(process)
    sessions = [e for e in history if e["event_type"] in ("logon", "logoff") and session_id(e) == sid]
    if not sid or not sessions:
        return None
    login = sessions[-1]
    if (login["event_type"] != "logon" or login["timestamp"] > process["timestamp"]
            or account(login) != account(process)):
        return None
    timeline = sorted([login, process, network, allowed, packet], key=lambda e: e["timestamp"])
    return {
        "computer": process["details"]["Computer"], "user": process["username"], "logon_id": hex(sid),
        "image": image, "process_id": pid, "process_guid": str(guid),
        "client_ip": key[0], "client_port": key[1], "server_ip": key[2], "server_port": key[3],
        "protocol": key[4], "flow_start_utc": flow["start"], "flow_id": data["flow_id"],
        "packet_direction": data["packet_direction"], "signature_id": data["signature_id"],
        "signature": data["signature"], "first_seen": login["timestamp"],
        "event_ids": [e["event_id"] for e in timeline],
    }


def dns_match(connection, events, by_id, settings):
    """C-06. Серия DNS-ответов до подключения того же процесса к полученному IP."""
    client, server = connection["client_ip"], connection["server_ip"]
    start = datetime.fromisoformat(connection["flow_start_utc"])
    process = next(by_id[k] for k in connection["event_ids"]
                   if by_id[k]["event_type"] == "process_create")
    pending, pairs, queries = {}, {}, {}
    def domain(value):
        return value.rstrip(".").casefold() if isinstance(value, str) else ""

    for e in sorted((e for e in events if e["asset_id"] == client
                     and e["event_type"] in ("dns", "dns_query")
                     and process["timestamp"] <= e["timestamp"] <= connection["flow_start_utc"]),
                    key=lambda e: e["timestamp"]):
        time = datetime.fromisoformat(e["timestamp"])
        if (start - time).total_seconds() > settings["window_seconds"]:
            continue
        row = e["details"]
        if e["source"] == "sysmon":
            results = str(row.get("QueryResults", "")).replace("::ffff:", "").split(";")
            if (str(row.get("Computer", "")).casefold() == connection["computer"].casefold()
                    and process_guid(e) == process_guid(process) and process_id(e) == process_id(process)
                    and str(row.get("QueryStatus")) == "0" and server in results):
                queries.setdefault(domain(row.get("QueryName")), []).append((time, e["event_id"]))
            continue
        dns = row.get("dns")
        if not isinstance(dns, dict) or type(dns.get("id")) is not int or type(row.get("flow_id")) is not int:
            continue
        key = (row["flow_id"], dns["id"])
        if dns.get("type") in ("query", "request") and e["src_ip"] == client:
            questions = dns.get("queries")
            if isinstance(questions, list) and len(questions) == 1 and isinstance(questions[0], dict):
                q = questions[0]
                if q.get("rrtype") == "A" and domain(q.get("rrname")):
                    pending[key] = (e, time, domain(q["rrname"]))
        elif dns.get("type") == "answer" and key in pending and dns.get("rcode") == "NOERROR":
            req, sent, name = pending.pop(key)
            if (req["dst_ip"] != e["src_ip"] or e["dst_ip"] != client
                    or req["details"].get("src_port") != e["dst_port"]
                    or row.get("src_port") != req["dst_port"] or not isinstance(dns.get("answers"), list)):
                continue
            for answer in dns["answers"]:
                if (isinstance(answer, dict) and domain(answer.get("rrname")) == name
                        and answer.get("rrtype") == "A" and answer.get("rdata") == server
                        and type(answer.get("ttl")) is int and answer["ttl"] > 0):
                    pairs.setdefault((name, e["src_ip"]), []).append(
                        (sent, time, answer["ttl"], req["event_id"], e["event_id"]))
                    break

    for (name, resolver), group in pairs.items():
        matches, used = [], set()
        for sent, received, ttl, request, answer in group:
            host_id = next((k for t, k in queries.get(name, []) if k not in used
                            and sent <= t and abs((t-received).total_seconds()) <= 1), None)
            if host_id:
                used.add(host_id)
                matches.append((sent, received, ttl, request, answer, host_id))
        if len(matches) < settings["min_requests"]:
            continue
        intervals = [(b[0]-a[0]).total_seconds() for a,b in zip(matches, matches[1:])]
        step = median(intervals)
        if (min(intervals) <= 0 or max(abs(x-step) for x in intervals) > settings["jitter_seconds"]
                or (start - matches[-1][1]).total_seconds() > matches[-1][2]):
            continue
        return {"domain": name, "resolver_ip": resolver, "answer_ip": server,
                "requests": len(matches), "interval_seconds": step,
                "event_ids": [key for row in matches for key in row[3:]]}
    return None


def correlate(detections, config, events=()):
    """Одно обнаружение входит только в одно оповещение."""
    by_id = {e["event_id"]: e for e in events}
    sessions = {}
    for event in events:
        if event["source"] == "windows" and event["event_type"] in ("logon", "logoff"):
            key = (event["asset_id"], session_id(event))
            sessions.setdefault(key, []).append(event)
    for history in sessions.values():
        history.sort(key=lambda e: e["timestamp"], reverse=True)

    ordered = sorted(detections, key=lambda x: (x["first_seen"], x["detection_id"]))
    used = set()
    alerts = []

    # C-02 и C-04. Сканирование не является основанием для C-03.
    for network in [d for d in ordered if d["rule_id"] in ("R-02", "R-03")]:
        group = [network]
        links = []
        login = None

        # Без согласованного идентификатора хоста совпадения не строим.
        candidates = [d for d in ordered if network["asset_id"] and d["rule_id"] in ("R-01", "R-04")
                      and d["asset_id"] == network["asset_id"] and d["detection_id"] not in used]
        candidates.sort(key=lambda d: gap(network, d))

        if network["rule_id"] == "R-02":
            possible = [d for d in candidates if d["rule_id"] == "R-01"
                        and d["src_ip"] == network["src_ip"]
                        and gap(network, d) <= config["C-02"]["window_seconds"]]
            for other in possible:
                match = session_match(network, other, candidates, by_id, sessions,
                                      config["C-04"]["window_seconds"])
                if match:
                    linked_process, login = match
                    group.extend([other, linked_process])
                    links.extend(["C-02", "C-04"])
                    break
            else:
                if possible:
                    group.append(possible[0])
                    links.append("C-02")

        used.update(d["detection_id"] for d in group)
        alert = make_alert(group, links)
        if login:
            alert["event_ids"] = sorted(alert["event_ids"] + [login["event_id"]])
            alert["session_evidence"] = {
                "computer": login["details"].get("Computer"),
                "login_event_id": login["event_id"], "login_utc": login["timestamp"],
                "process_event_id": linked_process["event_ids"][0],
                "process_utc": linked_process["first_seen"], "logon_id": hex(session_id(login)),
                "elapsed_seconds": (datetime.fromisoformat(linked_process["first_seen"])
                                    - datetime.fromisoformat(network["first_seen"])).total_seconds(),
            }
        alerts.append(alert)

    # C-03. Отбрасываем неоднозначную атрибуцию в обе стороны.
    matches = []
    for mention in ordered:
        if mention["rule_id"] != "R-05":
            continue
        packet = by_id.get(mention["event_ids"][0])
        if not packet:
            continue
        settings = config["C-03"]
        network = service_match(packet, mention["details"]["cve"], events, settings)
        if not network:
            continue
        for process in ordered:
            if process["rule_id"] != "R-04" or process["detection_id"] in used:
                continue
            child = by_id[process["event_ids"][0]]
            if service_child(network, child, packet, events, settings["window_seconds"]):
                matches.append((mention, process, network))

    for mention, process, network in matches:
        if sum(m is mention or p is process for m, p, _ in matches) != 1:
            continue
        alert = make_alert([mention, process], ["C-03"])
        alert["first_seen"] = network["timestamp"]
        alert["event_ids"] = [network["event_id"], mention["event_ids"][0], process["event_ids"][0]]
        alert["service_evidence"] = {
            "image": PureWindowsPath(network["details"]["Image"]).name,
            "process_id": process_id(network), "process_guid": str(process_guid(network)),
            "network_utc": network["timestamp"], "flow_id": mention["details"]["flow_id"],
            "src_port": network["src_port"], "dst_port": network["dst_port"], "proto": "TCP",
        }
        alerts.append(alert)
        used.update(alert["detection_ids"])

    for item in ordered:
        if item["detection_id"] not in used:
            alert = make_alert([item], [])
            if item["rule_id"] == "R-06":
                packet = by_id[item["event_ids"][0]]
                match = connection_match(item, packet, events, config["C-05"])
                if match:
                    alert["correlations"].append("C-05")
                    alert["evidence"]["C-05"] = "same_connection_process_session"
                    alert.update(connection_evidence=match, event_ids=match["event_ids"],
                                 first_seen=match["first_seen"], sources=["suricata", "sysmon", "windows"])
                    settings = config["C-06"]
                    dns = dns_match(match, events, by_id, settings)
                    if dns:
                        vt, abuse = alert["virustotal"], alert["abuseipdb"]
                        dns["suspected_c2"] = (vt["status"] == abuse["status"] == "available"
                            and (vt.get("malicious") or 0) >= settings["min_vt"]
                            and (abuse.get("abuseConfidenceScore") or 0) >= settings["min_abuse"])
                        alert["correlations"].append("C-06")
                        alert["evidence"]["C-06"] = "periodic_dns_same_process_and_ip"
                        alert["dns_evidence"] = dns
                        alert["event_ids"] = sorted(match["event_ids"] + dns["event_ids"],
                                                    key=lambda k: by_id[k]["timestamp"])
            alerts.append(alert)

    alerts.sort(key=lambda a: a["first_seen"])
    for i, alert in enumerate(alerts, 1):
        alert["incident_id"] = f"INC-{i:06d}"
    return alerts


def make_alert(group, links):
    first = group[0]
    if (first["source"] == "suricata" and first["external_ip"]
            and first["virustotal"]["status"] == "available"):
        links = ["C-01"] + links
    mentions = [d["details"] for d in group if d["rule_id"] == "R-05"]
    return {
        "asset_id": first["asset_id"], "src_ip": first["src_ip"],
        "dst_ip": first["dst_ip"], "external_ip": first["external_ip"],
        "external_role": first["external_role"], "direction": first["direction"],
        "first_seen": min(d["first_seen"] for d in group),
        "last_seen": max(d["last_seen"] for d in group),
        "rule_ids": sorted(d["rule_id"] for d in group),
        "sources": sorted({d["source"] for d in group}),
        "detection_ids": [d["detection_id"] for d in group],
        "event_ids": sorted({k for d in group for k in d["event_ids"]}),
        "correlations": links,
        "evidence": {k: {"C-01": "reputation", "C-02": "same_source_target_time",
                         "C-03": "same_connection_and_parent_process", "C-04": "same_logon_session"}[k] for k in links},
        "virustotal": first["virustotal"], "abuseipdb": first["abuseipdb"],
        "cve_context": [{"cves": ref["cves"], "signature_id": ref["signature_id"],
                         "applicability": ref["applicability"], "exploitation": ref["exploitation"]}
                        for ref in mentions],
        "vulners": [ref["vulners"] for ref in mentions],
    }
