def check_ru_tcp(host, port):
    """Возвращает (ok_bool_or_None, avg_ru_ping_ms_or_None) через check-host.net."""
    global _RU_FAILS, _RU_DISABLED

    if not RU_CHECK_ENABLED:
        return None, None
    hostport = f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"
    with _RU_LOCK:
        if _RU_DISABLED:
            return None, None
        if hostport in _RU_CACHE:
            return _RU_CACHE[hostport]

    nodes = _get_ru_nodes()
    if not nodes:
        return None, None

    params = [("host", hostport)] + [("node", n) for n in nodes]
    rid = None
    for attempt in range(2):
        try:
            r = requests.get(
                f"{CHECK_HOST_API}/check-tcp",
                params=params,
                headers={"Accept": "application/json"},
                timeout=12,
            )
            if r.status_code == 429:
                time.sleep(2.5 * (attempt + 1))
                continue
            if r.status_code == 200:
                rid = (r.json() or {}).get("request_id")
                if rid:
                    break
        except Exception:
            time.sleep(1.0)

    if not rid:
        with _RU_LOCK:
            _RU_FAILS += 1
            if _RU_FAILS >= 6:
                _RU_DISABLED = True
        return None, None

    deadline = time.time() + RU_WAIT_SECONDS
    time.sleep(1.2)
    last_res = {}
    while time.time() < deadline:
        try:
            rr = requests.get(
                f"{CHECK_HOST_API}/check-result/{rid}",
                headers={"Accept": "application/json"},
                timeout=10,
            )
            if rr.status_code == 200:
                last_res = rr.json() or {}
        except Exception:
            pass

        pings = []
        answered = 0
        for _node, val in last_res.items():
            if val is None:
                continue
            answered += 1
            try:
                item = val[0]
                if isinstance(item, dict) and "time" in item and "error" not in item:
                    pings.append(float(item["time"]) * 1000.0)
            except Exception:
                continue

        if len(pings) >= RU_MIN_OK:
            avg_ms = sum(pings) / len(pings)
            passed = True if not RU_MAX_TCP_MS else (avg_ms <= RU_MAX_TCP_MS)
            with _RU_LOCK:
                _RU_FAILS = 0
                _RU_CACHE[hostport] = (passed, round(avg_ms, 1))
            return passed, round(avg_ms, 1)

        pending = max(0, len(nodes) - answered)
        if answered > 0 and len(pings) + pending < RU_MIN_OK:
            with _RU_LOCK:
                _RU_FAILS = 0
                _RU_CACHE[hostport] = (False, None)
            return False, None

        if pending == 0 and answered > 0:
            passed = len(pings) >= min(RU_MIN_OK, answered)
            avg_ms = (sum(pings) / len(pings)) if pings else None
            if passed and RU_MAX_TCP_MS and avg_ms is not None and avg_ms > RU_MAX_TCP_MS:
                passed = False
            with _RU_LOCK:
                _RU_FAILS = 0
                _RU_CACHE[hostport] = (passed, round(avg_ms, 1) if avg_ms is not None else None)
            return passed, (round(avg_ms, 1) if avg_ms is not None else None)

        time.sleep(RU_POLL_INTERVAL)

    with _RU_LOCK:
        _RU_CACHE[hostport] = (None, None)
    return None, None
