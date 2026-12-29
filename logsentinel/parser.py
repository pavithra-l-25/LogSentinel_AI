"""Log parsing: turns raw authentication log lines into a normalised pandas DataFrame.

Supported formats
-----------------
1. LogSentinel key=value format (used by the bundled generator):
   2026-12-01T09:12:44Z host=auth-01 service=sshd result=FAILURE user=alice src_ip=1.2.3.4 country=IN method=password reason=bad_password
2. OpenSSH syslog lines (e.g. the public LogHub "SSH" dataset):
   Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2
   Dec 10 07:08:28 LabSZ sshd[24208]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2

Normalised columns: event_id, timestamp, host, service, user, src_ip, country, result, reason, method, raw
"""
import ipaddress
import re
from datetime import datetime, timezone
from typing import Iterable
from zoneinfo import ZoneInfo

import pandas as pd

COLUMNS = ["event_id", "timestamp", "host", "service", "user", "src_ip", "country",
           "result", "reason", "method", "raw"]

_KV = re.compile(r"(\w+)=(\S+)")
_SSH = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+"
    r"(?:(?P<fail>Failed (?:password|publickey) for (?P<inv>invalid user )?(?P<fuser>.+) from (?P<fip>\S+) port \d+(?: ssh\d)?\s*$)"
    r"|(?P<ok>Accepted (?P<meth>\w+) for (?P<ouser>\S+) from (?P<oip>\S+) port \d+))"
)


def _parse_kv(line: str):
    head, _, rest = line.partition(" ")
    try:
        ts = datetime.strptime(head, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    kv = dict(_KV.findall(rest))
    if "user" not in kv or "src_ip" not in kv or "result" not in kv:
        return None
    return {
        "timestamp": ts, "host": kv.get("host", "unknown"), "service": kv.get("service", "auth"),
        "user": kv["user"], "src_ip": kv["src_ip"], "country": kv.get("country", "UNK"),
        "result": kv["result"].upper(), "reason": kv.get("reason", "ok" if kv["result"].upper() == "SUCCESS" else "unknown"),
        "method": kv.get("method", "password"),
    }


def _parse_sshd(line: str, year: int, zone):
    m = _SSH.match(line)
    if not m:
        return None
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S").replace(tzinfo=zone)
    if m["fail"]:
        return {"timestamp": ts, "host": m["host"], "service": "sshd", "user": m["fuser"], "src_ip": m["fip"],
                "country": "UNK", "result": "FAILURE",
                "reason": "unknown_user" if m["inv"] else "bad_password", "method": "password"}
    return {"timestamp": ts, "host": m["host"], "service": "sshd", "user": m["ouser"], "src_ip": m["oip"],
            "country": "UNK", "result": "SUCCESS", "reason": "ok", "method": m["meth"]}


_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _month(line):
    m = _SSH.match(line)
    return _MONTHS.index(m["mon"]) + 1 if m and m["mon"] in _MONTHS else None


def _first_year(lines, now):
    """Syslog has no year. Lines are in time order and the last one is not in the future."""
    stamps = [(m, int(_SSH.match(x)["day"])) for x in lines if (m := _month(x))]
    if not stamps:
        return now.year
    months = [m for m, _ in stamps]
    rollovers = sum(a - b > 6 for a, b in zip(months, months[1:]))
    end = now.year - (stamps[-1] > (now.month, now.day + 1))
    return end - rollovers


def parse_lines(lines: Iterable[str], default_year: int = None, tz: str = "UTC"):
    """Parse raw lines. Returns (DataFrame, number_of_unparsed_lines). event_id = 1-based line number.

    tz is the time zone of the server that wrote the log; all timestamps are returned in it.
    default_year is the year of the first syslog line (worked out from today's date if omitted).
    """
    lines = list(lines)
    zone = ZoneInfo(tz)
    year = default_year or _first_year(lines, datetime.now(zone))
    previous = None
    rows, bad = [], 0
    for n, line in enumerate(lines, start=1):
        line = line.rstrip("\n")
        if not line.strip():
            continue
        month = _month(line)
        if month:
            if previous and previous - month > 6:  # December -> January
                year += 1
            previous = month
        try:
            rec = _parse_kv(line) or _parse_sshd(line, year, zone)
            if rec:
                ipaddress.ip_address(rec["src_ip"])
                if rec["result"] not in ("SUCCESS", "FAILURE"):
                    rec = None
        except ValueError:  # impossible date or invalid IP address
            rec = None
        if rec is None:
            bad += 1
            continue
        rec["event_id"], rec["raw"] = n, line
        rows.append(rec)
    df = pd.DataFrame(rows, columns=COLUMNS)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True).dt.tz_convert(tz)
        df = df.sort_values(["timestamp", "event_id"]).reset_index(drop=True)
    return df, bad


def parse_file(path: str, default_year: int = None, tz: str = "UTC"):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return parse_lines(fh, default_year, tz)
