import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from logsentinel.parser import parse_lines

LINE = "{} h sshd[1]: Accepted password for a from 1.2.3.4 port 1 ssh2"


def test_year_rollover_and_timezone():
    df, bad = parse_lines([LINE.format("Dec 31 23:59:00"), LINE.format("Jan  1 00:01:00")], 2025, "Asia/Kolkata")
    assert bad == 0 and list(df.timestamp.dt.year) == [2025, 2026]
    assert df.timestamp[1].hour == 0 and df.timestamp[1].utcoffset().total_seconds() == 19800
