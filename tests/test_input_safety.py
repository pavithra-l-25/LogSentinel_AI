import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import run_pipeline
from logsentinel.parser import parse_lines

KV = "2026-12-01T10:00:00Z result=FAILURE user=bob src_ip={}"
SSH = "{} 10:00:00 h sshd[1]: Failed password for invalid user {} from 1.2.3.4 port 1 ssh2"


def test_invalid_ip_and_date_are_rejected():
    df, bad = parse_lines([KV.format("999.1.1.x"), SSH.format("Feb 30", "a")], 2026)
    assert df.empty and bad == 2


def test_spaced_username_cannot_spoof_source_ip():
    df, _ = parse_lines([SSH.format("Dec 10", "x from 9.9.9.9 port 5")], 2026)
    assert df.src_ip[0] == "1.2.3.4"


@pytest.mark.parametrize("body", ["", "\n".join([KV.format("1.2.3.4")] * 20)])
def test_unusable_input_gives_clear_error(tmp_path, body):
    f = tmp_path / "x.log"
    f.write_text(body)
    with pytest.raises(ValueError, match="No readable|Not enough"):
        run_pipeline.run(str(f), 0.5, db=str(tmp_path / "x.db"), verbose=False)
