"""Run the thinned zte-pond init handler against fake services in a private directory."""
from pathlib import Path
import os
import subprocess


def verify_manager(work: Path, init: Path):
    subprocess.run(["sh", "-n", init], check=True)
    raw = init.read_text(encoding="utf-8")
    assert "pgrep -f" not in raw, "zte-pond.init must not use pgrep -f"
    assert "/usr/sbin/zte-pon-mgr prepare-start" in raw
    assert "/usr/sbin/zte-pon-mgr apply" in raw

    source = raw.replace("/usr/sbin/zte-pon-mgr", "./helper")
    source = source.replace("/var/run", "./run")
    harness_footer = """
procd_add_config_trigger() { echo "trigger $*"; }
procd_add_reload_trigger() { echo "fallback $*"; }
procd_open_instance() { echo "open"; }
procd_set_param() { echo "param $*"; }
procd_close_instance() { echo "close"; }
restart() { echo "restart"; }
"""
    (work / "init").write_text(source + harness_footer + "\nservice_triggers\nstart_service\n", encoding="utf-8")
    (work / "helper_calls").write_text("", encoding="utf-8")

    # 1. Without zte-pon-mgr: fallback reload trigger, direct procd spawn
    if (work / "helper").exists():
        (work / "helper").unlink()
    out_no_mgr = subprocess.check_output(["sh", "init"], cwd=work, text=True)
    assert "fallback pon" in out_no_mgr and "open" in out_no_mgr and "close" in out_no_mgr

    # 2. With zte-pon-mgr present: config.change trigger + prepare-start outcomes (0=start, 2=skip, 1=fail)
    (work / "helper").write_text(
        '#!/bin/sh\necho "$*" >> helper_calls\nexit "${HELPER_RC:-0}"\n',
        encoding="utf-8",
    )
    (work / "helper").chmod(0o700)

    # 2a. prepare-start returns 0 -> starts zte-pond procd instance
    (work / "helper_calls").write_text("", encoding="utf-8")
    out_ok = subprocess.check_output(
        ["sh", "init"],
        cwd=work,
        text=True,
        env=dict(os.environ, HELPER_RC="0", ZTE_PON_ALREADY_APPLIED="0"),
    )
    assert "trigger config.change pon ./helper apply" in out_ok
    assert "open" in out_ok and "close" in out_ok
    assert (work / "helper_calls").read_text(encoding="utf-8").strip() == "prepare-start"

    # 2b. ZTE_PON_ALREADY_APPLIED=1 -> skips prepare-start (deadlock-free) and starts zte-pond
    (work / "helper_calls").write_text("", encoding="utf-8")
    out_already = subprocess.check_output(
        ["sh", "init"],
        cwd=work,
        text=True,
        env=dict(os.environ, HELPER_RC="8", ZTE_PON_ALREADY_APPLIED="1"),
    )
    assert "trigger config.change pon ./helper apply" in out_already
    assert "open" in out_already and "close" in out_already
    assert (work / "helper_calls").read_text(encoding="utf-8") == ""

    # 2c. prepare-start returns 2 (disabled / non-PON) -> exits 0 WITHOUT spawning zte-pond
    (work / "helper_calls").write_text("", encoding="utf-8")
    out_skip = subprocess.check_output(
        ["sh", "init"],
        cwd=work,
        text=True,
        env=dict(os.environ, HELPER_RC="2", ZTE_PON_ALREADY_APPLIED="0"),
    )
    assert "open" not in out_skip
    assert (work / "helper_calls").read_text(encoding="utf-8").strip() == "prepare-start"

    # 2d. prepare-start returns 1 (e.g. N6 calibration failure) -> returns 1 WITHOUT spawning zte-pond
    (work / "helper_calls").write_text("", encoding="utf-8")
    fail = subprocess.run(
        ["sh", "init"],
        cwd=work,
        capture_output=True,
        text=True,
        env=dict(os.environ, HELPER_RC="1", ZTE_PON_ALREADY_APPLIED="0"),
    )
    assert fail.returncode == 1 and "open" not in fail.stdout

    # 3. reload_service delegates to `zte-pon-mgr apply`
    (work / "init_reload").write_text(source + harness_footer + "\nreload_service\n", encoding="utf-8")
    (work / "helper_calls").write_text("", encoding="utf-8")
    subprocess.run(
        ["sh", "init_reload"],
        cwd=work,
        check=True,
        env=dict(os.environ, HELPER_RC="0"),
    )
    assert (work / "helper_calls").read_text(encoding="utf-8").strip() == "apply"

    print("PASS: zte-pond.init single procd trigger, prepare-start skip/fail/ready, and already-applied startup")
