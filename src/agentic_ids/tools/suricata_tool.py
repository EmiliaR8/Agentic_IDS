"""Deterministic signature-based scanning via Suricata.

This is the "cheap, deterministic tool" the LLM orchestrator is instructed
to reach for first (see orchestrator/system_prompt.py) before considering
any learned model. It runs Suricata in offline pcap-replay mode against a
given ruleset and returns the alerts it raised -- no packet-content
reasoning happens in the LLM itself.
"""

import json
import logging
import subprocess
import tempfile
from pathlib import Path

from .alert import Alert

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CONFIG_PATH = _REPO_ROOT / "config" / "suricata.yaml"
DEFAULT_RULES_DIR = _REPO_ROOT / "config" / "rules"

SURICATA_BINARY = "suricata"


class SuricataError(RuntimeError):
    pass


def _find_binary() -> str:
    import shutil

    path = shutil.which(SURICATA_BINARY)
    if path is None:
        raise SuricataError(
            "suricata binary not found on PATH. Install it (e.g. `apt-get install suricata`) "
            "before using this tool."
        )
    return path


def run_suricata(
    pcap_path: str | Path,
    rules_path: str | Path = DEFAULT_RULES_DIR,
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    timeout_seconds: float = 300.0,
) -> list[Alert]:
    """Run Suricata against `pcap_path` and return the alerts it raised.

    `rules_path` may be a directory (all *.rules files inside are loaded,
    via a default-rule-path override) or a single .rules file (loaded
    exclusively via `-S`, ignoring config-declared rule-files).
    """
    binary = _find_binary()
    pcap_path = Path(pcap_path)
    rules_path = Path(rules_path)
    config_path = Path(config_path)

    if not pcap_path.exists():
        raise SuricataError(f"pcap not found: {pcap_path}")
    if not rules_path.exists():
        raise SuricataError(f"rules path not found: {rules_path}")

    with tempfile.TemporaryDirectory(prefix="suricata_run_") as log_dir:
        cmd = [
            binary,
            "-r",
            str(pcap_path),
            "-c",
            str(config_path),
            "-l",
            log_dir,
            "-k",
            "none",
            "--runmode=single",
        ]
        if rules_path.is_dir():
            cmd += ["--set", f"default-rule-path={rules_path}"]
        else:
            cmd += ["-S", str(rules_path)]

        logger.info("Running: %s", " ".join(cmd))
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)
        if result.returncode != 0:
            raise SuricataError(
                f"suricata exited {result.returncode}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )

        eve_path = Path(log_dir) / "eve.json"
        if not eve_path.exists():
            logger.warning("suricata produced no eve.json (no traffic parsed?)")
            return []

        alerts = []
        with eve_path.open() as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                event = json.loads(line)
                if event.get("event_type") != "alert":
                    continue
                alert = event["alert"]
                alerts.append(
                    Alert(
                        timestamp=event["timestamp"],
                        src_ip=event["src_ip"],
                        src_port=int(event.get("src_port", 0)),
                        dest_ip=event["dest_ip"],
                        dest_port=int(event.get("dest_port", 0)),
                        protocol=event["proto"],
                        signature_id=alert["signature_id"],
                        signature=alert["signature"],
                        category=alert.get("category", ""),
                        severity=int(alert.get("severity", 0)),
                        action=alert.get("action", "allowed"),
                        app_proto=event.get("app_proto"),
                    )
                )
        return alerts
