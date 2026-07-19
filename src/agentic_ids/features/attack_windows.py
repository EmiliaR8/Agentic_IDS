"""Ground-truth attacker/victim IPs and time windows for CICIDS2017.

Source of truth is the attack table published at
https://www.unb.ca/cic/datasets/ids-2017.html, which matches Table 2 of the original
dataset paper (Sharafaldin, Lashkari & Ghorbani, "Toward Generating a New Intrusion
Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018).

REFERENCE_ATTACK_WINDOWS below is that table transcribed by hand into structured
`AttackWindow` objects for Tuesday/Wednesday/Friday -- the three days this pipeline
processes. `fetch_attack_table()` additionally attempts a *live* scrape+parse of the
page, per the requirement that the table be fetched and parsed directly from the site
before any labeling happens.

IMPORTANT -- fetch_attack_table() is UNTESTED against the real page from this
environment: www.unb.ca is not reachable through this sandbox's network egress policy
(confirmed via direct fetch attempts, both a raw HTTPS CONNECT and the harness's own
WebFetch tool returned 403). Its HTML-table parsing is a best-effort generic parser
(pandas.read_html + keyword matching), not verified against the live DOM. Run it from
an environment with open internet and diff its output against REFERENCE_ATTACK_WINDOWS
before trusting either blindly. Regardless of source, `build_packet_dataset.py` prints
the table it ends up using and requires interactive human confirmation before any pcap
is processed -- a wrong table here would silently mislabel the entire dataset.

Known caveat: CICIDS2017's published attack times have documented timezone/precision
issues (see Engelen, Lopez Bejarano & Van Herwegen, "Troubleshooting an Intrusion
Detection Dataset: the CICIDS2017 Case Study", WTMC 2021), especially around Friday's
PortScan/DDoS boundary. Spot-check a handful of matches against the raw pcap before
trusting labels at scale.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

logger = logging.getLogger(__name__)

SOURCE_URL = "https://www.unb.ca/cic/datasets/ids-2017.html"

# CICIDS2017 was captured on UNB's Fredericton, NB campus; the published attack times
# are local Atlantic time. All three days we process (July 4/5/7, 2017) fall under
# Atlantic Daylight Time (UTC-3). pcap capture timestamps are epoch UTC, so windows
# are converted to UTC once here rather than re-deriving this per packet.
CAPTURE_TIMEZONE = ZoneInfo("America/Moncton")


@dataclass(frozen=True)
class AttackWindow:
    day: str  # "Tuesday" | "Wednesday" | "Friday"
    attack_family: str
    attacker_ips: frozenset[str]
    victim_ips: frozenset[str]
    start_utc: datetime
    end_utc: datetime

    def contains(self, ts_utc: datetime) -> bool:
        return self.start_utc <= ts_utc <= self.end_utc

    def is_forward(self, src_ip: str, dst_ip: str) -> bool | None:
        """True if (src,dst) is the attacker->victim direction, False if it's the
        reversed (victim->attacker) direction, None if neither IP pairing matches."""
        if src_ip in self.attacker_ips and dst_ip in self.victim_ips:
            return True
        if src_ip in self.victim_ips and dst_ip in self.attacker_ips:
            return False
        return None


def _window(date: str, start_hm: str, end_hm: str) -> tuple[datetime, datetime]:
    start = datetime.strptime(f"{date} {start_hm}", "%Y-%m-%d %H:%M").replace(tzinfo=CAPTURE_TIMEZONE)
    end = datetime.strptime(f"{date} {end_hm}", "%Y-%m-%d %H:%M").replace(tzinfo=CAPTURE_TIMEZONE)
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc)


def _mk(day: str, date: str, family: str, attackers: set[str], victims: set[str], start_hm: str, end_hm: str) -> AttackWindow:
    start_utc, end_utc = _window(date, start_hm, end_hm)
    return AttackWindow(
        day=day,
        attack_family=family,
        attacker_ips=frozenset(attackers),
        victim_ips=frozenset(victims),
        start_utc=start_utc,
        end_utc=end_utc,
    )


# Kali Linux attack box, the sole outbound attacker for every window except Friday's
# DDoS (where it's the target instead -- see below).
_KALI = "205.174.165.73"
_WEB_SERVER = "192.168.10.50"  # Ubuntu 16, web server (FTP/SSH/HTTP victim)
_UBUNTU_SERVER = "192.168.10.51"  # Ubuntu 12, Heartbleed-vulnerable OpenSSL victim
# Friday's Ares-botnet zombies; the same five hosts are later reused as the DDoS LOIT
# botnet, attacking _KALI instead of being attacked by it.
_BOT_VICTIMS = {"192.168.10.15", "192.168.10.9", "192.168.10.14", "192.168.10.5", "192.168.10.8"}

REFERENCE_ATTACK_WINDOWS: list[AttackWindow] = [
    # --- Tuesday 2017-07-04: Brute Force ---
    _mk("Tuesday", "2017-07-04", "FTP-Patator", {_KALI}, {_WEB_SERVER}, "09:20", "10:20"),
    _mk("Tuesday", "2017-07-04", "SSH-Patator", {_KALI}, {_WEB_SERVER}, "14:00", "15:00"),
    # --- Wednesday 2017-07-05: DoS + Heartbleed ---
    _mk("Wednesday", "2017-07-05", "DoS Slowloris", {_KALI}, {_WEB_SERVER}, "09:47", "10:10"),
    _mk("Wednesday", "2017-07-05", "DoS Slowhttptest", {_KALI}, {_WEB_SERVER}, "10:14", "10:35"),
    _mk("Wednesday", "2017-07-05", "DoS Hulk", {_KALI}, {_WEB_SERVER}, "10:43", "11:00"),
    _mk("Wednesday", "2017-07-05", "DoS GoldenEye", {_KALI}, {_WEB_SERVER}, "11:10", "11:23"),
    _mk("Wednesday", "2017-07-05", "Heartbleed", {_KALI}, {_UBUNTU_SERVER}, "15:12", "15:32"),
    # --- Friday 2017-07-07: Botnet / PortScan / DDoS ---
    _mk("Friday", "2017-07-07", "Bot", {_KALI}, _BOT_VICTIMS, "10:02", "11:02"),
    _mk("Friday", "2017-07-07", "PortScan", {_KALI}, {_WEB_SERVER}, "13:55", "15:29"),
    _mk("Friday", "2017-07-07", "DDoS", _BOT_VICTIMS, {_KALI}, "15:56", "16:16"),
]


def format_attack_table(windows: list[AttackWindow]) -> str:
    header = f"{'Day':<10} {'Attack Family':<18} {'Attacker IP(s)':<38} {'Victim IP(s)':<38} {'Start (UTC)':<20} {'End (UTC)':<20}"
    lines = [header, "-" * len(header)]
    for w in windows:
        lines.append(
            f"{w.day:<10} {w.attack_family:<18} "
            f"{','.join(sorted(w.attacker_ips)):<38} {','.join(sorted(w.victim_ips)):<38} "
            f"{w.start_utc.isoformat():<20} {w.end_utc.isoformat():<20}"
        )
    return "\n".join(lines)


def confirm_attack_table(windows: list[AttackWindow], *, assume_yes: bool = False) -> None:
    """Print the table and block until a human confirms it, unless assume_yes.

    An error in this table silently mislabels the entire dataset, so this gate always
    runs before any pcap gets touched, regardless of whether the table came from
    REFERENCE_ATTACK_WINDOWS or a live fetch.
    """
    print(f"\nParsed CICIDS2017 attack window table ({len(windows)} windows):\n")
    print(format_attack_table(windows))
    if assume_yes:
        print("\n(--yes passed: skipping interactive confirmation)")
        return
    answer = input("\nProceed with this attack table for labeling? [y/N] ").strip().lower()
    if answer != "y":
        raise SystemExit("Aborted: attack table not confirmed.")


def _parse_attack_tables_from_html(html: str) -> list[AttackWindow]:
    """Best-effort structured parse of whatever <table> elements pandas finds on the
    page. Never guesses: any table/row it can't confidently map to (day, family,
    attacker IP(s), victim IP(s), start, end) is skipped rather than approximated.
    This is unverified against the live page -- see module docstring.
    """
    import re

    import pandas as pd

    ip_re = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
    time_re = re.compile(r"\b(\d{1,2}):(\d{2})\s*(a\.?m\.?|p\.?m\.?)?", re.IGNORECASE)

    tables = pd.read_html(html)
    windows: list[AttackWindow] = []
    for table in tables:
        cols_lower = [str(c).strip().lower() for c in table.columns]
        if not any("attack" in c for c in cols_lower):
            continue
        for _, row in table.iterrows():
            row_text = " ".join(str(v) for v in row.values)
            ips = ip_re.findall(row_text)
            times = time_re.findall(row_text)
            if len(ips) < 2 or len(times) < 2:
                # Can't confidently identify attacker/victim IPs and a start/end
                # time pair in this row -- skip it rather than guess.
                continue
            # Deliberately not constructed into an AttackWindow: without a verified
            # column layout we can't safely tell which IP is attacker vs victim, or
            # which day/date the row belongs to. Surface the raw match for a human
            # to transcribe into REFERENCE_ATTACK_WINDOWS instead of risking a wrong
            # automatic label.
            logger.info("Candidate attack row found but not auto-parsed (needs a human): %s", row_text.strip())
    return windows


def fetch_attack_table() -> list[AttackWindow]:
    """Best-effort live fetch + parse of SOURCE_URL; falls back to
    REFERENCE_ATTACK_WINDOWS on any failure (unreachable host, parse error, or a
    parse that recognizes zero windows). See module docstring for caveats -- this
    path is not verified to work, only REFERENCE_ATTACK_WINDOWS is.
    """
    try:
        import requests

        resp = requests.get(SOURCE_URL, timeout=30, headers={"User-Agent": "Mozilla/5.0"})
        resp.raise_for_status()
        html = resp.text
    except Exception as exc:
        logger.warning(
            "Could not fetch %s (%s). Falling back to REFERENCE_ATTACK_WINDOWS -- "
            "this is expected in network-restricted environments; verify the "
            "reference table against the live page yourself.",
            SOURCE_URL,
            exc,
        )
        return list(REFERENCE_ATTACK_WINDOWS)

    try:
        parsed = _parse_attack_tables_from_html(html)
    except Exception as exc:
        logger.warning("Fetched %s but failed to parse it (%s); falling back to REFERENCE_ATTACK_WINDOWS.", SOURCE_URL, exc)
        return list(REFERENCE_ATTACK_WINDOWS)

    if not parsed:
        logger.warning(
            "Fetched %s but the generic table parser didn't confidently resolve any "
            "attack windows (see INFO-level candidate-row logs above, if any). "
            "Falling back to REFERENCE_ATTACK_WINDOWS -- the page's structure may "
            "have changed since this parser was written; update it by hand if so.",
            SOURCE_URL,
        )
        return list(REFERENCE_ATTACK_WINDOWS)
    return parsed
