"""
THREAT FEED SCRAPER
===================
Pobiera publiczne, darmowe feedy reputacji IP (bez kluczy API)
i zapisuje nowe zagrozenia do bazy danych (SQLite lub PostgreSQL).
"""

from contextlib import closing
from datetime import datetime, timezone
import ipaddress
import logging
import os
import requests

from db_manager import DBManager

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ThreatScraper")

ORACLE_HONEYPOT_URL = os.environ.get(
    "ORACLE_HONEYPOT_FEED_URL",
    "http://152.70.187.219:5000/api/anomalies",
).strip()

ORACLE_SERVICE_MAP = {
    "telnet": ("TELNET_BRUTE", 23, "HIGH", 0.90),
    "smb": ("SMB_SCAN", 445, "CRITICAL", 0.95),
    "ssh": ("SSH_BRUTE_FORCE", 22, "HIGH", 0.90),
    "rdp": ("RDP_BRUTE_FORCE", 3389, "HIGH", 0.90),
    "https": ("WEB_EXPLOIT", 443, "HIGH", 0.90),
    "http": ("WEB_EXPLOIT", 80, "HIGH", 0.90),
}

PUBLIC_THREAT_FEEDS = [
    {
        "name": "feodotracker",
        "kind": "text_ip_list",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "threat_type": "MALWARE_C2",
        "severity": "CRITICAL",
        "score": 0.95,
        "dst_port": 443,
        "description": "Abuse.ch Feodo Tracker botnet C2 IP",
    },
    {
        "name": "emerging_threats",
        "kind": "text_ip_list",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "threat_type": "COMPROMISED_IP",
        "severity": "HIGH",
        "score": 0.85,
        "dst_port": 80,
        "description": "Emerging Threats compromised host IP",
    },
    {
        "name": "blocklist_de_ssh",
        "kind": "text_ip_list",
        "url": "https://lists.blocklist.de/lists/ssh.txt",
        "threat_type": "SSH_BRUTE_FORCE",
        "severity": "HIGH",
        "score": 0.82,
        "dst_port": 22,
        "description": "Blocklist.de active SSH attacker IP",
    },
]
if ORACLE_HONEYPOT_URL:
    PUBLIC_THREAT_FEEDS.append(
        {
            "name": "oracle_honeypot",
            "kind": "oracle_json",
            "url": ORACLE_HONEYPOT_URL,
            "timeout": (5.0, 20.0),
        }
    )


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, str(default))))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return max(1.0, float(os.environ.get(name, str(default))))
    except ValueError:
        return default


class ThreatFeedScraper:
    """Fetches public IP blocklists and persists unique daily entries."""

    def __init__(
        self,
        db_path: str = "data/cyber_shield.db",
        db: DBManager | None = None,
        max_per_feed: int | None = None,
        timeout: float | None = None,
        feeds: list[dict] | None = None,
    ):
        self.db = db if db is not None else DBManager(db_path=db_path)
        self.max_per_feed = (
            max_per_feed if max_per_feed is not None else _env_int("FEED_MAX_PER_SOURCE", 100)
        )
        self.timeout = (
            timeout if timeout is not None else _env_float("FEED_REQUEST_TIMEOUT", 8.0)
        )
        self.feeds = feeds if feeds is not None else PUBLIC_THREAT_FEEDS
        self.stats = self._empty_stats()

    @staticmethod
    def _empty_stats() -> dict:
        return {
            "scraped": 0,
            "new": 0,
            "skipped_existing": 0,
            "errors": 0,
            "by_feed": {},
        }

    @staticmethod
    def _parse_global_ip(raw_ip: str) -> str | None:
        """Validate and normalize a single publicly routable IP address."""
        if not raw_ip:
            return None
        try:
            ip_obj = ipaddress.ip_address(str(raw_ip).strip())
        except ValueError:
            return None
        return str(ip_obj) if ip_obj.is_global else None

    @classmethod
    def _parse_ip_list(cls, raw_text: str) -> list[str]:
        """Extract unique, publicly routable IP addresses from a line-based feed."""
        ips: list[str] = []
        seen: set[str] = set()
        for raw_line in raw_text.splitlines():
            line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
            ip_str = cls._parse_global_ip(line)
            if ip_str and ip_str not in seen:
                seen.add(ip_str)
                ips.append(ip_str)
        return ips

    @classmethod
    def _parse_oracle_anomalies(cls, payload: dict) -> list[dict]:
        """Extract confirmed (label == 1) global-IP honeypot hits from Oracle JSON."""
        entries: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for item in payload.get("data") or []:
            if item.get("label") != 1:
                continue
            ip_str = cls._parse_global_ip(item.get("src_ip", ""))
            if not ip_str:
                continue
            raw_desc = str(item.get("description") or "Honeypot hit").strip()
            desc_lower = raw_desc.lower()
            threat_type, dst_port, severity, score = ("HONEYPOT_HIT", None, "HIGH", 0.90)
            for token, meta in ORACLE_SERVICE_MAP.items():
                if token in desc_lower:
                    threat_type, dst_port, severity, score = meta
                    break
            key = (ip_str, threat_type)
            if key in seen:
                continue
            seen.add(key)
            country = str(item.get("country_code") or "").strip()
            suffix = f", {country}" if country else ""
            entries.append(
                {
                    "ip": ip_str,
                    "threat_type": threat_type,
                    "dst_port": dst_port,
                    "severity": severity,
                    "score": score,
                    "description": f"CyberShield Oracle Honeypot ({raw_desc}{suffix})",
                }
            )
        return entries

    def _db_target_label(self) -> str:
        if self.db.is_postgres:
            return "postgresql"
        db_path = getattr(self.db, "db_path", None)
        return os.path.abspath(db_path) if db_path else "unknown"

    def _get_today_existing_keys(self) -> set[tuple[str, str]]:
        """Return (src_ip, type) pairs already stored for the current UTC day."""
        try:
            with closing(self.db._get_conn()) as conn:
                cursor = conn.cursor()
                if self.db.is_postgres:
                    cursor.execute(
                        "SELECT DISTINCT src_ip, type FROM anomalies WHERE timestamp >= CURRENT_DATE"
                    )
                else:
                    cursor.execute(
                        "SELECT DISTINCT src_ip, type FROM anomalies "
                        "WHERE strftime('%Y-%m-%d', timestamp) = date('now')"
                    )
                return {(str(row[0]), str(row[1])) for row in cursor.fetchall()}
        except Exception as err:
            logger.warning(f"Failed to query existing daily anomalies: {err}")
            return set()

    def _count_total_anomalies(self) -> int | None:
        """Count total rows in anomalies on a fresh connection."""
        try:
            with closing(self.db._get_conn()) as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT COUNT(*) FROM anomalies")
                row = cursor.fetchone()
                return int(row[0]) if row else 0
        except Exception as err:
            logger.warning(f"Failed to count total anomalies: {err}")
            return None

    def _insert_records(self, records: list[tuple]) -> int:
        """Batch-insert anomaly tuples into SQLite or PostgreSQL."""
        if not records:
            return 0
        placeholders = (
            "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s"
            if self.db.is_postgres
            else "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?"
        )
        query = (
            "INSERT INTO anomalies "
            "(timestamp, src_ip, dst_ip, dst_port, protocol, type, severity, "
            "score, bytes_transferred, description, label) "
            f"VALUES ({placeholders})"
        )
        with closing(self.db._get_conn()) as conn:
            try:
                cursor = conn.cursor()
                cursor.executemany(query, records)
                raw_rowcount = cursor.rowcount
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        affected = raw_rowcount if raw_rowcount is not None and raw_rowcount >= 0 else len(records)
        logger.info(
            "Batch insert committed: pid=%s, attempted=%s, rowcount=%s, db_target=%s",
            os.getpid(),
            len(records),
            raw_rowcount,
            self._db_target_label(),
        )
        return affected

    def _fetch_feed(self, feed: dict) -> list[dict]:
        """Download and normalize entries for any configured feed type."""
        feed_timeout = feed.get("timeout")
        req_timeout = feed_timeout if feed_timeout is not None else self.timeout
        resp = requests.get(
            feed["url"],
            timeout=req_timeout,
            headers={"User-Agent": "CyberShield-ThreatScraper/1.0"},
        )
        resp.raise_for_status()
        if feed.get("kind") == "oracle_json":
            return self._parse_oracle_anomalies(resp.json())
        return [
            {
                "ip": ip_str,
                "threat_type": feed["threat_type"],
                "dst_port": feed.get("dst_port"),
                "severity": feed["severity"],
                "score": feed["score"],
                "description": feed["description"],
            }
            for ip_str in self._parse_ip_list(resp.text)
        ]

    def scrape_all(self) -> dict:
        """Fetch all configured feeds and persist unique entries for today."""
        logger.info("Starting public threat feed refresh...")
        self.stats = self._empty_stats()
        existing_today = self._get_today_existing_keys()
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        pending_records: list[tuple] = []

        for feed in self.feeds:
            name = feed["name"]
            try:
                all_entries = self._fetch_feed(feed)
            except Exception as err:
                self.stats["errors"] += 1
                self.stats["by_feed"][name] = {
                    "status": "error",
                    "error": str(err),
                    "fetched": 0,
                    "inserted": 0,
                }
                logger.warning(f"Feed '{name}' failed: {err}")
                continue

            selected = all_entries[: self.max_per_feed] if self.max_per_feed else all_entries
            self.stats["scraped"] += len(all_entries)

            inserted_for_feed = 0
            skipped_for_feed = 0

            for entry in selected:
                key = (entry["ip"], entry["threat_type"])
                if key in existing_today:
                    skipped_for_feed += 1
                    continue
                existing_today.add(key)
                pending_records.append(
                    (
                        now_str,
                        entry["ip"],
                        "10.0.0.1",
                        entry.get("dst_port"),
                        "TCP",
                        entry["threat_type"],
                        entry["severity"],
                        entry["score"],
                        0,
                        entry["description"],
                        1,
                    )
                )
                inserted_for_feed += 1

            self.stats["skipped_existing"] += skipped_for_feed
            self.stats["by_feed"][name] = {
                "status": "ok",
                "fetched": len(all_entries),
                "selected": len(selected),
                "inserted": inserted_for_feed,
                "skipped_existing": skipped_for_feed,
            }

        try:
            inserted_count = self._insert_records(pending_records)
            self.stats["new"] = inserted_count
        except Exception as err:
            self.stats["errors"] += 1
            logger.error(f"Batch insert failed: {err}")
            for feed_info in self.stats["by_feed"].values():
                if feed_info.get("status") == "ok":
                    feed_info["inserted"] = 0

        db_total_after = self._count_total_anomalies()
        self.stats["db_total_after"] = db_total_after

        logger.info(
            "Feed refresh complete: pid=%s, db_target=%s, scraped=%s, new=%s, skipped=%s, errors=%s, db_total_after=%s",
            os.getpid(),
            self._db_target_label(),
            self.stats["scraped"],
            self.stats["new"],
            self.stats["skipped_existing"],
            self.stats["errors"],
            db_total_after,
        )
        return self.stats


if __name__ == "__main__":
    scraper = ThreatFeedScraper()
    result = scraper.scrape_all()
    print(result)
