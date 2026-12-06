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

PUBLIC_THREAT_FEEDS = [
    {
        "name": "feodotracker",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "threat_type": "MALWARE_C2",
        "severity": "CRITICAL",
        "score": 0.95,
        "dst_port": 443,
        "description": "Abuse.ch Feodo Tracker botnet C2 IP",
    },
    {
        "name": "emerging_threats",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "threat_type": "COMPROMISED_IP",
        "severity": "HIGH",
        "score": 0.85,
        "dst_port": 80,
        "description": "Emerging Threats compromised host IP",
    },
    {
        "name": "blocklist_de_ssh",
        "url": "https://lists.blocklist.de/lists/ssh.txt",
        "threat_type": "SSH_BRUTE_FORCE",
        "severity": "HIGH",
        "score": 0.82,
        "dst_port": 22,
        "description": "Blocklist.de active SSH attacker IP",
    },
]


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
    def _parse_ip_list(raw_text: str) -> list[str]:
        """Extract unique, publicly routable IP addresses from a line-based feed."""
        ips: list[str] = []
        seen: set[str] = set()
        for raw_line in raw_text.splitlines():
            line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
            if not line:
                continue
            try:
                ip_obj = ipaddress.ip_address(line)
            except ValueError:
                continue
            if not ip_obj.is_global:
                continue
            ip_str = str(ip_obj)
            if ip_str not in seen:
                seen.add(ip_str)
                ips.append(ip_str)
        return ips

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

    def _fetch_feed(self, feed: dict) -> list[str]:
        """Download and parse a single public threat feed with strict timeout."""
        resp = requests.get(
            feed["url"],
            timeout=self.timeout,
            headers={"User-Agent": "CyberShield-ThreatScraper/1.0"},
        )
        resp.raise_for_status()
        return self._parse_ip_list(resp.text)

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
                all_ips = self._fetch_feed(feed)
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

            selected_ips = all_ips[: self.max_per_feed] if self.max_per_feed else all_ips
            self.stats["scraped"] += len(all_ips)

            inserted_for_feed = 0
            skipped_for_feed = 0
            threat_type = feed["threat_type"]

            for ip_str in selected_ips:
                key = (ip_str, threat_type)
                if key in existing_today:
                    skipped_for_feed += 1
                    continue
                existing_today.add(key)
                pending_records.append(
                    (
                        now_str,
                        ip_str,
                        "10.0.0.1",
                        feed.get("dst_port"),
                        "TCP",
                        threat_type,
                        feed["severity"],
                        feed["score"],
                        0,
                        feed["description"],
                        1,
                    )
                )
                inserted_for_feed += 1

            self.stats["skipped_existing"] += skipped_for_feed
            self.stats["by_feed"][name] = {
                "status": "ok",
                "fetched": len(all_ips),
                "selected": len(selected_ips),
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
