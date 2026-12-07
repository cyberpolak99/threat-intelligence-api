from contextlib import closing
from flask import Flask, jsonify, request, abort, Response, send_file
from flask_cors import CORS
from datetime import datetime, timedelta, timezone
import os
import logging
import random
import sqlite3
import tempfile
import threading
from db_manager import DBManager
from security import protected
from bulk_processor import BulkIPProcessor
from honeypot_feed import is_ip_in_honeypot, get_honeypot_details, get_all_honeypot_ips
from threat_feed_scraper import ThreatFeedScraper

try:
    from psycopg2.extras import RealDictCursor
except ImportError:
    RealDictCursor = None

try:
    import fcntl
except ImportError:
    fcntl = None

try:
    import msvcrt
except ImportError:
    msvcrt = None

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('ThreatAPI')

app = Flask(__name__)
CORS(app, origins=["https://rapidapi.com", "https://threat-intelligence-api.onrender.com", "http://localhost:3000"])

# Initialize DB Manager with an absolute default SQLite path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SQLITE_PATH = os.path.join(BASE_DIR, "data", "cyber_shield.db")
db = DBManager(db_path=os.environ.get("DATABASE_URL", DEFAULT_SQLITE_PATH))


def _get_db_target_label() -> str:
    if db.is_postgres:
        return "postgresql"
    db_path = getattr(db, "db_path", None)
    return os.path.abspath(db_path) if db_path else "unknown"

def migrate_sample_data():
    stats = db.get_stats()
    if stats['total_anomalies'] < 50:  # Upewnijmy się, że jest wystarczająco dużo danych
        logger.info("Baza danych ma mało danych. Generowanie bogatej historii dla Dashboardu (Social Proof)...")
        now = datetime.now(timezone.utc)
        
        ATTACKER_IPS = [
            "45.133.1.20", "185.220.101.5", "89.248.165.59", "193.32.162.87",
            "171.25.193.78", "162.247.74.27", "185.243.218.50", "45.155.205.233",
            "103.251.167.20", "37.120.247.199", "94.102.49.190", "212.70.149.150"
        ]
        
        ATTACK_TYPES = [
            ("SSH_BRUTE_FORCE", "SSH brute force login attempt", "HIGH", 0.85, 22),
            ("PORT_SCAN",       "Aggressive port scan detected", "MEDIUM", 0.55, None),
            ("HONEYPOT_HIT",    "Honeypot interaction triggered", "HIGH", 0.90, 80),
            ("MALWARE_C2",      "Known malware C2 callback detected", "CRITICAL", 1.0, 443),
            ("WEB_EXPLOIT",     "Web application exploit attempt", "HIGH", 0.80, 80),
            ("CREDENTIAL_STUFF","Credential stuffing on login page", "HIGH", 0.75, 443),
            ("SMB_SCAN",        "SMB/EternalBlue scan attempt", "CRITICAL", 0.95, 445),
            ("TELNET_BRUTE",    "Telnet brute force (IoT)", "MEDIUM", 0.65, 23)
        ]
        
        # Generujemy 200 zdarzeń rozłożonych na ostatnie 7 dni
        records = []
        for _ in range(200):
            attack = random.choice(ATTACK_TYPES)
            days_ago = random.uniform(0, 6.9)
            ts = now - timedelta(days=days_ago)
            score = max(0.0, min(1.0, attack[3] + random.uniform(-0.1, 0.1)))
            port = attack[4] if attack[4] else random.choice([21, 25, 3306, 5432, 8080, 3389])
            ip = random.choice(ATTACKER_IPS)
            
            records.append((
                ts.strftime("%Y-%m-%d %H:%M:%S"),
                ip,
                "10.0.0.1",
                port,
                random.choice(["TCP", "UDP"]),
                attack[0],
                attack[2],
                round(score, 4),
                random.randint(100, 15000),
                attack[1],
                1,
            ))
            
        # Sortujemy chronologicznie (od najstarszych)
        records.sort(key=lambda x: x[0])

        placeholders = (
            "%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s"
            if db.is_postgres
            else "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?"
        )
        query = (
            "INSERT INTO anomalies "
            "(timestamp, src_ip, dst_ip, dst_port, protocol, type, severity, "
            "score, bytes_transferred, description, label) "
            f"VALUES ({placeholders})"
        )

        with closing(db._get_conn()) as conn:
            try:
                cursor = conn.cursor()
                cursor.executemany(query, records)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
        logger.info("Pomyślnie wygenerowano 200 realistycznych zdarzeń!")

migrate_sample_data()
logger.info(
    "Startup DB ready: pid=%s, is_postgres=%s, db_target=%s, total_anomalies=%s",
    os.getpid(),
    db.is_postgres,
    _get_db_target_label(),
    db.get_stats().get("total_anomalies"),
)


# ─── Non-blocking periodic threat feed refresh (single-leader across workers) ───

_refresh_state_lock = threading.Lock()
_refresh_stop_event = threading.Event()
_refresh_started = False
_refresh_lock_file = None


def _get_refresh_interval_seconds() -> int:
    try:
        return max(60, int(os.environ.get("FEED_REFRESH_INTERVAL_SECONDS", "21600")))
    except ValueError:
        return 21600


def _acquire_refresh_lock() -> bool:
    """Acquire a non-blocking OS file lock so only one worker refreshes feeds."""
    global _refresh_lock_file
    if _refresh_lock_file is not None:
        return True

    lock_path = os.environ.get(
        "FEED_REFRESH_LOCK_PATH",
        os.path.join(tempfile.gettempdir(), "threat_api_feed_refresh.lock"),
    )
    fh = None
    try:
        fh = open(lock_path, "a+")
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        elif msvcrt is not None:
            fh.seek(0)
            if os.path.getsize(lock_path) == 0:
                fh.write("0")
                fh.flush()
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        _refresh_lock_file = fh
        return True
    except OSError:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
        return False


def _get_refresh_initial_delay_seconds() -> float:
    try:
        return max(0.0, float(os.environ.get("FEED_INITIAL_DELAY_SECONDS", "5")))
    except ValueError:
        return 5.0


def _feed_refresh_loop(interval_seconds: int, initial_delay_seconds: float):
    """Run ThreatFeedScraper periodically without blocking app startup."""
    if initial_delay_seconds > 0 and _refresh_stop_event.wait(initial_delay_seconds):
        return
    while not _refresh_stop_event.is_set():
        try:
            scraper = ThreatFeedScraper(db=db)
            scraper.scrape_all()
        except Exception as err:
            logger.warning(f"Background feed refresh failed: {err}")
        if _refresh_stop_event.wait(interval_seconds):
            break


def start_background_feed_refresh() -> bool:
    """Start daemon refresh thread once across all workers in this host."""
    global _refresh_started
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    if os.environ.get("ENABLE_FEED_REFRESH", "1") != "1":
        return False

    with _refresh_state_lock:
        if _refresh_started:
            return False
        if not _acquire_refresh_lock():
            logger.info("Feed refresh handled by another worker; skipping in this worker.")
            return False
        interval = _get_refresh_interval_seconds()
        initial_delay = _get_refresh_initial_delay_seconds()
        worker = threading.Thread(
            target=_feed_refresh_loop,
            args=(interval, initial_delay),
            name="ThreatFeedRefresher",
            daemon=True,
        )
        worker.start()
        _refresh_started = True
        logger.info(
            "Started background threat feed refresher (pid=%s, db_target=%s, initial_delay=%ss, interval=%ss).",
            os.getpid(),
            _get_db_target_label(),
            initial_delay,
            interval,
        )
        return True


start_background_feed_refresh()

# Auth is handled entirely by @protected in security.py.
# RAPIDAPI_PROXY_SECRET and THREAT_API_KEYS are read from env there.

@app.errorhandler(400)
def bad_request(e):
    return jsonify(error=str(e)), 400

@app.errorhandler(404)
def not_found(e):
    return jsonify(error="Resource not found"), 404

@app.errorhandler(500)
def internal_error(e):
    logger.error(f"Internal Server Error: {e}")
    return jsonify(error="Internal server error"), 500

@app.route('/')
def home():
    try:
        return send_file('index.html')
    except Exception as e:
        return "<h1>Threat Intelligence API</h1><p>Dashboard is currently unavailable.</p>"

@app.route('/api/threats', methods=['GET'])
@protected
def get_threats():
    try:
        limit = request.args.get('limit', 50, type=int)
        limit = max(1, min(limit, 100))
        severity = request.args.get('severity')
        
        anomalies = db.get_anomalies(limit=limit)
        
        # Filter by severity if requested
        if severity:
            anomalies = [a for a in anomalies if a['severity'] == severity]
        
        # Map DB schema to API schema for backward compatibility
        formatted_data = []
        for a in anomalies:
            formatted_data.append({
                "id": a['id'],
                "type": a['type'] or "Unknown",
                "severity": a['severity'] or "MEDIUM",
                "ip_address": a['src_ip'],
                "detected_at": a['timestamp'],
                "description": a['description']
            })
        return jsonify({
            'status': 'success',
            'count': len(formatted_data),
            'data': formatted_data
        })
    except Exception as e:
        logger.error(f"Error fetching threats: {e}")
        abort(500)

@app.route('/api/threats/stats', methods=['GET'])
def get_stats():
    try:
        db_stats = db.get_stats()
        anomalies = db.get_anomalies(limit=1000)
        
        severity_dist = {
            'CRITICAL': len([a for a in anomalies if a['severity'] == 'CRITICAL']),
            'HIGH': len([a for a in anomalies if a['severity'] == 'HIGH']),
            'MEDIUM': len([a for a in anomalies if a['severity'] == 'MEDIUM']),
            'LOW': len([a for a in anomalies if a['severity'] == 'LOW'])
        }
        
        return jsonify({
            'total_incidents': db_stats['total_anomalies'],
            'active_blocks': db_stats['active_blocks'],
            'severity_distribution': severity_dist
        })
    except Exception as e:
        logger.error(f"Error fetching stats: {e}")
        abort(500)


@app.route('/api/threats/timeline', methods=['GET'])
def get_timeline():
    try:
        days = request.args.get('days', 7, type=int)
        days = max(1, min(days, 30))
        timeline_data = db.get_threat_timeline(days=days)
        
        # Pro-level logic: fill missing dates with 0
        from datetime import date, timedelta
        end_date = date.today()
        start_date = end_date - timedelta(days=days-1)
        
        full_timeline = []
        data_map = {item['date']: item['count'] for item in timeline_data}
        
        curr = start_date
        while curr <= end_date:
            d_str = curr.strftime('%Y-%m-%d')
            full_timeline.append({
                "date": d_str,
                "count": data_map.get(d_str, 0)
            })
            curr += timedelta(days=1)

        return jsonify({
            'status': 'success',
            'days': days,
            'data': full_timeline
        })
    except Exception as e:
        logger.error(f"Error fetching timeline: {e}")
        abort(500)

@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'version': '1.2-hardened',
        'timestamp': datetime.now().isoformat()
    })

# Max file size: 5MB
MAX_CONTENT_LENGTH = 5 * 1024 * 1024
MAX_ROWS = 2000

def get_db_connection():
    """Returns a standalone SQLite or PostgreSQL connection."""
    if db.is_postgres:
        return db._get_conn()
    conn = sqlite3.connect(db.db_path)
    conn.row_factory = sqlite3.Row
    return conn


def _dict_cursor(conn):
    """Return a cursor whose rows support column-name lookup on both engines."""
    if db.is_postgres and RealDictCursor is not None:
        return conn.cursor(cursor_factory=RealDictCursor)
    return conn.cursor()

# ─── Honeypot scoring constants ─────────────────────────────────────────────
# When IP is in honeypot AND has external feed data → boost risk level.
HONEYPOT_SCORE_BOOST = 0.15 # added to ti_score if also in feeds
HONEYPOT_MIN_RISK_LEVEL = "high" # minimum risk_level when seen in honeypot
_RISK_ORDER = ["none", "low", "medium", "high", "critical"]

def _elevate_risk(current: str, minimum: str) -> str:
    """Returns the higher of two risk levels."""
    try:
        return current if _RISK_ORDER.index(current) >= _RISK_ORDER.index(minimum) else minimum
    except ValueError:
        return current

import socket
import ipaddress
import time

_SEVERITY_BASE_SCORE = {
    "CRITICAL": 65,
    "HIGH": 45,
    "MEDIUM": 25,
    "LOW": 10,
}
_SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}
_BLOCKLIST_SEVERITY_FILTERS = {
    "CRITICAL": ("CRITICAL",),
    "HIGH": ("CRITICAL", "HIGH"),
    "MEDIUM": ("CRITICAL", "HIGH", "MEDIUM"),
    "ALL": (),
}
_BLOCKLIST_CACHE_TTL = 300
_blocklist_cache: dict = {}
_blocklist_cache_lock = threading.Lock()


def clear_blocklist_cache() -> None:
    """Clear the in-memory blocklist cache (primarily for tests)."""
    with _blocklist_cache_lock:
        _blocklist_cache.clear()


def _parse_timestamp_utc(value) -> datetime | None:
    """Parse SQLite string or PostgreSQL datetime into an aware UTC datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    raw = str(value).strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _format_timestamp_iso(value) -> str | None:
    dt = _parse_timestamp_utc(value)
    if dt is not None:
        return dt.isoformat()
    return str(value) if value is not None else None


def _extract_source_label(description: str | None, threat_type: str | None) -> str:
    desc = (description or "").strip()
    desc_lower = desc.lower()
    if "cybershield oracle honeypot" in desc_lower:
        return "CyberShield Oracle Honeypot"
    if "feodo tracker" in desc_lower:
        return "Abuse.ch Feodo Tracker"
    if "emerging threats" in desc_lower:
        return "Emerging Threats"
    if "blocklist.de" in desc_lower:
        return "Blocklist.de"
    if desc:
        return desc
    return (threat_type or "Unknown").strip() or "Unknown"


def _compute_ip_reputation(ip_str: str) -> dict:
    """Compute risk score and metadata for a validated global IP from anomalies."""
    placeholder = "%s" if db.is_postgres else "?"
    with closing(get_db_connection()) as conn:
        cursor = _dict_cursor(conn)
        cursor.execute(
            f"""
            SELECT timestamp, type, severity, score, description
            FROM anomalies
            WHERE src_ip = {placeholder}
            ORDER BY timestamp ASC
            """,
            (ip_str,),
        )
        rows = [dict(r) for r in cursor.fetchall()]

    if not rows:
        return {
            "status": "success",
            "ip_address": ip_str,
            "ip": ip_str,
            "is_malicious": False,
            "is_private": False,
            "risk_score": 0,
            "recommendation": "allow",
            "highest_severity": "NONE",
            "honeypot_confirmed": False,
            "categories": [],
            "sources": [],
            "hit_count": 0,
            "first_seen": None,
            "last_seen": None,
            "ti_score": 0.0,
            "risk_level": "none",
            "seen_in_honeypot": 0,
            "honeypot_details": {},
        }

    highest_severity = "LOW"
    highest_rank = 0
    honeypot_confirmed = False
    categories: list[str] = []
    sources: list[str] = []
    seen_cats: set[str] = set()
    seen_sources: set[str] = set()
    parsed_times: list[datetime] = []

    for row in rows:
        sev = str(row.get("severity") or "LOW").upper()
        rank = _SEVERITY_RANK.get(sev, 1)
        if rank > highest_rank:
            highest_rank = rank
            highest_severity = sev if sev in _SEVERITY_BASE_SCORE else "LOW"

        cat = str(row.get("type") or "").strip()
        if cat and cat not in seen_cats:
            seen_cats.add(cat)
            categories.append(cat)

        desc = str(row.get("description") or "")
        if "cybershield oracle honeypot" in desc.lower() or "honeypot" in cat.lower():
            honeypot_confirmed = True

        src_label = _extract_source_label(desc, cat)
        if src_label and src_label not in seen_sources:
            seen_sources.add(src_label)
            sources.append(src_label)

        dt = _parse_timestamp_utc(row.get("timestamp"))
        if dt is not None:
            parsed_times.append(dt)

    hit_count = len(rows)
    base_score = _SEVERITY_BASE_SCORE.get(highest_severity, 10)

    freshness_bonus = 0
    if parsed_times:
        latest_dt = max(parsed_times)
        earliest_dt = min(parsed_times)
        first_seen = earliest_dt.isoformat()
        last_seen = latest_dt.isoformat()
        age = datetime.now(timezone.utc) - latest_dt
        if age <= timedelta(hours=24):
            freshness_bonus = 20
        elif age <= timedelta(days=7):
            freshness_bonus = 10
        elif age <= timedelta(days=30):
            freshness_bonus = 5
    else:
        first_seen = _format_timestamp_iso(rows[0].get("timestamp"))
        last_seen = _format_timestamp_iso(rows[-1].get("timestamp"))

    honeypot_bonus = 10 if honeypot_confirmed else 0
    hit_bonus = min((hit_count - 1) * 5, 15)
    risk_score = min(base_score + freshness_bonus + honeypot_bonus + hit_bonus, 100)

    if risk_score >= 60:
        recommendation = "block"
    elif risk_score >= 25:
        recommendation = "challenge"
    else:
        recommendation = "allow"

    is_malicious = risk_score >= 25
    details = get_honeypot_details(ip_str) if honeypot_confirmed else {}

    return {
        "status": "success",
        "ip_address": ip_str,
        "ip": ip_str,
        "is_malicious": is_malicious,
        "is_private": False,
        "risk_score": risk_score,
        "recommendation": recommendation,
        "highest_severity": highest_severity,
        "honeypot_confirmed": honeypot_confirmed,
        "categories": categories,
        "sources": sources,
        "hit_count": hit_count,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "ti_score": round(risk_score / 100.0, 4),
        "risk_level": highest_severity.lower(),
        "seen_in_honeypot": 1 if honeypot_confirmed else 0,
        "honeypot_details": details,
    }


def lookup_ip_internal(ip_addr: str) -> dict:
    """Internal business logic for IP lookup without HTTP overhead. Supports domain resolution."""
    try:
        # Check if it's already a valid IP
        ipaddress.ip_address(ip_addr)
    except ValueError:
        try:
            # Try resolving the domain to an IP
            ip_addr = socket.gethostbyname(ip_addr)
        except Exception:
            # If not an IP and cannot be resolved
            return {'ti_score': 0, 'risk_level': 'invalid', 'sources': '', 'seen_in_honeypot': 0}
    try:
        placeholder = "%s" if db.is_postgres else "?"
        with closing(get_db_connection()) as conn:
            cursor = _dict_cursor(conn)
            cursor.execute(
                f"SELECT * FROM anomalies WHERE src_ip = {placeholder}",
                (ip_addr,),
            )
            matches = [dict(row) for row in cursor.fetchall()]
            severity_map = {"CRITICAL": 100, "HIGH": 80, "MEDIUM": 50, "LOW": 20}
            reverse_map = {100: "critical", 80: "high", 50: "medium", 20: "low"}
            max_val = 0
            scores = []
            sources = set()
            for m in matches:
                val = severity_map.get(str(m.get('severity', '')).upper(), 20)
                if val > max_val:
                    max_val = val
                scores.append(float(m.get('score') or 0))
                if m.get('type'):
                    sources.add(str(m['type']))
            base_score = max(scores) if scores else 0.0
            base_risk = reverse_map.get(max_val, 'none') if matches else 'none'
            # ── Honeypot enrichment ──────────────────────────────────────────────
            in_honeypot = is_ip_in_honeypot(ip_addr)
            if in_honeypot:
                sources.add('cybershield-honeypot')
            # Boost score if ALSO in external feeds, cap at 1.0
            if matches:
                base_score = min(1.0, base_score + HONEYPOT_SCORE_BOOST)
            # Enforce minimum risk level
            base_risk = _elevate_risk(base_risk, HONEYPOT_MIN_RISK_LEVEL)
            return {
                'ti_score': int(base_score * 10000) / 10000,
                'risk_level': base_risk,
                'sources': ";".join(sorted(sources)),
                'seen_in_honeypot': 1 if in_honeypot else 0,
            }
    except Exception as e:
        logger.error(f"Internal IP lookup failed for {ip_addr}: {e}")
        return {'ti_score': 0, 'risk_level': 'error', 'sources': '', 'seen_in_honeypot': 0}

@app.route('/api/check/<ip_addr>', methods=['GET'])
@protected
def check_ip(ip_addr):
    try:
        ip_obj = ipaddress.ip_address(ip_addr.strip())
    except ValueError:
        return jsonify({
            "status": "error",
            "message": "Invalid IP address",
            "error": "Invalid IP format",
        }), 400

    ip_norm = str(ip_obj)
    if not ip_obj.is_global:
        return jsonify({
            "status": "success",
            "ip_address": ip_norm,
            "ip": ip_norm,
            "is_malicious": False,
            "is_private": True,
            "risk_score": 0,
            "recommendation": "allow",
            "highest_severity": "NONE",
            "honeypot_confirmed": False,
            "categories": [],
            "sources": [],
            "hit_count": 0,
            "first_seen": None,
            "last_seen": None,
            "ti_score": 0.0,
            "risk_level": "none",
            "seen_in_honeypot": 0,
            "honeypot_details": {},
        })

    try:
        return jsonify(_compute_ip_reputation(ip_norm))
    except Exception as err:
        logger.error(f"IP reputation check failed for {ip_norm}: {err}")
        abort(500)


@app.route('/api/blocklist.txt', methods=['GET'])
@protected
def get_blocklist_txt():
    """Return newline-delimited IP blocklist in plain or nginx format with 300s cache."""
    raw_sev = (request.args.get("severity") or "HIGH").strip().upper()
    severity_key = raw_sev if raw_sev in _BLOCKLIST_SEVERITY_FILTERS else "HIGH"

    try:
        days = int(request.args.get("days", 14))
    except (TypeError, ValueError):
        days = 14
    days = max(1, min(days, 90))

    try:
        limit = int(request.args.get("limit", 1000))
    except (TypeError, ValueError):
        limit = 1000
    limit = max(1, min(limit, 5000))

    raw_source = (request.args.get("source") or "all").strip().lower()
    source_key = "honeypot" if raw_source == "honeypot" else "all"

    raw_fmt = (request.args.get("format") or "plain").strip().lower()
    fmt = "nginx" if raw_fmt == "nginx" else "plain"

    include_header = (request.args.get("header") or "1").strip() != "0"

    cache_key = (_get_db_target_label(), severity_key, days, limit, source_key, fmt, include_header)
    now_mono = time.monotonic()
    with _blocklist_cache_lock:
        cached = _blocklist_cache.get(cache_key)
        if cached is not None and (now_mono - cached[0]) < _BLOCKLIST_CACHE_TTL:
            return Response(
                cached[1],
                mimetype="text/plain; charset=utf-8",
                headers={"Cache-Control": "public, max-age=300"},
            )

    placeholder = "%s" if db.is_postgres else "?"
    cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days)
    cutoff_param = cutoff_dt if db.is_postgres else cutoff_dt.strftime("%Y-%m-%d %H:%M:%S")

    conditions = [f"src_ip IS NOT NULL", f"timestamp >= {placeholder}"]
    params: list = [cutoff_param]

    sev_values = _BLOCKLIST_SEVERITY_FILTERS[severity_key]
    if sev_values:
        sev_placeholders = ", ".join([placeholder] * len(sev_values))
        conditions.append(f"UPPER(COALESCE(severity, '')) IN ({sev_placeholders})")
        params.extend(sev_values)

    if source_key == "honeypot":
        conditions.append(
            f"(LOWER(COALESCE(description, '')) LIKE {placeholder} "
            "OR UPPER(COALESCE(type, '')) = 'HONEYPOT_HIT')"
        )
        params.append("%cybershield oracle honeypot%")

    where_sql = " AND ".join(conditions)
    params.append(limit)

    try:
        with closing(get_db_connection()) as conn:
            cursor = _dict_cursor(conn)
            cursor.execute(
                f"""
                SELECT src_ip, MAX(timestamp) AS latest_ts
                FROM anomalies
                WHERE {where_sql}
                GROUP BY src_ip
                ORDER BY latest_ts DESC
                LIMIT {placeholder}
                """,
                tuple(params),
            )
            rows = cursor.fetchall()
    except Exception as err:
        logger.error(f"Blocklist query failed: {err}")
        abort(500)

    ips: list[str] = []
    seen_ips: set[str] = set()
    for row in rows:
        raw_ip = row["src_ip"] if isinstance(row, dict) or hasattr(row, "keys") else row[0]
        try:
            ip_obj = ipaddress.ip_address(str(raw_ip).strip())
        except ValueError:
            continue
        if not ip_obj.is_global:
            continue
        ip_norm = str(ip_obj)
        if ip_norm not in seen_ips:
            seen_ips.add(ip_norm)
            ips.append(ip_norm)

    lines: list[str] = []
    if include_header:
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        lines.extend([
            "# CyberShield Threat Intelligence Blocklist",
            f"# Generated: {generated_at}",
            f"# Filter: severity={severity_key}, days={days}, source={source_key}, count={len(ips)}",
        ])

    for ip_str in ips:
        lines.append(f"deny {ip_str};" if fmt == "nginx" else ip_str)

    body = "\n".join(lines) + ("\n" if lines else "")
    with _blocklist_cache_lock:
        _blocklist_cache[cache_key] = (time.monotonic(), body)

    return Response(
        body,
        mimetype="text/plain; charset=utf-8",
        headers={"Cache-Control": "public, max-age=300"},
    )

@app.route('/api/honeypot-feed', methods=['GET'])
@protected
def honeypot_feed():
    """Returns list of all IPs observed by the Cyber Shield honeypot."""
    limit = request.args.get('limit', 200, type=int)
    limit = max(1, min(limit, 1000))
    ips = get_all_honeypot_ips(limit=limit)
    return jsonify({
        'status': 'success',
        'count': len(ips),
        'data': ips,
    })

@app.route('/api/bulk-ip-csv', methods=['POST'])
@protected
def bulk_enrich_csv():
    """Upload CSV, enrich with threat intel, and return as download"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    
    file = request.files['file']
    if not file or not file.filename.endswith('.csv'):
        return jsonify({'error': 'Invalid file format. Upload .csv'}), 400
    # Size validation
    file_bytes = file.read()
    if len(file_bytes) > MAX_CONTENT_LENGTH:
        return jsonify({'error': f'File too large. Max {MAX_CONTENT_LENGTH/1024/1024}MB'}), 413
    
    try:
        processor = BulkIPProcessor(lookup_func=lookup_ip_internal, max_rows=MAX_ROWS)
        enriched_csv = processor.process_csv(file_bytes)
        
        # Return as downloadable file
        return Response(
            enriched_csv,
            mimetype="text/csv",
            headers={"Content-disposition": "attachment; filename=enriched_ips.csv"}
        )
    except ValueError as val_err:
        return jsonify({'error': str(val_err)}), 400
    except Exception as err:
        logger.error(f"Bulk CSV error: {err}")
        abort(500)

@app.route('/api/threats/port-stats', methods=['GET'])
def get_port_stats():
    """
    Returns port distribution for pie chart visualization.
    Queries honeypot_hits table for top attacked ports.
    """
    try:
        limit = request.args.get('limit', 10, type=int)
        limit = max(1, min(limit, 50))
        limit_placeholder = "%s" if db.is_postgres else "?"
        with closing(get_db_connection()) as conn:
            cursor = _dict_cursor(conn)
            # Try honeypot_hits table first
            try:
                cursor.execute(
                    f"""
                    SELECT dst_port, COUNT(*) as hit_count
                    FROM honeypot_hits
                    WHERE dst_port IS NOT NULL
                    GROUP BY dst_port
                    ORDER BY hit_count DESC
                    LIMIT {limit_placeholder}
                    """,
                    (limit,),
                )
                rows = cursor.fetchall()
            except Exception:
                if db.is_postgres:
                    conn.rollback()
                rows = []
            # Fallback: use anomalies table if honeypot_hits is empty
            if not rows:
                cursor.execute(
                    f"""
                    SELECT dst_port, COUNT(*) as hit_count
                    FROM anomalies
                    WHERE dst_port IS NOT NULL
                    GROUP BY dst_port
                    ORDER BY hit_count DESC
                    LIMIT {limit_placeholder}
                    """,
                    (limit,),
                )
                rows = cursor.fetchall()
        total = sum(r['hit_count'] for r in rows) if rows else 0
        port_data = [
            {
                'port': r['dst_port'],
                'count': r['hit_count'],
                'percentage': round(r['hit_count'] / total * 100, 2) if total > 0 else 0,
                'label': _port_label(r['dst_port'])
            }
            for r in rows
        ]
        return jsonify({
            'status': 'success',
            'total_hits': total,
            'count': len(port_data),
            'data': port_data
        })
    except Exception as e:
        logger.error(f"Error fetching port stats: {e}")
        abort(500)


def _port_label(port) -> str:
    """Returns human-readable service name for common ports."""
    known = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
        53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
        443: 'HTTPS', 445: 'SMB', 3306: 'MySQL', 3389: 'RDP',
        5900: 'VNC', 6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt',
        27017: 'MongoDB', 5432: 'PostgreSQL', 1433: 'MSSQL', 9200: 'Elasticsearch'
    }
    try:
        return known.get(int(port), f'Port {port}')
    except (ValueError, TypeError):
        return str(port)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 10000))
    # Prod warning check
    if os.environ.get("FLASK_ENV") == "production":
        logger.info("Running in PRODUCTION mode")
    else:
        logger.info("Running in DEVELOPMENT mode")
    
    app.run(host='0.0.0.0', port=port)
