import os
import time
import sqlite3
import string
import secrets
import ipaddress
import threading
from contextlib import contextmanager
from urllib.parse import urlparse
from datetime import datetime, timedelta
from flask import Flask, render_template, request, redirect, url_for, flash

app = Flask(__name__)
app.secret_key = os.environ.get("SNIPLY_SECRET_KEY", secrets.token_hex(24))
DB_NAME = "urls.db"

# Rate limiter: max 15 shorten requests per IP per 60 seconds
RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX = 15
request_history = {}
rate_limit_lock = threading.Lock()
_initialized_dbs = set()
_db_init_lock = threading.Lock()

# Allowed expiry presets (label -> minutes)
EXPIRY_OPTIONS = {
    "5m": 5,
    "1h": 60,
    "24h": 1440,
    "7d": 10080,
}

# Security Gatekeeper reference lists
PROTECTED_DOMAINS = [
    "google.com", "paypal.com", "amazon.com", "microsoft.com",
    "apple.com", "github.com", "instagram.com", "facebook.com",
    "whatsapp.com", "netflix.com", "sbi.co.in", "hdfcbank.com"
]
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "shorturl.at", "rb.gy", "cutt.ly"
}
SUSPICIOUS_TLDS = {".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".xyz", ".top", ".click"}
PHISHING_KEYWORDS = [
    "verify-account", "kyc-update", "login-secure", "free-gift",
    "bank-verify", "update-password", "claim-prize", "wallet-connect"
]
DANGEROUS_SCHEMES = ("javascript:", "data:", "vbscript:", "file:")


@contextmanager
def get_db():
    """Open a SQLite connection, commit/rollback transaction, and always close."""
    conn = sqlite3.connect(DB_NAME, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with get_db() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS urls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_url TEXT NOT NULL,
                short_code TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                clicks INTEGER DEFAULT 0,
                risk_score INTEGER DEFAULT 0,
                security_notes TEXT DEFAULT 'Verified HTTPS',
                is_blocked INTEGER DEFAULT 0,
                report_reason TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS click_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                short_code TEXT NOT NULL,
                clicked_at TEXT NOT NULL,
                device TEXT NOT NULL
            )
        """)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_click_logs_code ON click_logs(short_code)"
        )


@app.before_request
def ensure_db_initialized():
    """Initialize the active SQLite DB once per DB path (works under Gunicorn & tests)."""
    if DB_NAME in _initialized_dbs:
        return
    with _db_init_lock:
        if DB_NAME not in _initialized_dbs:
            init_db()
            _initialized_dbs.add(DB_NAME)


def is_rate_limited(ip_addr):
    now = time.time()
    with rate_limit_lock:
        stale_ips = []
        for key, ts_list in request_history.items():
            fresh = [t for t in ts_list if now - t < RATE_LIMIT_WINDOW]
            if fresh:
                request_history[key] = fresh
            else:
                stale_ips.append(key)
        for key in stale_ips:
            del request_history[key]

        timestamps = request_history.get(ip_addr, [])
        if len(timestamps) >= RATE_LIMIT_MAX:
            return True
        timestamps.append(now)
        request_history[ip_addr] = timestamps
        return False


def generate_short_code(conn, length=6):
    chars = string.ascii_letters + string.digits
    while True:
        code = "".join(secrets.choice(chars) for _ in range(length))
        exists = conn.execute("SELECT 1 FROM urls WHERE short_code = ?", (code,)).fetchone()
        if not exists:
            return code


def extract_code(text):
    cleaned = text.strip().rstrip("/").rstrip("+")
    if "/" in cleaned:
        return urlparse(cleaned).path.strip("/").split("/")[-1]
    return cleaned


def detect_device(user_agent):
    ua = user_agent.lower()
    if "ipad" in ua or "tablet" in ua:
        return "Tablet"
    if "mobile" in ua or "android" in ua or "iphone" in ua:
        return "Mobile"
    return "Desktop"


def is_link_expired(expires_at_str):
    return datetime.now() > datetime.strptime(expires_at_str, "%Y-%m-%d %H:%M:%S")


def levenshtein_distance(a, b):
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def decode_idna_host(host):
    try:
        return host.lower().encode("ascii").decode("idna").lower()
    except UnicodeError:
        return host.lower()


def analyze_url_security(raw_url, current_host=""):
    # Reject CRLF or ASCII control characters before normalization
    if any(ord(c) < 32 for c in raw_url):
        return False, raw_url.strip(), 100, ["Blocked: Control characters or CRLF detected in URL."]

    url = raw_url.strip()
    lower_url = url.lower()

    if "%0d" in lower_url or "%0a" in lower_url:
        return False, url, 100, ["Blocked: Encoded CRLF sequence detected in URL."]

    # 1. Block dangerous XSS/script schemes
    if lower_url.startswith(DANGEROUS_SCHEMES):
        return False, url, 100, ["Blocked: Dangerous executable URI scheme detected."]

    if not lower_url.startswith(("http://", "https://")):
        url = "https://" + url

    # 2. Parse URL and validate port
    try:
        parsed = urlparse(url)
        _ = parsed.port  # raises ValueError on invalid ports like :99999
    except ValueError:
        return False, url, 100, ["Invalid URL or port number."]

    host = (parsed.hostname or "").lower()
    if not host:
        return False, url, 100, ["Invalid URL format. Please enter a valid domain name."]

    # 3. Check IPv4 and IPv6 literals (catches 127.0.0.1, ::1, ::ffff:127.0.0.1)
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass

    if not is_ip and "." not in host:
        return False, url, 100, ["Invalid URL format. Please enter a valid domain name."]

    # 4. Block self-shortening loops (IPv4/IPv6-safe) and chained URL shorteners
    own_host = ""
    if current_host:
        try:
            raw_own = (urlparse(f"http://{current_host}").hostname or "").lower()
            own_host = raw_own[4:] if raw_own.startswith("www.") else raw_own
        except ValueError:
            own_host = ""

    clean_host = host[4:] if host.startswith("www.") else host
    decoded_host = decode_idna_host(clean_host)

    if own_host and clean_host == own_host:
        return False, url, 100, ["Blocked: Cannot re-shorten an existing Sniply link."]

    if decoded_host in SHORTENER_DOMAINS:
        return False, url, 80, [f"Blocked: Chained URL shortener ({decoded_host}) hides the real destination."]

    risk = 0
    flags = []

    # 5. HTTPS check
    if parsed.scheme != "https":
        risk += 20
        flags.append("Unencrypted HTTP (no HTTPS)")

    # 6. Raw IP penalty
    if is_ip:
        risk += 60
        flags.append("Raw IP address used instead of a domain")

    # 7. Suspicious TLD check
    for tld in SUSPICIOUS_TLDS:
        if decoded_host.endswith(tld):
            risk += 30
            flags.append(f"High-risk top-level domain ({tld})")
            break

    # 8. Phishing keyword check
    for kw in PHISHING_KEYWORDS:
        if kw in lower_url:
            risk += 40
            flags.append(f"Suspicious phishing keyword ('{kw}')")
            break

    # 9. Typosquatting & brand-spoofing subdomain check (IDN-aware)
    if not is_ip:
        for brand in PROTECTED_DOMAINS:
            if decoded_host == brand or decoded_host.endswith("." + brand):
                break
            if brand in decoded_host:
                risk += 70
                flags.append(f"Suspected brand-spoofing subdomain mimicking '{brand}'")
                break
            brand_stem = brand.split(".")[0]
            max_dist = 1 if len(brand_stem) <= 5 else 2
            if levenshtein_distance(decoded_host, brand) <= max_dist:
                risk += 70
                flags.append(f"Suspected typosquatting mimicking '{brand}'")
                break

    risk = min(risk, 100)
    if risk >= 60:
        return False, url, risk, flags

    if not flags:
        flags.append("Verified HTTPS")
    return True, url, risk, flags


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    blocked_error = None

    if request.method == "POST":
        if is_rate_limited(request.remote_addr or "local"):
            blocked_error = "Rate limit exceeded. Wait a minute before creating more links."
            return render_template("index.html", result=None, blocked_error=blocked_error)

        raw_url = request.form.get("original_url", "").strip()
        expiry_key = request.form.get("expiry", "24h")
        expiry_minutes = EXPIRY_OPTIONS.get(expiry_key, 1440)

        is_safe, normalized_url, risk_score, notes = analyze_url_security(raw_url, request.host)

        if not is_safe:
            blocked_error = "Security Gatekeeper blocked this URL: " + " | ".join(notes)
            return render_template("index.html", result=None, blocked_error=blocked_error)

        now = datetime.now()
        created_at = now.strftime("%Y-%m-%d %H:%M:%S")
        expires_at = (now + timedelta(minutes=expiry_minutes)).strftime("%Y-%m-%d %H:%M:%S")
        notes_str = ", ".join(notes)

        short_code = None
        for _ in range(10):
            try:
                with get_db() as conn:
                    candidate = generate_short_code(conn)
                    conn.execute(
                        """INSERT INTO urls (original_url, short_code, created_at, expires_at, risk_score, security_notes)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (normalized_url, candidate, created_at, expires_at, risk_score, notes_str),
                    )
                    short_code = candidate
                    break
            except sqlite3.IntegrityError:
                continue

        if not short_code:
            return render_template(
                "status.html",
                code="503",
                title="Temporary collision error.",
                message="Could not allocate a unique short code. Please retry.",
            ), 503

        result = {
            "short_url": request.host_url + short_code,
            "short_code": short_code,
            "original_url": normalized_url,
            "expires_at": expires_at,
            "risk_score": risk_score,
            "security_notes": notes_str,
        }

    return render_template("index.html", result=result, blocked_error=blocked_error)


@app.route("/inspect", methods=["GET", "POST"])
@app.route("/inspect/<short_code>", methods=["GET"])
def inspect_link(short_code=None):
    url_data = None
    logs = []
    device_counts = {"Desktop": 0, "Mobile": 0, "Tablet": 0}
    searched = False
    expired = False

    if request.method == "POST":
        code = extract_code(request.form.get("short_url", ""))
        if not code:
            return redirect(url_for("inspect_link", _method="GET"))
        return redirect(url_for("inspect_link", short_code=code, _method="GET"))

    short_code = short_code or request.args.get("short_code")

    if short_code:
        searched = True
        with get_db() as conn:
            url_data = conn.execute("SELECT * FROM urls WHERE short_code = ?", (short_code,)).fetchone()
            if url_data:
                expired = is_link_expired(url_data["expires_at"])
                logs = conn.execute(
                    "SELECT * FROM click_logs WHERE short_code = ? ORDER BY id DESC LIMIT 15",
                    (short_code,),
                ).fetchall()
                all_devices = conn.execute(
                    "SELECT device FROM click_logs WHERE short_code = ?", (short_code,)
                ).fetchall()
                for row in all_devices:
                    device_counts[row["device"]] = device_counts.get(row["device"], 0) + 1

    return render_template(
        "inspect.html",
        url_data=url_data,
        logs=logs,
        device_counts=device_counts,
        searched=searched,
        expired=expired,
        host_url=request.host_url,
    )


@app.route("/report/<short_code>", methods=["POST"])
def report_link(short_code):
    reason = request.form.get("reason", "Reported as Malicious / Phishing").strip()
    with get_db() as conn:
        row = conn.execute("SELECT expires_at FROM urls WHERE short_code = ?", (short_code,)).fetchone()

        if not row:
            flash("Cannot report: link not found.", "error")
        elif is_link_expired(row["expires_at"]):
            flash("This link has already expired and is inactive.", "error")
        else:
            conn.execute(
                "UPDATE urls SET is_blocked = 1, report_reason = ? WHERE short_code = ?",
                (reason, short_code),
            )
            flash(f"Link '/{short_code}' has been disabled for user safety.", "blocked")

    return redirect(url_for("inspect_link", short_code=short_code, _method="GET"))


@app.route("/<short_code>")
def redirect_url(short_code):
    if short_code == "favicon.ico":
        return "", 204

    if short_code.endswith("+"):
        return redirect(url_for("inspect_link", short_code=short_code[:-1], _method="GET"))

    with get_db() as conn:
        row = conn.execute("SELECT * FROM urls WHERE short_code = ?", (short_code,)).fetchone()

        if not row:
            return render_template(
                "status.html",
                code="404",
                title="Short link not found.",
                message="The link you entered does not exist in Sniply's records.",
            ), 404

        if row["is_blocked"]:
            return render_template(
                "status.html",
                code="403",
                title="Link disabled for safety.",
                message=f"This link was blocked by Sniply's Abuse Kill-Switch. Reason: {row['report_reason']}",
            ), 403

        if is_link_expired(row["expires_at"]):
            return render_template(
                "status.html",
                code="410",
                title="This link has expired.",
                message=f"This short link automatically expired on {row['expires_at']} and is no longer active.",
            ), 410

        device = detect_device(request.headers.get("User-Agent", ""))
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE urls SET clicks = clicks + 1 WHERE short_code = ?", (short_code,))
        conn.execute(
            "INSERT INTO click_logs (short_code, clicked_at, device) VALUES (?, ?, ?)",
            (short_code, now, device),
        )
        return redirect(row["original_url"], code=302)


if __name__ == "__main__":
    init_db()
    app.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")
