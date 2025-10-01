import os, re, time, json, smtplib, socket, ssl, hashlib, pathlib
from datetime import datetime, timedelta, timezone
from email.mime.text import MIMEText

# Optional deps: pytz, but we’ll rely on zoneinfo if available (Py3.9+)
try:
    from zoneinfo import ZoneInfo
except Exception:
    ZoneInfo = None

import docker  # docker SDK for Python

# -------------------- Config --------------------
def getenv(name, default=None, required=False):
    v = os.getenv(name, default)
    if required and (v is None or v == ""):
        raise SystemExit(f"Missing required env var: {name}")
    return v

CONTAINERS = [c.strip() for c in getenv("LA_CONTAINERS", required=True).split(",") if c.strip()]
PATTERN = getenv("LA_PATTERN", r"\|[[:space:]]*ERROR[[:space:]]*\||Exception|Error connecting|Unsupported message type|[[:space:]]5[0-9]{2}[: ]")
LOOKBACK = getenv("LA_LOOKBACK", "5m")
POLL_INTERVAL = getenv("LA_POLL_INTERVAL", "30s")
MAX_LINES = int(getenv("LA_MAX_LINES", "400"))
MAX_EMAILS_PER_HOUR = int(getenv("LA_MAX_EMAILS_PER_HOUR", "24"))
TIMEZONE = getenv("LA_TIMEZONE", "Asia/Karachi")
STATE_DIR = pathlib.Path(getenv("LA_STATE_DIR", "/state"))

EMAIL_TO = [e.strip() for e in getenv("LA_EMAIL_TO", required=True).split(",") if e.strip()]
EMAIL_FROM = getenv("LA_EMAIL_FROM", required=True)
SMTP_HOST = getenv("LA_SMTP_HOST", required=True)
SMTP_PORT = int(getenv("LA_SMTP_PORT", "587"))
SMTP_USER = getenv("LA_SMTP_USER", required=True)
SMTP_PASS = getenv("LA_SMTP_PASS", required=True)
SMTP_STARTTLS = getenv("LA_SMTP_STARTTLS", "true").lower() in ("1", "true", "yes")
SUBJECT_TPL = getenv("LA_SUBJECT_TPL", "[LogAlerts][{host}][{container}] {count} error line(s)")

# precompile regex (POSIX classes need reposix; we’ll best-effort translate typical cases)
# Convert [[:space:]] to \s for Python regex compatibility
PY_PATTERN = re.sub(r"\[\[:space:\]\]", r"\\s", PATTERN)
REGEX = re.compile(PY_PATTERN, re.IGNORECASE)

HOST = socket.getfqdn() or socket.gethostname()

# -------------------- Helpers --------------------
def parse_duration(s: str) -> float:
    """Return seconds from strings like 30s, 5m, 2h."""
    s = s.strip().lower()
    if s.endswith("ms"): return float(s[:-2]) / 1000.0
    if s.endswith("s"):  return float(s[:-1])
    if s.endswith("m"):  return float(s[:-1]) * 60.0
    if s.endswith("h"):  return float(s[:-1]) * 3600.0
    return float(s)  # assume seconds

def now_utc():
    return datetime.now(timezone.utc)

def to_tz(dt: datetime, tz_name: str) -> str:
    try:
        if ZoneInfo:
            z = ZoneInfo(tz_name)
            return dt.astimezone(z).isoformat()
    except Exception:
        pass
    return dt.astimezone().isoformat()

def ensure_state_dir():
    STATE_DIR.mkdir(parents=True, exist_ok=True)

def hr_counter_file():
    hour_key = now_utc().strftime("%Y%m%d%H")
    return STATE_DIR / f"sent_counts_{hour_key}"

def can_send_email() -> bool:
    f = hr_counter_file()
    if f.exists():
        try:
            count = int(f.read_text().strip() or "0")
        except Exception:
            count = 0
    else:
        count = 0
    return count < MAX_EMAILS_PER_HOUR

def bump_email_counter():
    f = hr_counter_file()
    if f.exists():
        try:
            count = int(f.read_text().strip() or "0")
        except Exception:
            count = 0
    else:
        count = 0
    f.write_text(str(count + 1))

def since_file(container: str) -> pathlib.Path:
    safe = hashlib.sha1(container.encode()).hexdigest()[:16]
    return STATE_DIR / f"{safe}.since"

def get_since(container: str) -> datetime:
    f = since_file(container)
    if f.exists():
        try:
            return datetime.fromisoformat(f.read_text().strip()).astimezone(timezone.utc)
        except Exception:
            pass
    # parse LOOKBACK
    sec = parse_duration(LOOKBACK)
    return now_utc() - timedelta(seconds=sec)

def set_since(container: str, dt: datetime):
    since_file(container).write_text(dt.astimezone(timezone.utc).isoformat())

def try_parse_line(line: str):
    """
    Try to parse common formats:
    - JSON line with keys time/timestamp/level/message/msg
    - RFC3339/ISO at start
    Fallback: message=line, timestamp=now
    """
    ts = now_utc()
    level = None
    msg = line.strip()

    # JSON
    try:
        obj = json.loads(line)
        ts_val = obj.get("time") or obj.get("timestamp") or obj.get("@timestamp")
        if ts_val:
            try:
                ts = datetime.fromisoformat(ts_val.replace("Z", "+00:00")).astimezone(timezone.utc)
            except Exception:
                pass
        level = obj.get("level") or obj.get("lvl") or obj.get("severity")
        msg = obj.get("message") or obj.get("msg") or line.strip()
        return ts, (level or "").upper(), msg, line
    except Exception:
        pass

    # ISO-like prefix: 2025-10-01T12:34:56Z ...
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\S+)\s+(.*)$", line.strip())
    if m:
        ts_str, rest = m.group(1), m.group(2)
        try:
            ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00")).astimezone(timezone.utc)
        except Exception:
            ts = now_utc()
        # guess level
        m2 = re.match(r"^(INFO|WARN|WARNING|ERROR|DEBUG)\b[:\s-]*\s*(.*)$", rest, re.IGNORECASE)
        if m2:
            level = m2.group(1).upper()
            msg = m2.group(2)
        else:
            msg = rest
        return ts, (level or "").upper(), msg, line

    # fallback
    # Guess level from content
    if "exception" in line.lower() or "error" in line.lower():
        level = "ERROR"
    return ts, (level or "").upper(), msg, line

def format_email(parsed_first, raw_tail, count, window_start, window_end, container):
    ts, level, msg, raw = parsed_first
    body = []
    body.append(f"Host     : {HOST}")
    body.append(f"Container: {container}")
    body.append(f"Observed : {to_tz(window_start, TIMEZONE)} -> {to_tz(window_end, TIMEZONE)} ({TIMEZONE})")
    body.append(f"Pattern  : {PATTERN}")
    body.append("")
    body.append("Parsed (first match):")
    body.append(f"  time   : {to_tz(ts, TIMEZONE)}")
    body.append(f"  level  : {level or 'N/A'}")
    body.append(f"  message: {msg[:1000]}")
    body.append("")
    body.append(f"Matches (last {MAX_LINES} lines):")
    body.append("-" * 32)
    body.append(raw_tail)
    body_txt = "\n".join(body)

    subject = SUBJECT_TPL.format(host=HOST, container=container, count=count)
    return subject, body_txt

def send_email(subject: str, body: str):
    msg = MIMEText(body, _charset="utf-8")
    msg["Subject"] = subject
    msg["From"] = EMAIL_FROM
    msg["To"] = ", ".join(EMAIL_TO)

    if SMTP_STARTTLS:
        context = ssl.create_default_context()
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
    else:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)

# -------------------- Main loop --------------------
def main():
    ensure_state_dir()
    client = docker.from_env()

    poll_secs = parse_duration(POLL_INTERVAL)

    while True:
        cycle_start = now_utc()
        for name in CONTAINERS:
            try:
                container = client.containers.get(name)
            except Exception:
                # container may be missing; skip
                continue

            since_dt = get_since(name)
            # request logs since last cursor, with timestamps
            try:
                raw = container.logs(since=int(since_dt.timestamp()), timestamps=True, stdout=True, stderr=True).decode("utf-8", errors="replace")
            except Exception:
                raw = ""

            lines = [ln for ln in raw.splitlines() if ln.strip()]
            matches = []
            for ln in lines:
                # ln might already have a timestamp prefix; pass whole line to parser
                ts, level, msg, raw_line = try_parse_line(ln)
                if REGEX.search(ln):
                    matches.append((ts, level, msg, raw_line))

            if matches:
                # rate limit
                if can_send_email():
                    # assemble email
                    raw_tail = "\n".join(m[-1] for m in matches[-MAX_LINES:])
                    subject, body = format_email(matches[0], raw_tail, len(matches), since_dt, cycle_start, name)
                    try:
                        send_email(subject, body)
                        bump_email_counter()
                    except Exception as e:
                        # Email failed; log to stdout (container logs)
                        print(f"[email-fail] {e}")

            # advance cursor to cycle end
            set_since(name, cycle_start)

        # sleep the remaining of poll interval
        elapsed = (now_utc() - cycle_start).total_seconds()
        time.sleep(max(0.0, poll_secs - elapsed))

if __name__ == "__main__":
    main()
