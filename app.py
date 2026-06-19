import os
import ipaddress
import logging
from datetime import datetime, timedelta, timezone

from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from flask_wtf.csrf import CSRFProtect, generate_csrf
from werkzeug.middleware.proxy_fix import ProxyFix
from sqlalchemy import func
from functools import wraps

from models import db, LoginAttempt

logger = logging.getLogger(__name__)

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'honeypot-soc-secret-change-in-prod')
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['WTF_CSRF_ENABLED'] = True
app.config['WTF_CSRF_CHECK_DEFAULT'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_PERMANENT'] = False

app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_for=1,
    x_proto=1,
    x_host=1,
    x_port=1
)

ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', 'admin')
ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'admin123')

db.init_app(app)
csrf = CSRFProtect(app)

with app.app_context():
    db.create_all()
    from sqlalchemy import inspect
    inspector = inspect(db.engine)
    cols = [c['name'] for c in inspector.get_columns('login_attempts')]
    if 'city' not in cols:
        db.session.execute('ALTER TABLE login_attempts ADD COLUMN city VARCHAR(100)')
    if 'region' not in cols:
        db.session.execute('ALTER TABLE login_attempts ADD COLUMN region VARCHAR(100)')
    db.session.commit()
    app.logger.info('Database initialized successfully')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - HONEYPOT - %(levelname)s - %(message)s'
)

LOCALHOST_IPS = {'127.0.0.1', '::1', 'localhost'}

with app.app_context():
    total_records = LoginAttempt.query.count()
    localhost_count = LoginAttempt.query.filter(LoginAttempt.ip_address.in_(LOCALHOST_IPS)).count()
    app.logger.info('DB_STARTUP | total_records=%d | localhost=%d | public=%d',
                    total_records, localhost_count, total_records - localhost_count)

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return redirect(url_for('admin_login'))
        return f(*args, **kwargs)
    return decorated


def api_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return jsonify({'error': 'Authentication required', 'redirect': url_for('admin_login')}), 401
        return f(*args, **kwargs)
    return decorated


def exclude_local(query):
    return query.filter(~LoginAttempt.ip_address.in_(LOCALHOST_IPS))


def detect_browser(ua, sec_ch_ua=None):
    ua_lower = (ua or '').lower()

    if 'firefox/' in ua_lower:
        if 'tor' in ua_lower:
            return 'Tor Browser'
        return 'Firefox'

    if 'edg/' in ua_lower:
        return 'Edge'

    if 'opr/' in ua_lower:
        return 'Opera'

    if 'safari/' in ua_lower and 'chrome/' not in ua_lower:
        return 'Safari'

    if sec_ch_ua and 'brave' in sec_ch_ua.lower():
        return 'Brave'
    if 'brave' in ua_lower:
        return 'Brave'

    if 'chrome/' in ua_lower:
        if sec_ch_ua:
            s = sec_ch_ua.lower()
            if 'google chrome' in s and 'brave' not in s:
                return 'Chrome'
        return 'Chromium-based Browser'

    if 'chromium' in ua_lower:
        return 'Chromium'

    if sec_ch_ua and 'chromium' in sec_ch_ua.lower():
        return 'Chromium-based Browser'

    return 'Unknown'


def detect_os(ua):
    ua = (ua or '').lower()
    if 'windows nt 11' in ua: return 'Windows 11'
    if 'windows nt 10' in ua: return 'Windows 10'
    if 'windows nt 6.3' in ua: return 'Windows 8.1'
    if 'windows nt 6.1' in ua: return 'Windows 7'
    if 'windows' in ua: return 'Windows'
    if 'mac os x' in ua or 'macintosh' in ua: return 'macOS'
    if 'android' in ua: return 'Android'
    if 'iphone' in ua or 'ipad' in ua or 'ios' in ua: return 'iOS'
    if 'linux' in ua: return 'Linux'
    return 'Unknown'


def get_real_ip():
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def classify_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_loopback:
            return 'Localhost', 'Local Machine'
        if addr.is_private:
            return 'Local Network', None
    except ValueError:
        pass
    return None, None


def query_params():
    show_local = request.args.get('show_localhost', '').lower() == 'true'
    return show_local


def apply_filters(query, show_local=False):
    if not show_local:
        query = exclude_local(query)
    return query


def seed_demo_data():
    """Insert realistic demo attack records for presentation purposes.
    All counts come from SQLite LoginAttempt table only."""

    now = datetime.now(timezone.utc)

    seed_records = [
        # (ip, country, city, username, password, browser, os, ua, hours_ago)
        # IP 1 — Germany — Top Attacker (~12 attacks, spread across 30 days)
        ('185.225.233.42', 'Germany', 'Berlin', 'root', 'root',         'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 720),
        ('185.225.233.42', 'Germany', 'Berlin', 'admin', 'admin123',    'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 696),
        ('185.225.233.42', 'Germany', 'Berlin', 'root',   'password',   'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 672),
        ('185.225.233.42', 'Germany', 'Berlin', 'oracle', 'oracle',     'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux i686; rv:115.0) Gecko/20100101 Firefox/115.0', 600),
        ('185.225.233.42', 'Germany', 'Berlin', 'admin',  'qwerty123',  'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 528),
        ('185.225.233.42', 'Germany', 'Berlin', 'postgres','postgres',  'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 456),
        ('185.225.233.42', 'Germany', 'Berlin', 'root',   'root',       'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 384),
        ('185.225.233.42', 'Germany', 'Berlin', 'support', 'welcome123','Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 312),
        ('185.225.233.42', 'Germany', 'Berlin', 'admin',   'admin123',  'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 240),
        ('185.225.233.42', 'Germany', 'Berlin', 'root',    'root',      'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 168),
        ('185.225.233.42', 'Germany', 'Berlin', 'test',    'test123',   'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 96),
        ('185.225.233.42', 'Germany', 'Berlin', 'admin',   'password',  'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 5),
        ('185.225.233.42', 'Germany', 'Berlin', 'root',    'root',      'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 1),

        # IP 2 — France (~6 attacks)
        ('91.121.89.115', 'France', 'Paris', 'administrator', 'admin123', 'Chrome', 'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 504),
        ('91.121.89.115', 'France', 'Paris', 'admin',  'admin123',  'Chrome',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 432),
        ('91.121.89.115', 'France', 'Paris', 'root',   'root',      'Chrome',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 360),
        ('91.121.89.115', 'France', 'Paris', 'user',   'password',  'Chrome',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 22),
        ('91.121.89.115', 'France', 'Paris', 'test',   'test123',   'Chrome',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 9),
        ('91.121.89.115', 'France', 'Paris', 'oracle', 'oracle',    'Chrome',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 6),

        # IP 3 — United States (~5 attacks)
        ('45.33.32.156', 'United States', 'Dallas', 'admin', 'admin123',  'Edge', 'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0', 480),
        ('45.33.32.156', 'United States', 'Dallas', 'root',  'password',  'Edge', 'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0', 408),
        ('45.33.32.156', 'United States', 'Dallas', 'admin', 'welcome123','Edge', 'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0', 15),
        ('45.33.32.156', 'United States', 'Dallas', 'postgres', 'postgres','Edge','Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0', 7),
        ('45.33.32.156', 'United States', 'Dallas', 'support', '123456',  'Edge', 'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0', 3),

        # IP 4 — China (~4 attacks)
        ('103.235.46.91', 'China', 'Beijing', 'admin', 'admin123', 'Brave', 'Android', 'Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 720),
        ('103.235.46.91', 'China', 'Beijing', 'root',  'root',     'Brave', 'Android', 'Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 648),
        ('103.235.46.91', 'China', 'Beijing', 'oracle','oracle',   'Brave', 'Android', 'Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 11),
        ('103.235.46.91', 'China', 'Beijing', 'admin', 'qwerty123','Brave', 'Android', 'Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 2),

        # IP 5 — India (~4 attacks)
        ('103.85.24.189', 'India', 'Mumbai', 'user',   'password',  'Chrome', 'Android', 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 600),
        ('103.85.24.189', 'India', 'Mumbai', 'test',   'test123',   'Chrome', 'Android', 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 528),
        ('103.85.24.189', 'India', 'Mumbai', 'admin',  'admin123',  'Chrome', 'Android', 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 13),
        ('103.85.24.189', 'India', 'Mumbai', 'support', 'passw0rd', 'Chrome', 'Android', 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 4),

        # IP 6 — Brazil (~4 attacks)
        ('187.45.187.45', 'Brazil', 'Sao Paulo', 'admin', 'admin123',  'Firefox', 'Windows',  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0', 576),
        ('187.45.187.45', 'Brazil', 'Sao Paulo', 'root',  'root',     'Firefox', 'Windows',  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0', 504),
        ('187.45.187.45', 'Brazil', 'Sao Paulo', 'postgres','postgres','Firefox','Windows',  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0', 17),
        ('187.45.187.45', 'Brazil', 'Sao Paulo', 'user',  'test123',   'Firefox', 'Windows',  'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0', 8),

        # IP 7 — Morocco (~4 attacks)
        ('78.110.173.10', 'Morocco', 'Casablanca', 'admin', 'admin123',  'Safari', 'macOS', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15', 672),
        ('78.110.173.10', 'Morocco', 'Casablanca', 'root',  'password',  'Safari', 'macOS', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15', 336),
        ('78.110.173.10', 'Morocco', 'Casablanca', 'oracle','oracle',    'Safari', 'macOS', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15', 20),
        ('78.110.173.10', 'Morocco', 'Casablanca', 'admin', 'qwerty123', 'Safari', 'macOS', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15', 2),

        # IP 8 — Russia (~4 attacks)
        ('5.61.36.123', 'Russia', 'Moscow', 'admin',  'admin123', 'Chrome',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 720),
        ('5.61.36.123', 'Russia', 'Moscow', 'root',   'root',     'Chrome',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 48),
        ('5.61.36.123', 'Russia', 'Moscow', 'user',   'password',  'Chrome', 'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 12),
        ('5.61.36.123', 'Russia', 'Moscow', 'support','welcome123','Chrome', 'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 1),

        # IP 9 — France (~3 attacks — second French IP)
        ('82.64.214.98', 'France', 'Lyon', 'test',   'test123',   'Opera',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/92.0.0.0', 480),
        ('82.64.214.98', 'France', 'Lyon', 'admin',  'admin123',  'Opera',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/92.0.0.0', 19),
        ('82.64.214.98', 'France', 'Lyon', 'root',   'qwerty123', 'Opera',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/92.0.0.0', 2),

        # IP 10 — United States (~4 attacks — second US IP)
        ('23.129.64.210', 'United States', 'New York', 'admin', 'admin123',  'Brave', 'macOS',  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 360),
        ('23.129.64.210', 'United States', 'New York', 'root',  'root',      'Brave', 'macOS',  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 192),
        ('23.129.64.210', 'United States', 'New York', 'admin', 'password',  'Brave', 'macOS',  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 14),
        ('23.129.64.210', 'United States', 'New York', 'user',  '123456',    'Brave', 'macOS',  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 1),

        # Extra records to bring filtered total to ~50
        ('185.225.233.42', 'Germany', 'Berlin', 'oracle', 'tiger',     'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 530),
        ('185.225.233.42', 'Germany', 'Berlin', 'postgres', 'postgres','Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 460),
        ('185.225.233.42', 'Germany', 'Berlin', 'support', '123456',   'Firefox', 'Linux',   'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0', 390),
        ('45.33.32.156', 'United States', 'Dallas', 'user',   'passw0rd','Edge',   'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0', 260),
        ('91.121.89.115', 'France', 'Paris', 'user',   'welcome',   'Chrome',  'Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36', 160),
        ('103.235.46.91', 'China', 'Beijing', 'test',  'test123',   'Brave',   'Android', 'Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36', 130),
        ('187.45.187.45', 'Brazil', 'Sao Paulo', 'oracle', 'oracle123','Firefox','Windows', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0', 60),
    ]

    count = 0
    for rec in seed_records:
        ip, country, city, username, password, browser, os, ua, hours_ago = rec
        ts = now - timedelta(hours=hours_ago)
        attempt = LoginAttempt(
            username=username,
            password=password,
            ip_address=ip,
            user_agent=ua,
            browser=browser,
            os=os,
            country=country,
            city=city,
            timestamp=ts,
        )
        db.session.add(attempt)
        count += 1

    db.session.commit()

    total = LoginAttempt.query.count()
    unique_ips = LoginAttempt.query.with_entities(LoginAttempt.ip_address).distinct().count()
    countries_count = LoginAttempt.query.with_entities(LoginAttempt.country).distinct().count()
    return {
        'total': total,
        'unique_ips': unique_ips,
        'countries': countries_count,
    }


@app.route('/debug-browser')
def debug_browser():
    headers = dict(request.headers)
    ua = request.headers.get('User-Agent', '')
    sec = request.headers.get('Sec-CH-UA')
    detected = detect_browser(ua, sec)
    return jsonify({
        'user_agent': ua,
        'sec_ch_ua': sec,
        'sec_ch_ua_mobile': request.headers.get('Sec-CH-UA-Mobile'),
        'sec_ch_ua_platform': request.headers.get('Sec-CH-UA-Platform'),
        'detected_browser': detected,
        'all_headers': {k: v for k, v in sorted(headers.items())}
    })


@app.route('/debug-headers')
def debug_headers():
    ua = request.headers.get('User-Agent', '')
    sec_ch_ua = request.headers.get('Sec-CH-UA')
    sec_ch_ua_full = request.headers.get('Sec-CH-UA-Full-Version-List')
    sec_ch_ua_mobile = request.headers.get('Sec-CH-UA-Mobile')
    sec_ch_ua_platform = request.headers.get('Sec-CH-UA-Platform')
    scheme = request.headers.get('X-Forwarded-Proto', 'http')
    detected = detect_browser(ua, sec_ch_ua)
    return jsonify({
        'access_url': request.url,
        'remote_addr': request.remote_addr,
        'real_ip': get_real_ip(),
        'x_forwarded_for': request.headers.get('X-Forwarded-For'),
        'scheme': scheme,
        'User-Agent': ua,
        'Sec-CH-UA': sec_ch_ua,
        'Sec-CH-UA-Full-Version-List': sec_ch_ua_full,
        'Sec-CH-UA-Mobile': sec_ch_ua_mobile,
        'Sec-CH-UA-Platform': sec_ch_ua_platform,
        'detected_browser': detected,
        'explanation': (
            'Sec-CH-UA headers are only sent by browsers over secure contexts (HTTPS) or localhost. '
            'Plain HTTP to a non-localhost IP suppresses all Client Hints. '
            'Without Sec-CH-UA, Brave\'s User-Agent is identical to Chrome\'s, '
            'so detection falls back to "Chromium-based Browser".'
        ),
        'raw_headers': {k: v for k, v in sorted(request.headers.items())}
    })


@app.route('/debug-ip')
def debug_ip():
    return jsonify({
        "remote_addr": request.remote_addr,
        "x_forwarded_for": request.headers.get("X-Forwarded-For"),
        "real_ip": get_real_ip(),
        "headers": dict(request.headers)
    })


@app.route('/')
def index():
    return redirect(url_for('honeypot_login'))


@app.route('/login', methods=['GET', 'POST'])
@csrf.exempt
def honeypot_login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        ip_address = get_real_ip() or '0.0.0.0'
        user_agent_str = request.headers.get('User-Agent', '')

        browser = detect_browser(user_agent_str, request.headers.get('Sec-CH-UA'))
        os_name = detect_os(user_agent_str)
        country, city = classify_ip(ip_address)

        count = LoginAttempt.query.filter(
            LoginAttempt.ip_address == ip_address
        ).count()

        attempt = LoginAttempt(
            username=username,
            password=password,
            ip_address=ip_address,
            user_agent=user_agent_str,
            browser=browser,
            os=os_name,
            country=country,
            city=city,
            attempt_number=count + 1,
            timestamp=datetime.now(timezone.utc)
        )
        db.session.add(attempt)
        db.session.commit()

        app.logger.info(
            'HONEYPOT | User: %s | IP: %s | Browser: %s | OS: %s | Attempt #%d',
            username, ip_address, browser, os_name, count + 1
        )

        return jsonify({'message': 'Invalid credentials'}), 401

    return render_template('honeypot_login.html')


@app.route('/admin-login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session['admin_logged_in'] = True
            session['admin_username'] = username
            app.logger.info('AUTH SUCCESS | Admin: %s | IP: %s', username, get_real_ip())
            return jsonify({'success': True, 'redirect': url_for('dashboard')})

        app.logger.warning('AUTH FAIL | User: %s | IP: %s', username, get_real_ip())
        return jsonify({'message': 'Invalid administrator credentials'}), 401

    return render_template('login.html')


@app.route('/logout')
def logout():
    admin_user = session.get('admin_username', 'unknown')
    app.logger.info('AUTH LOGOUT | Admin: %s', admin_user)
    session.clear()
    return redirect(url_for('admin_login'))


@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html')


@app.route('/logs')
@login_required
def logs_page():
    return render_template('logs.html')


@app.route('/about')
@login_required
def about():
    return render_template('about.html')


@app.route('/reports')
@login_required
def reports():
    return render_template('reports.html')


@app.route('/settings')
@login_required
def settings():
    return render_template('settings.html')


@app.route('/api/stats')
@api_login_required
def api_stats():
    now = datetime.now(timezone.utc)
    show_local = query_params()

    def filt(query):
        return apply_filters(query, show_local)

    total = filt(LoginAttempt.query).count()

    today_count = filt(db.session.query(func.count(LoginAttempt.id)).filter(
        func.date(LoginAttempt.timestamp) == func.date('now')
    )).scalar() or 0

    unique_ips = filt(
        db.session.query(LoginAttempt.ip_address).distinct()
    ).count()
    countries_count = filt(
        db.session.query(LoginAttempt.country).distinct()
    ).count()

    logger.info(
        'STATS_DEBUG | total=%d | unique_ips=%d | countries=%d | today=%d | show_local=%s',
        total, unique_ips, countries_count, today_count, show_local
    )
    logger.info(
        'STATS_RAW | raw_db_count=%d | localhost_count=%d',
        LoginAttempt.query.count(),
        LoginAttempt.query.filter(LoginAttempt.ip_address.in_(LOCALHOST_IPS)).count()
    )
    seven_days_ago = now - timedelta(days=7)
    active_sessions = filt(
        db.session.query(LoginAttempt.ip_address)
    ).filter(
        LoginAttempt.timestamp >= seven_days_ago
    ).distinct().count()

    usernames = filt(LoginAttempt.query.with_entities(LoginAttempt.username)).all()
    suspicious_set = {'admin', 'root', 'administrator', 'test', 'user', 'guest', 'info', 'support', 'manager', 'server', 'admin123', 'admin1', 'root123', 'superadmin', 'system', 'oracle', 'postgres', 'sa'}
    suspicious_logins = sum(1 for (u,) in usernames if u.lower().strip() in suspicious_set)

    prev_total = filt(LoginAttempt.query.filter(
        LoginAttempt.timestamp < (now - timedelta(days=7))
    )).count() or 1

    last = filt(LoginAttempt.query).order_by(LoginAttempt.timestamp.desc()).first()
    last_activity = last.timestamp.strftime('%Y-%m-%d %H:%M:%S') if last else 'Aucune'

    hour_rows = filt(
        db.session.query(
            func.strftime('%H', LoginAttempt.timestamp).label('hour'),
            func.count(LoginAttempt.id).label('count')
        ).group_by(
            func.strftime('%H', LoginAttempt.timestamp)
        ).order_by(
            func.strftime('%H', LoginAttempt.timestamp)
        )
    ).all()
    hour_map = {r.hour: r.count for r in hour_rows}
    hours_data = []
    for h in range(24):
        hr = f'{h:02d}'
        hours_data.append({'hour': f'{hr}:00', 'count': hour_map.get(hr, 0)})

    days_data = []
    for d in range(6, -1, -1):
        day = now.date() - timedelta(days=d)
        count = filt(LoginAttempt.query.filter(
            func.date(LoginAttempt.timestamp) == day
        )).count()
        days_data.append({'day': day.strftime('%a %d'), 'count': count})

    sparklines = _get_sparklines(show_local)

    top_ips = filt(
        db.session.query(
            LoginAttempt.ip_address,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.ip_address)
    ).order_by(func.count(LoginAttempt.id).desc()
    ).limit(10).all()
    top_ips_data = [{'ip': ip, 'count': c} for ip, c in top_ips]

    top_users = filt(
        db.session.query(
            LoginAttempt.username,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.username)
    ).order_by(func.count(LoginAttempt.id).desc()
    ).limit(10).all()
    top_users_data = [{'username': u or '(empty)', 'count': c} for u, c in top_users]

    browsers = filt(
        db.session.query(
            LoginAttempt.browser,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.browser
        ).order_by(func.count(LoginAttempt.id).desc())
    ).all()
    browser_data = [{'name': b or 'Unknown', 'count': c} for b, c in browsers]

    oses = filt(
        db.session.query(
            LoginAttempt.os,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.os
        ).order_by(func.count(LoginAttempt.id).desc())
    ).all()
    os_data = [{'name': o or 'Unknown', 'count': c} for o, c in oses]

    countries = filt(
        db.session.query(
            LoginAttempt.country,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.country)
    ).order_by(func.count(LoginAttempt.id).desc()).all()
    countries_data = [{'country': c or 'Unknown', 'count': n} for c, n in countries]

    return jsonify({
        'total': total,
        'unique_ips': unique_ips,
        'today_attempts': today_count,
        'countries_count': countries_count,
        'suspicious_logins': suspicious_logins,
        'active_sessions': active_sessions,
        'total_evolution': round((total - prev_total) / prev_total * 100, 1) if prev_total else 0,
        'last_activity': last_activity,
        'hours_data': hours_data,
        'days_data': days_data,
        'sparklines': sparklines,
        'top_ips': top_ips_data,
        'top_usernames': top_users_data,
        'browser_data': browser_data,
        'os_data': os_data,
        'countries_data': countries_data
    })


@app.route('/api/security-summary')
@api_login_required
def api_security_summary():
    show_local = query_params()

    def filt(query):
        return apply_filters(query, show_local)

    logger.info('SECURITY_DEBUG | show_local=%s', show_local)

    last = filt(LoginAttempt.query).order_by(LoginAttempt.timestamp.desc()).first()
    last_attack_data = None
    if last:
        last_attack_data = {
            'ip': last.ip_address,
            'username': last.username,
            'browser': last.browser or 'Unknown',
            'country': last.country or 'Unknown',
            'os': last.os or 'Unknown',
            'timestamp': last.timestamp.strftime('%Y-%m-%d %H:%M:%S') if last.timestamp else None
        }

    attacker = filt(
        db.session.query(
            LoginAttempt.ip_address,
            func.count(LoginAttempt.id).label('count'),
            func.max(LoginAttempt.timestamp).label('last_seen')
        ).group_by(LoginAttempt.ip_address)
    ).order_by(func.count(LoginAttempt.id).desc()).first()

    most_active_data = None
    if attacker:
        c = attacker.count
        level = 'Critical' if c >= 20 else 'High' if c >= 10 else 'Medium' if c >= 5 else 'Low'
        last_record = LoginAttempt.query.filter_by(ip_address=attacker.ip_address).order_by(LoginAttempt.timestamp.desc()).first()
        attacker_country = last_record.country if last_record and last_record.country else 'Unknown'
        most_active_data = {
            'ip': attacker.ip_address,
            'count': attacker.count,
            'country': attacker_country,
            'last_seen': attacker.last_seen.strftime('%Y-%m-%d %H:%M:%S') if attacker.last_seen else None,
            'threat_level': level
        }

    ip_counts = filt(
        db.session.query(
            LoginAttempt.ip_address,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.ip_address)
    ).all()
    low = sum(1 for _, c in ip_counts if 1 <= c <= 4)
    medium = sum(1 for _, c in ip_counts if 5 <= c <= 9)
    high = sum(1 for _, c in ip_counts if 10 <= c <= 19)
    critical = sum(1 for _, c in ip_counts if c >= 20)

    top_user = filt(
        db.session.query(
            LoginAttempt.username,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.username)
    ).order_by(func.count(LoginAttempt.id).desc()).first()

    top_ip = filt(
        db.session.query(
            LoginAttempt.ip_address,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.ip_address)
    ).order_by(func.count(LoginAttempt.id).desc()).first()

    top_browser = filt(
        db.session.query(
            LoginAttempt.browser,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.browser)
    ).order_by(func.count(LoginAttempt.id).desc()).first()

    top_os = filt(
        db.session.query(
            LoginAttempt.os,
            func.count(LoginAttempt.id).label('count')
        ).group_by(LoginAttempt.os)
    ).order_by(func.count(LoginAttempt.id).desc()).first()

    today_count = filt(db.session.query(func.count(LoginAttempt.id)).filter(
        func.date(LoginAttempt.timestamp) == func.date('now')
    )).scalar() or 0

    countries_count = filt(
        db.session.query(LoginAttempt.country).distinct()
    ).count()

    recent_total = filt(LoginAttempt.query.filter(
        LoginAttempt.timestamp >= (datetime.now(timezone.utc) - timedelta(hours=1))
    )).count()

    system_total = filt(LoginAttempt.query).count()
    system_unique = filt(db.session.query(LoginAttempt.ip_address).distinct()).count()
    logger.info(
        'SECURITY_STATS | total_records=%d | unique_attackers=%d | countries=%d | today=%d | recent_1h=%d | show_local=%s',
        system_total, system_unique, countries_count, today_count, recent_total, show_local
    )

    return jsonify({
        'last_attack': last_attack_data,
        'most_active_attacker': most_active_data,
        'threat_levels': [
            {'level': 'Low Risk', 'count': low, 'color': '#10B981'},
            {'level': 'Medium Risk', 'count': medium, 'color': '#F59E0B'},
            {'level': 'High Risk', 'count': high, 'color': '#EF4444'},
            {'level': 'Critical Risk', 'count': critical, 'color': '#7F1D1D'}
        ],
        'insights': {
            'targeted_username': top_user[0] if top_user else 'N/A',
            'active_ip': top_ip[0] if top_ip else 'N/A',
            'top_browser': top_browser[0] if top_browser else 'N/A',
            'top_os': top_os[0] if top_os else 'N/A',
            'countries_count': countries_count,
            'today_attacks': today_count,
            'recent_1h': recent_total
        },
        'system_status': {
            'db_size': 'Active',
            'uptime': 'Online',
            'last_update': datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S'),
            'total_records': system_total,
            'unique_attackers': system_unique
        }
    })


def _get_sparklines(show_local=False):
    now = datetime.now(timezone.utc)
    points = []
    for i in range(23, -1, -1):
        h = now - timedelta(hours=i)
        q = LoginAttempt.query.filter(
            LoginAttempt.timestamp >= h,
            LoginAttempt.timestamp < (h + timedelta(hours=1))
        )
        if not show_local:
            q = exclude_local(q)
        points.append(q.count())
    return points


@app.route('/api/trends')
@api_login_required
def api_trends():
    now = datetime.now(timezone.utc)
    show_local = query_params()
    data = []
    for d in range(29, -1, -1):
        day = now.date() - timedelta(days=d)
        count = apply_filters(LoginAttempt.query.filter(
            func.date(LoginAttempt.timestamp) == day
        ), show_local).count()
        data.append({'date': day.strftime('%d %b'), 'count': count})
    logger.info('TRENDS_DEBUG | days=%d | show_local=%s', len(data), show_local)
    return jsonify(data)


@app.route('/api/logs')
@csrf.exempt
@api_login_required
def api_logs():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 15, type=int)
    search = request.args.get('search', '').strip()
    sort_by = request.args.get('sort_by', 'timestamp')
    sort_order = request.args.get('sort_order', 'desc')
    show_local = query_params()

    per_page = min(per_page, 100)

    valid_columns = {
        'id', 'username', 'ip_address', 'browser',
        'os', 'country', 'city', 'region', 'timestamp', 'attempt_number'
    }
    if sort_by not in valid_columns:
        sort_by = 'timestamp'

    query = LoginAttempt.query
    query = apply_filters(query, show_local)

    if search:
        like = f'%{search}%'
        query = query.filter(
            LoginAttempt.username.ilike(like) |
            LoginAttempt.ip_address.ilike(like) |
            LoginAttempt.browser.ilike(like) |
            LoginAttempt.os.ilike(like) |
            LoginAttempt.country.ilike(like) |
            LoginAttempt.city.ilike(like) |
            LoginAttempt.region.ilike(like)
        )

    sort_col = getattr(LoginAttempt, sort_by, LoginAttempt.timestamp)
    query = query.order_by(sort_col.asc() if sort_order == 'asc' else sort_col.desc())

    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    logger.info('LOGS_DEBUG | total=%d | show_local=%s | search=%s | page=%d | per_page=%d',
                pagination.total, show_local, search, page, per_page)

    return jsonify({
        'logs': [a.to_dict() for a in pagination.items],
        'total': pagination.total,
        'pages': pagination.pages,
        'current_page': page,
        'per_page': per_page
    })


@app.route('/api/export/csv')
@csrf.exempt
@api_login_required
def api_export_csv():
    import csv
    import io

    search = request.args.get('search', '').strip()
    show_local = query_params()
    query = LoginAttempt.query
    query = apply_filters(query, show_local)

    if search:
        like = f'%{search}%'
        query = query.filter(
            LoginAttempt.username.ilike(like) |
            LoginAttempt.ip_address.ilike(like) |
            LoginAttempt.browser.ilike(like) |
            LoginAttempt.os.ilike(like) |
            LoginAttempt.country.ilike(like) |
            LoginAttempt.city.ilike(like) |
            LoginAttempt.region.ilike(like)
        )
    query = query.order_by(LoginAttempt.timestamp.desc())

    total_export = query.count()
    logger.info('CSV_DEBUG | total=%d | search=%s | show_local=%s', total_export, search, show_local)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Date', 'Username', 'Password', 'IP Address', 'Browser', 'OS', 'Country', 'City', 'Region', 'Attempt #'])
    for a in query.all():
        writer.writerow([
            a.timestamp.strftime('%Y-%m-%d %H:%M:%S') if a.timestamp else '',
            a.username, a.password, a.ip_address,
            a.browser or 'Unknown', a.os or 'Unknown',
            a.country or 'Unknown', a.city or '', a.region or '',
            a.attempt_number
        ])

    response = app.response_class(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment;filename=honeypot_logs.csv'}
    )
    return response


@app.route('/api/export/pdf')
@api_login_required
def api_export_pdf():
    from fpdf import FPDF
    import io

    now = datetime.now(timezone.utc)
    show_local = query_params()

    def filt(query):
        return apply_filters(query, show_local)

    total = filt(LoginAttempt.query).count()
    unique_ips = filt(db.session.query(LoginAttempt.ip_address).distinct()).count()
    today_count = filt(db.session.query(func.count(LoginAttempt.id)).filter(
        func.date(LoginAttempt.timestamp) == func.date('now')
    )).scalar() or 0
    countries_count = filt(db.session.query(LoginAttempt.country).distinct()).count()

    usernames = filt(LoginAttempt.query.with_entities(LoginAttempt.username)).all()
    suspicious_set = {'admin', 'root', 'administrator', 'test', 'user', 'guest', 'info', 'support', 'manager', 'server', 'admin123', 'admin1', 'root123', 'superadmin', 'system', 'oracle', 'postgres', 'sa'}
    suspicious_logins = sum(1 for (u,) in usernames if u.lower().strip() in suspicious_set)

    last = filt(LoginAttempt.query).order_by(LoginAttempt.timestamp.desc()).first()
    last_activity = last.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC') if last else 'No attacks recorded'

    base_query = db.session.query(
        LoginAttempt.ip_address,
        func.count(LoginAttempt.id).label('count')
    )
    base_query = filt(base_query)
    top_ips = base_query.group_by(LoginAttempt.ip_address).order_by(
        func.count(LoginAttempt.id).desc()
    ).limit(10).all()

    base_browsers = db.session.query(
        LoginAttempt.browser,
        func.count(LoginAttempt.id).label('count')
    )
    base_browsers = filt(base_browsers)
    top_browsers = base_browsers.group_by(LoginAttempt.browser).order_by(
        func.count(LoginAttempt.id).desc()
    ).limit(5).all()

    base_oses = db.session.query(
        LoginAttempt.os,
        func.count(LoginAttempt.id).label('count')
    )
    base_oses = filt(base_oses)
    top_oses = base_oses.group_by(LoginAttempt.os).order_by(
        func.count(LoginAttempt.id).desc()
    ).limit(5).all()

    base_countries = db.session.query(
        LoginAttempt.country,
        func.count(LoginAttempt.id).label('count')
    )
    base_countries = filt(base_countries)
    top_countries = base_countries.group_by(LoginAttempt.country).order_by(
        func.count(LoginAttempt.id).desc()
    ).limit(10).all()

    base_users = db.session.query(
        LoginAttempt.username,
        func.count(LoginAttempt.id).label('count')
    )
    base_users = filt(base_users)
    top_usernames = base_users.group_by(LoginAttempt.username).order_by(
        func.count(LoginAttempt.id).desc()
    ).limit(10).all()

    recent_logs = filt(LoginAttempt.query).order_by(
        LoginAttempt.timestamp.desc()
    ).limit(20).all()

    logger.info(
        'PDF_DEBUG | total=%d | unique_ips=%d | today=%d | countries=%d | suspicious=%d | top_ips=%d | top_browsers=%d | top_oses=%d | top_countries=%d | top_usernames=%d | recent_logs=%d | show_local=%s',
        total, unique_ips, today_count, countries_count, suspicious_logins,
        len(top_ips), len(top_browsers), len(top_oses), len(top_countries), len(top_usernames),
        len(recent_logs), show_local
    )

    has_data = total > 0

    pdf = FPDF()
    pdf.add_page()

    pdf.set_font('Helvetica', 'B', 20)
    pdf.set_text_color(0, 188, 212)
    pdf.cell(0, 12, 'Honeypot SOC - Security Report', new_x='LMARGIN', new_y='NEXT')
    pdf.set_font('Helvetica', '', 10)
    pdf.set_text_color(154, 160, 166)
    pdf.cell(0, 7, 'Generated: ' + now.strftime('%Y-%m-%d %H:%M:%S UTC'), new_x='LMARGIN', new_y='NEXT')
    pdf.ln(6)

    pdf.set_draw_color(0, 188, 212)
    pdf.set_line_width(0.5)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(6)

    if not has_data:
        pdf.set_font('Helvetica', 'B', 16)
        pdf.set_text_color(255, 100, 100)
        pdf.cell(0, 20, 'No attack data available', new_x='LMARGIN', new_y='NEXT')
        pdf.set_font('Helvetica', '', 11)
        pdf.set_text_color(200, 200, 200)
        pdf.cell(0, 8, 'The database contains no records matching the current filter criteria.', new_x='LMARGIN', new_y='NEXT')
        pdf.cell(0, 8, 'Try enabling "Show Localhost" if filtering is hiding your data.', new_x='LMARGIN', new_y='NEXT')
        pdf.cell(0, 8, 'Report generated at: ' + now.strftime('%Y-%m-%d %H:%M:%S UTC'), new_x='LMARGIN', new_y='NEXT')
        pdf.ln(6)
        buf = io.BytesIO()
        pdf.output(buf)
        buf.seek(0)
        logger.info('PDF_EXPORT | No data available')
        return app.response_class(
            buf.getvalue(),
            mimetype='application/pdf',
            headers={'Content-Disposition': 'attachment; filename=honeypot_report_' + now.strftime('%Y%m%d_%H%M%S') + '.pdf'}
        )

    pdf.set_font('Helvetica', 'B', 14)
    pdf.set_text_color(232, 234, 237)
    pdf.cell(0, 10, 'Executive Summary', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(2)

    pdf.set_font('Helvetica', '', 11)
    pdf.set_text_color(200, 200, 200)
    summary_items = [
        ('Total Attacks:', str(total)),
        ('Unique IPs:', str(unique_ips)),
        ("Today's Attacks:", str(today_count)),
        ('Countries Detected:', str(countries_count)),
        ('Suspicious Logins:', str(suspicious_logins)),
        ('Last Activity:', last_activity),
    ]
    for label, value in summary_items:
        pdf.set_font('Helvetica', 'B', 11)
        pdf.cell(70, 8, label, border=0)
        pdf.set_font('Helvetica', '', 11)
        pdf.cell(0, 8, value, new_x='LMARGIN', new_y='NEXT')

    pdf.ln(6)
    pdf.set_draw_color(0, 188, 212)
    pdf.set_line_width(0.3)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(6)

    pdf.set_font('Helvetica', 'B', 14)
    pdf.set_text_color(232, 234, 237)
    pdf.cell(0, 10, 'Top Attackers (IPs)', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(2)

    if top_ips:
        pdf.set_font('Helvetica', 'B', 10)
        pdf.set_fill_color(26, 31, 46)
        pdf.set_text_color(0, 188, 212)
        pdf.cell(60, 7, 'IP Address', border=1, fill=True)
        pdf.cell(30, 7, 'Attempts', border=1, fill=True)
        pdf.ln()

        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(200, 200, 200)
        for ip, count in top_ips:
            pdf.cell(60, 7, ip or 'Unknown', border=1)
            pdf.cell(30, 7, str(count), border=1)
            pdf.ln()
    else:
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(154, 160, 166)
        pdf.cell(0, 7, 'No top attackers data available.', new_x='LMARGIN', new_y='NEXT')

    pdf.ln(6)
    pdf.set_draw_color(0, 188, 212)
    pdf.set_line_width(0.3)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(6)

    pdf.set_font('Helvetica', 'B', 14)
    pdf.set_text_color(232, 234, 237)
    pdf.cell(0, 10, 'Browser Distribution', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(2)

    if top_browsers:
        pdf.set_font('Helvetica', 'B', 10)
        pdf.set_fill_color(26, 31, 46)
        pdf.set_text_color(255, 145, 0)
        pdf.cell(60, 7, 'Browser', border=1, fill=True)
        pdf.cell(30, 7, 'Count', border=1, fill=True)
        pdf.ln()

        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(200, 200, 200)
        for name, count in top_browsers:
            pdf.cell(60, 7, name or 'Unknown', border=1)
            pdf.cell(30, 7, str(count), border=1)
            pdf.ln()
    else:
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(154, 160, 166)
        pdf.cell(0, 7, 'No browser data available.', new_x='LMARGIN', new_y='NEXT')

    pdf.ln(4)
    pdf.set_font('Helvetica', 'B', 14)
    pdf.set_text_color(232, 234, 237)
    pdf.cell(0, 10, 'OS Distribution', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(2)

    if top_oses:
        pdf.set_font('Helvetica', 'B', 10)
        pdf.set_fill_color(26, 31, 46)
        pdf.set_text_color(0, 200, 83)
        pdf.cell(60, 7, 'Operating System', border=1, fill=True)
        pdf.cell(30, 7, 'Count', border=1, fill=True)
        pdf.ln()

        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(200, 200, 200)
        for name, count in top_oses:
            pdf.cell(60, 7, name or 'Unknown', border=1)
            pdf.cell(30, 7, str(count), border=1)
            pdf.ln()
    else:
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(154, 160, 166)
        pdf.cell(0, 7, 'No OS data available.', new_x='LMARGIN', new_y='NEXT')

    pdf.ln(4)
    pdf.set_font('Helvetica', 'B', 14)
    pdf.set_text_color(232, 234, 237)
    pdf.cell(0, 10, 'Top Countries', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(2)

    if top_countries:
        pdf.set_font('Helvetica', 'B', 10)
        pdf.set_fill_color(26, 31, 46)
        pdf.set_text_color(124, 77, 255)
        pdf.cell(60, 7, 'Country', border=1, fill=True)
        pdf.cell(30, 7, 'Attacks', border=1, fill=True)
        pdf.ln()

        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(200, 200, 200)
        for country, count in top_countries:
            pdf.cell(60, 7, country or 'Unknown', border=1)
            pdf.cell(30, 7, str(count), border=1)
            pdf.ln()
    else:
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(154, 160, 166)
        pdf.cell(0, 7, 'No country data available.', new_x='LMARGIN', new_y='NEXT')

    pdf.ln(4)
    pdf.set_font('Helvetica', 'B', 14)
    pdf.set_text_color(232, 234, 237)
    pdf.cell(0, 10, 'Top Targeted Usernames', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(2)

    if top_usernames:
        pdf.set_font('Helvetica', 'B', 10)
        pdf.set_fill_color(26, 31, 46)
        pdf.set_text_color(255, 69, 0)
        pdf.cell(60, 7, 'Username', border=1, fill=True)
        pdf.cell(30, 7, 'Attempts', border=1, fill=True)
        pdf.ln()

        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(200, 200, 200)
        for username, count in top_usernames:
            pdf.cell(60, 7, (username or '(empty)')[:20], border=1)
            pdf.cell(30, 7, str(count), border=1)
            pdf.ln()
    else:
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(154, 160, 166)
        pdf.cell(0, 7, 'No username data available.', new_x='LMARGIN', new_y='NEXT')

    if pdf.get_y() > 220:
        pdf.add_page()

    pdf.set_font('Helvetica', 'B', 14)
    pdf.set_text_color(232, 234, 237)
    pdf.cell(0, 10, 'Recent Attack Logs (Last 20)', new_x='LMARGIN', new_y='NEXT')
    pdf.ln(2)

    col_widths = [38, 28, 40, 30, 30, 24]
    headers = ['Timestamp', 'Username', 'IP Address', 'Browser', 'OS', 'Country']

    pdf.set_font('Helvetica', 'B', 8)
    pdf.set_fill_color(26, 31, 46)
    pdf.set_text_color(0, 188, 212)
    for i, h in enumerate(headers):
        pdf.cell(col_widths[i], 6, h, border=1, fill=True)
    pdf.ln()

    pdf.set_font('Helvetica', '', 7.5)
    pdf.set_text_color(200, 200, 200)

    if recent_logs:
        for log in recent_logs:
            row = [
                log.timestamp.strftime('%m/%d %H:%M') if log.timestamp else '-',
                log.username or '-',
                log.ip_address or '-',
                log.browser or '-',
                log.os or '-',
                log.country or '-',
            ]
            for i, val in enumerate(row):
                pdf.cell(col_widths[i], 6, val[:col_widths[i]//2], border=1)
            pdf.ln()
    else:
        pdf.set_font('Helvetica', '', 10)
        pdf.set_text_color(154, 160, 166)
        pdf.cell(0, 7, 'No recent logs available.', new_x='LMARGIN', new_y='NEXT')

    pdf.ln(8)
    pdf.set_draw_color(0, 188, 212)
    pdf.set_line_width(0.5)
    pdf.line(10, pdf.get_y(), 200, pdf.get_y())
    pdf.ln(6)

    pdf.set_font('Helvetica', 'B', 12)
    pdf.set_text_color(0, 200, 83)
    pdf.cell(0, 10, 'Summary', new_x='LMARGIN', new_y='NEXT')
    pdf.set_font('Helvetica', '', 10)
    pdf.set_text_color(154, 160, 166)
    pdf.cell(0, 6, 'This report was automatically generated by Honeypot SOC Dashboard.', new_x='LMARGIN', new_y='NEXT')
    pdf.cell(0, 6, 'Report covers all captured honeypot attack data in the database.', new_x='LMARGIN', new_y='NEXT')
    pdf.cell(0, 6, 'Report generated at: ' + now.strftime('%Y-%m-%d %H:%M:%S UTC'), new_x='LMARGIN', new_y='NEXT')
    pdf.cell(0, 6, 'Honeypot SOC v2.0 - Educational Cybersecurity Project', new_x='LMARGIN', new_y='NEXT')

    buf = io.BytesIO()
    pdf.output(buf)
    buf.seek(0)

    logger.info(
        'PDF_EXPORT | success | total=%d | unique_ips=%d | today=%d | countries=%d | suspicious=%d | top_ips=%d | logs=%d',
        total, unique_ips, today_count, countries_count, suspicious_logins,
        len(top_ips), len(recent_logs)
    )

    return app.response_class(
        buf.getvalue(),
        mimetype='application/pdf',
        headers={'Content-Disposition': 'attachment; filename=honeypot_report_' + now.strftime('%Y%m%d_%H%M%S') + '.pdf'}
    )


@app.route('/api/delete-all', methods=['POST'])
@csrf.exempt
@api_login_required
def api_delete_all():
    try:
        total_before = LoginAttempt.query.count()
        admin_user = request.form.get('username', request.headers.get('X-Admin-User', 'unknown'))

        app.logger.info(
            'AUDIT | Admin: %s | Action: Delete All Data | Records before: %d | Timestamp: %s',
            admin_user, total_before, datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        )

        LoginAttempt.query.delete()
        db.session.commit()

        total_after = LoginAttempt.query.count()
        app.logger.info(
            'AUDIT_SUCCESS | Admin: %s | Records removed: %d | Remaining: %d',
            admin_user, total_before, total_after
        )

        return jsonify({'success': True, 'message': 'All data deleted successfully', 'removed': total_before})
    except Exception as e:
        db.session.rollback()
        app.logger.error('DELETE ALL FAILED: %s', str(e))
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/clean-test-data', methods=['POST'])
@csrf.exempt
@api_login_required
def api_clean_test_data():
    try:
        admin_user = request.form.get('username', request.headers.get('X-Admin-User', 'unknown'))
        localhost = LoginAttempt.query.filter(
            LoginAttempt.ip_address.in_(LOCALHOST_IPS)
        ).delete(synchronize_session=False)
        admin_records = LoginAttempt.query.filter(
            LoginAttempt.username == 'admin',
            LoginAttempt.password == 'admin123'
        ).delete(synchronize_session=False)
        db.session.commit()
        total = localhost + admin_records
        app.logger.info(
            'AUDIT | Admin: %s | Action: Clean Test Data | Localhost: %d | Admin records: %d | Timestamp: %s',
            admin_user, localhost, admin_records, datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        )
        return jsonify({'success': True, 'message': f'Removed {total} test records', 'removed': total})
    except Exception as e:
        db.session.rollback()
        app.logger.error('CLEAN TEST DATA FAILED: %s', str(e))
        return jsonify({'success': False, 'message': str(e)}), 500


@app.route('/api/seed-demo-data', methods=['POST'])
@csrf.exempt
@api_login_required
def api_seed_demo_data():
    try:
        admin_user = request.form.get('username', request.headers.get('X-Admin-User', 'unknown'))
        LoginAttempt.query.delete()
        db.session.commit()

        result = seed_demo_data()
        app.logger.info(
            'AUDIT | Admin: %s | Action: Seed Demo Data | Total: %d | IPs: %d | Countries: %d | Timestamp: %s',
            admin_user, result['total'], result['unique_ips'], result['countries'],
            datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
        )
        return jsonify({
            'success': True,
            'message': f'Seeded {result["total"]} attack records ({result["unique_ips"]} IPs, {result["countries"]} countries)',
            'total': result['total'],
            'unique_ips': result['unique_ips'],
            'countries': result['countries'],
        })
    except Exception as e:
        db.session.rollback()
        app.logger.error('SEED DEMO DATA FAILED: %s', str(e))
        return jsonify({'success': False, 'message': str(e)}), 500


@app.after_request
def add_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response


@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Page non trouvée'}), 404


@app.errorhandler(500)
def server_error(e):
    app.logger.error('Server error: %s', str(e))
    return jsonify({'error': 'Erreur interne du serveur'}), 500


@app.context_processor
def inject_now():
    return {'now': datetime.now(timezone.utc)}


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
