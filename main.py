from fastapi import FastAPI, Request, Header, HTTPException, Form, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, FileResponse
from starlette.background import BackgroundTask
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware
from pathlib import Path
from datetime import datetime, timezone, date, timedelta
from urllib.parse import quote, urlencode
import os, secrets, sqlite3, hashlib, hmac, json, base64, uuid as uuidlib, ipaddress, html, tempfile, asyncio
from dotenv import load_dotenv

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / '.env')
DB_PATH = BASE / 'multitunnel.db'
app = FastAPI(title='Multi-Tunnel Panel', version='1.2.0')
app.mount('/static', StaticFiles(directory=str(BASE / 'static')), name='static')
SESSION_SECRET = os.getenv('MULTITUNNEL_SESSION_SECRET', 'CHANGE-THIS-SESSION-SECRET-BEFORE-PUBLIC-USE')
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, https_only=os.getenv('MULTITUNNEL_COOKIE_SECURE','0')=='1', same_site='lax')
templates = Jinja2Templates(directory=str(BASE / 'templates'))
API_TOKEN = os.getenv('MULTITUNNEL_API_TOKEN', 'CHANGE-ME-BEFORE-PRODUCTION')
DEMO_MODE = os.getenv('MULTITUNNEL_DEMO', '0') == '1'

# Refuse predictable deployment secrets outside explicit demo mode.
if not DEMO_MODE:
    if SESSION_SECRET.startswith(('CHANGE-', 'REPLACE_')) or len(SESSION_SECRET) < 32:
        raise RuntimeError('Set a random MULTITUNNEL_SESSION_SECRET (at least 32 characters) in .env')
    if API_TOKEN.startswith(('CHANGE-', 'REPLACE_')) or len(API_TOKEN) < 32:
        raise RuntimeError('Set a random MULTITUNNEL_API_TOKEN (at least 32 characters) in .env')


# --- database / migrations -------------------------------------------------
# Scale defaults: page size for admin/reseller lists (override via env)
PAGE_SIZE = max(10, min(200, int(os.getenv('MULTITUNNEL_PAGE_SIZE', '50'))))
LIST_HARD_CAP = max(PAGE_SIZE, min(500, int(os.getenv('MULTITUNNEL_LIST_HARD_CAP', '200'))))

def db():
    """SQLite connection tuned for concurrent node agents + many readers."""
    con = sqlite3.connect(DB_PATH, timeout=60, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA foreign_keys=ON')
    con.execute('PRAGMA journal_mode=WAL')
    con.execute('PRAGMA synchronous=NORMAL')
    con.execute('PRAGMA busy_timeout=60000')
    con.execute('PRAGMA temp_store=MEMORY')
    con.execute('PRAGMA cache_size=-64000')  # ~64MB page cache
    return con

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def hash_password(password, salt=None):
    salt=salt or secrets.token_bytes(16)
    return salt.hex()+':'+hashlib.pbkdf2_hmac('sha256',password.encode(),salt,310000).hex()
def verify_password(password, stored):
    try:
        salt_hex,digest=stored.split(':',1)
        return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt_hex),310000).hex(),digest)
    except Exception: return False

def init_db():
    with db() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS accounts(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','reseller')),
          active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, balance REAL NOT NULL DEFAULT 0,
          commission REAL NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS managed_subscriptions(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, sub_id TEXT UNIQUE NOT NULL,
          owner_id INTEGER NOT NULL REFERENCES accounts(id), plan TEXT NOT NULL, quota_gb INTEGER NOT NULL,
          used_gb REAL NOT NULL DEFAULT 0, expiry TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL, note TEXT DEFAULT '', assigned_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL);
        CREATE TABLE IF NOT EXISTS nodes(
          id TEXT PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL, region TEXT DEFAULT '',
          status TEXT NOT NULL DEFAULT 'pending', cpu REAL DEFAULT 0, ram REAL DEFAULT 0, disk REAL DEFAULT 0,
          traffic_gb REAL DEFAULT 0, last_seen TEXT DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS inbounds(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, protocol TEXT NOT NULL,
          port INTEGER NOT NULL, node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
          enabled INTEGER NOT NULL DEFAULT 1, remark TEXT DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS outbounds(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, type TEXT NOT NULL,
          node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE, config_json TEXT NOT NULL DEFAULT '{}',
          enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_logs(
          id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL,
          detail TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, attempted_at TEXT NOT NULL, success INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS panel_settings(
          setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS dns_profiles(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
          node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
          listen_ip TEXT NOT NULL DEFAULT '0.0.0.0', port INTEGER NOT NULL DEFAULT 5353,
          upstreams_json TEXT NOT NULL, allowed_cidrs_json TEXT NOT NULL,
          enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS node_user_counters(
          node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
          sub_id TEXT NOT NULL REFERENCES managed_subscriptions(sub_id) ON DELETE CASCADE,
          uplink_bytes INTEGER NOT NULL DEFAULT 0, downlink_bytes INTEGER NOT NULL DEFAULT 0,
          updated_at TEXT NOT NULL, PRIMARY KEY(node_id,sub_id));
        CREATE TABLE IF NOT EXISTS subscription_devices(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          sub_id TEXT NOT NULL REFERENCES managed_subscriptions(sub_id) ON DELETE CASCADE,
          device_key TEXT UNIQUE NOT NULL, device_name TEXT NOT NULL,
          client_uuid TEXT NOT NULL, client_pass TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, last_seen TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS node_device_counters(
          node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
          sub_id TEXT NOT NULL REFERENCES managed_subscriptions(sub_id) ON DELETE CASCADE,
          device_key TEXT NOT NULL, uplink_bytes INTEGER NOT NULL DEFAULT 0,
          downlink_bytes INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL,
          PRIMARY KEY(node_id,sub_id,device_key));


        ''')
        # Safe additive migrations for databases created by earlier demo builds.
        cols={r['name'] for r in c.execute('PRAGMA table_info(accounts)')}
        if 'balance' not in cols: c.execute('ALTER TABLE accounts ADD COLUMN balance REAL NOT NULL DEFAULT 0')
        if 'commission' not in cols: c.execute('ALTER TABLE accounts ADD COLUMN commission REAL NOT NULL DEFAULT 0')
        if 'default_theme' not in cols: c.execute("ALTER TABLE accounts ADD COLUMN default_theme TEXT NOT NULL DEFAULT 'emerald'")
        subcols={r['name'] for r in c.execute('PRAGMA table_info(managed_subscriptions)')}
        if 'note' not in subcols: c.execute("ALTER TABLE managed_subscriptions ADD COLUMN note TEXT DEFAULT ''")
        if 'assigned_node_id' not in subcols: c.execute('ALTER TABLE managed_subscriptions ADD COLUMN assigned_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL')
        if 'max_devices' not in subcols: c.execute('ALTER TABLE managed_subscriptions ADD COLUMN max_devices INTEGER NOT NULL DEFAULT 3')
        if 'subscription_theme' not in subcols: c.execute("ALTER TABLE managed_subscriptions ADD COLUMN subscription_theme TEXT DEFAULT ''")
        incols={r['name'] for r in c.execute('PRAGMA table_info(inbounds)')}
        if 'config_json' not in incols: c.execute("ALTER TABLE inbounds ADD COLUMN config_json TEXT NOT NULL DEFAULT '{}'")
        subcols={r['name'] for r in c.execute('PRAGMA table_info(managed_subscriptions)')}
        if 'client_uuid' not in subcols: c.execute("ALTER TABLE managed_subscriptions ADD COLUMN client_uuid TEXT DEFAULT ''")
        if 'client_pass' not in subcols: c.execute("ALTER TABLE managed_subscriptions ADD COLUMN client_pass TEXT DEFAULT ''")
        # Indexes for high node / high user scale
        c.executescript('''
        CREATE INDEX IF NOT EXISTS idx_subs_owner_id ON managed_subscriptions(owner_id);
        CREATE INDEX IF NOT EXISTS idx_subs_active ON managed_subscriptions(active);
        CREATE INDEX IF NOT EXISTS idx_subs_expiry ON managed_subscriptions(expiry);
        CREATE INDEX IF NOT EXISTS idx_subs_owner_id_id ON managed_subscriptions(owner_id, id DESC);
        CREATE INDEX IF NOT EXISTS idx_subs_username ON managed_subscriptions(username);
        CREATE INDEX IF NOT EXISTS idx_subs_assigned_node ON managed_subscriptions(assigned_node_id, active);
        CREATE INDEX IF NOT EXISTS idx_devices_sub_active ON subscription_devices(sub_id, active);
        CREATE INDEX IF NOT EXISTS idx_node_device_counters_sub ON node_device_counters(sub_id);
        CREATE INDEX IF NOT EXISTS idx_nodes_status ON nodes(status);
        CREATE INDEX IF NOT EXISTS idx_nodes_created ON nodes(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_inbounds_node ON inbounds(node_id);
        CREATE INDEX IF NOT EXISTS idx_inbounds_enabled ON inbounds(enabled);
        CREATE INDEX IF NOT EXISTS idx_outbounds_node ON outbounds(node_id);
        CREATE INDEX IF NOT EXISTS idx_outbounds_node_enabled ON outbounds(node_id, enabled);
        CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(id DESC);
        CREATE INDEX IF NOT EXISTS idx_login_attempts_user_time ON login_attempts(username, attempted_at);
        CREATE INDEX IF NOT EXISTS idx_accounts_role ON accounts(role);
        ''')
        if not c.execute("SELECT id FROM accounts WHERE role='admin' LIMIT 1").fetchone():
            initial_password=os.getenv('MULTITUNNEL_ADMIN_PASSWORD','')
            if len(initial_password)<12 or initial_password.startswith('REPLACE_'):
                raise RuntimeError('Set MULTITUNNEL_ADMIN_PASSWORD to a strong password (12+ characters) before first startup')
            c.execute('INSERT INTO accounts(username,password_hash,role,created_at) VALUES(?,?,?,?)',(
                os.getenv('MULTITUNNEL_ADMIN_USER','admin'),hash_password(initial_password),'admin',now()))
        if not c.execute("SELECT setting_key FROM panel_settings WHERE setting_key='subscription_theme'").fetchone():
            c.execute("INSERT INTO panel_settings(setting_key,setting_value) VALUES('subscription_theme','emerald')")
init_db()

def _page_params(request, prefix=''):
    """Parse 1-based page number from query string; return (page, offset, limit)."""
    key = f'{prefix}page' if prefix else 'page'
    try:
        page = max(1, int(request.query_params.get(key, '1')))
    except (TypeError, ValueError):
        page = 1
    limit = PAGE_SIZE
    offset = (page - 1) * limit
    return page, offset, limit

def _enrich_sub_row(x):
    d = dict(x)
    d['state'] = 'منقضی' if expiry_passed(d['expiry']) else (
        'غیرفعال' if not d['active'] else (
            'تکمیل حجم' if d['quota_gb'] and d['used_gb'] >= d['quota_gb'] else 'فعال'))
    return d

def audit(actor, action, detail):
    with db() as c: c.execute('INSERT INTO audit_logs(actor,action,detail,created_at) VALUES(?,?,?,?)',(actor,action,detail[:500],now()))
def current_account(request):
    aid=request.session.get('account_id')
    if not aid: return None
    with db() as c: r=c.execute('SELECT * FROM accounts WHERE id=? AND active=1',(aid,)).fetchone()
    return dict(r) if r else None
def require_account(request, role=None):
    a=current_account(request)
    if not a: raise HTTPException(status_code=401,detail='برای ادامه وارد شوید')
    if role and a['role']!=role: raise HTTPException(status_code=403,detail='دسترسی مجاز نیست')
    return a
def redirect_tab(tab): return RedirectResponse('/#'+tab,status_code=303)
def expiry_passed(value):
    try: return date.fromisoformat(value[:10]) < date.today()
    except Exception: return False

def refresh_node_health():
    """Mark nodes offline when their heartbeat has gone stale."""
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=45)).isoformat(timespec='seconds')
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        stale=[dict(x) for x in c.execute("SELECT id,name FROM nodes WHERE status='online' AND (last_seen='' OR last_seen<?)",(cutoff,)).fetchall()]
        c.execute("UPDATE nodes SET status='offline' WHERE status='online' AND (last_seen='' OR last_seen<?)", (cutoff,))
    for node in stale:
        notify_telegram(f'هشدار Multi-Tunnel: نود {node["name"]} ({node["id"]}) آفلاین شد.')

async def _node_health_monitor():
    interval=max(15,int(os.getenv('MULTITUNNEL_HEALTH_CHECK_SECONDS','20')))
    while True:
        try:
            await asyncio.to_thread(refresh_node_health)
        except Exception:
            pass
        await asyncio.sleep(interval)

_health_monitor_task=None

@app.on_event('startup')
async def start_node_health_monitor():
    global _health_monitor_task
    _health_monitor_task=asyncio.create_task(_node_health_monitor())

@app.on_event('shutdown')
async def stop_node_health_monitor():
    global _health_monitor_task
    if _health_monitor_task:
        _health_monitor_task.cancel()
        try:
            await _health_monitor_task
        except asyncio.CancelledError:
            pass
        _health_monitor_task=None

def all_nodes(limit=None, offset=0):
    """List nodes newest-first. Without limit returns up to LIST_HARD_CAP (scale guard)."""
    refresh_node_health()
    lim = LIST_HARD_CAP if limit is None else max(1, min(int(limit), LIST_HARD_CAP))
    off = max(0, int(offset))
    with db() as c:
        rows = c.execute('SELECT * FROM nodes ORDER BY created_at DESC LIMIT ? OFFSET ?', (lim, off)).fetchall()
        total = c.execute('SELECT COUNT(*) n FROM nodes').fetchone()['n']
    return [dict(x) for x in rows], total

def all_subs(owner_id=None, limit=None, offset=0, q: str | None = None):
    """List subscriptions newest-first, optional owner filter / search, with pagination."""
    lim = LIST_HARD_CAP if limit is None else max(1, min(int(limit), LIST_HARD_CAP))
    off = max(0, int(offset))
    q = (q or '').strip()
    like = f'%{q}%' if q else None
    with db() as c:
        if owner_id is None:
            if like:
                total = c.execute(
                    'SELECT COUNT(*) n FROM managed_subscriptions s WHERE s.username LIKE ? OR s.plan LIKE ? OR s.sub_id LIKE ? OR IFNULL(s.note,\'\') LIKE ?',
                    (like, like, like, like)).fetchone()['n']
                rows = c.execute(
                    'SELECT s.*,a.username AS reseller FROM managed_subscriptions s '
                    'JOIN accounts a ON a.id=s.owner_id '
                    'WHERE s.username LIKE ? OR s.plan LIKE ? OR s.sub_id LIKE ? OR IFNULL(s.note,\'\') LIKE ? '
                    'ORDER BY s.id DESC LIMIT ? OFFSET ?',
                    (like, like, like, like, lim, off)).fetchall()
            else:
                total = c.execute('SELECT COUNT(*) n FROM managed_subscriptions').fetchone()['n']
                rows = c.execute(
                    'SELECT s.*,a.username AS reseller FROM managed_subscriptions s '
                    'JOIN accounts a ON a.id=s.owner_id ORDER BY s.id DESC LIMIT ? OFFSET ?',
                    (lim, off)).fetchall()
        else:
            if like:
                total = c.execute(
                    'SELECT COUNT(*) n FROM managed_subscriptions WHERE owner_id=? AND (username LIKE ? OR plan LIKE ? OR sub_id LIKE ? OR IFNULL(note,\'\') LIKE ?)',
                    (owner_id, like, like, like, like)).fetchone()['n']
                rows = c.execute(
                    'SELECT * FROM managed_subscriptions WHERE owner_id=? AND (username LIKE ? OR plan LIKE ? OR sub_id LIKE ? OR IFNULL(note,\'\') LIKE ?) ORDER BY id DESC LIMIT ? OFFSET ?',
                    (owner_id, like, like, like, like, lim, off)).fetchall()
            else:
                total = c.execute('SELECT COUNT(*) n FROM managed_subscriptions WHERE owner_id=?', (owner_id,)).fetchone()['n']
                rows = c.execute(
                    'SELECT * FROM managed_subscriptions WHERE owner_id=? ORDER BY id DESC LIMIT ? OFFSET ?',
                    (owner_id, lim, off)).fetchall()
    return [_enrich_sub_row(x) for x in rows], total

def nodes_for_select():
    """Lightweight node list for form dropdowns (id + name only)."""
    with db() as c:
        return [dict(x) for x in c.execute(
            'SELECT id,name,status FROM nodes ORDER BY name ASC LIMIT ?', (LIST_HARD_CAP,)).fetchall()]

def format_bytes(size):
    value=float(max(0,size))
    for unit in ('B','KB','MB','GB','TB'):
        if value<1024 or unit=='TB': return f'{value:.2f} {unit}'
        value/=1024
    return f'{value:.2f} TB'

# --- subscription protocol links (PasarGuard-class client export) ----------
PROXY_INBOUND_PROTOCOLS = {'VLESS', 'VMess', 'Trojan', 'Shadowsocks', 'Hysteria2', 'TUIC'}

def _b64(data: str) -> str:
    return base64.urlsafe_b64encode(data.encode('utf-8')).decode('ascii').rstrip('=')

def _b64std(data: str) -> str:
    return base64.b64encode(data.encode('utf-8')).decode('ascii')

def default_inbound_config(protocol: str) -> dict:
    """Sensible defaults so new inbounds immediately produce client links."""
    p = (protocol or '').upper()
    uid = str(uuidlib.uuid4())
    if p == 'VLESS':
        return {'uuid': uid, 'encryption': 'none', 'security': 'reality', 'sni': 'www.cloudflare.com',
                'fp': 'chrome', 'pbk': '', 'sid': '', 'spx': '/', 'flow': '', 'network': 'tcp'}
    if p == 'VMESS':
        return {'uuid': uid, 'alterId': 0, 'security': 'auto', 'network': 'ws', 'path': '/mt',
                'host': '', 'tls': 'tls', 'sni': ''}
    if p == 'TROJAN':
        return {'password': secrets.token_urlsafe(18), 'sni': 'www.cloudflare.com', 'network': 'tcp', 'path': ''}
    if p == 'SHADOWSCOCKS' or p == 'SHADOWSOCKS':
        return {'method': 'chacha20-ietf-poly1305', 'password': secrets.token_urlsafe(16)}
    if p == 'HYSTERIA2':
        return {'password': secrets.token_urlsafe(18), 'sni': 'www.cloudflare.com', 'obfs': ''}
    if p == 'TUIC':
        return {'uuid': uid, 'password': secrets.token_urlsafe(12), 'congestion_control': 'bbr', 'sni': ''}
    return {}

def load_inbound_cfg(row) -> dict:
    try:
        cfg = json.loads(row['config_json'] or '{}')
        if isinstance(cfg, dict) and cfg:
            return cfg
    except Exception:
        pass
    return default_inbound_config(row['protocol'])

def build_share_link(protocol: str, host: str, port: int, name: str, cfg: dict) -> str | None:
    """Build a standard share URI for common proxy protocols."""
    tag = quote(name or protocol)
    p = (protocol or '').upper()
    host = (host or '').strip()
    if not host or not port:
        return None
    if p == 'VLESS':
        uid = cfg.get('uuid') or str(uuidlib.uuid4())
        q = {
            'encryption': cfg.get('encryption', 'none'),
            'security': cfg.get('security', 'none'),
            'type': cfg.get('network', cfg.get('type', 'tcp')),
        }
        for k_src, k_dst in [('sni', 'sni'), ('fp', 'fp'), ('pbk', 'pbk'), ('sid', 'sid'),
                             ('spx', 'spx'), ('flow', 'flow'), ('path', 'path'), ('host', 'host'),
                             ('serviceName', 'serviceName'), ('alpn', 'alpn')]:
            if cfg.get(k_src):
                q[k_dst] = cfg[k_src]
        return f"vless://{uid}@{host}:{port}?{urlencode(q)}#{tag}"
    if p == 'VMESS':
        body = {
            'v': '2', 'ps': name or 'vmess', 'add': host, 'port': str(port),
            'id': cfg.get('uuid') or str(uuidlib.uuid4()), 'aid': str(cfg.get('alterId', 0)),
            'scy': cfg.get('security', 'auto'), 'net': cfg.get('network', 'tcp'),
            'type': cfg.get('headerType', 'none'), 'host': cfg.get('host', ''),
            'path': cfg.get('path', ''), 'tls': cfg.get('tls', ''), 'sni': cfg.get('sni', ''),
        }
        return 'vmess://' + _b64std(json.dumps(body, ensure_ascii=False))
    if p == 'TROJAN':
        password = cfg.get('password') or secrets.token_urlsafe(12)
        q = {'security': 'tls', 'type': cfg.get('network', 'tcp')}
        if cfg.get('sni'): q['sni'] = cfg['sni']
        if cfg.get('path'): q['path'] = cfg['path']
        if cfg.get('host'): q['host'] = cfg['host']
        return f"trojan://{quote(password)}@{host}:{port}?{urlencode(q)}#{tag}"
    if p == 'SHADOWSOCKS':
        method = cfg.get('method', 'chacha20-ietf-poly1305')
        password = cfg.get('password') or secrets.token_urlsafe(12)
        userinfo = _b64std(f'{method}:{password}')
        return f"ss://{userinfo}@{host}:{port}#{tag}"
    if p == 'HYSTERIA2':
        password = cfg.get('password') or secrets.token_urlsafe(12)
        q = {}
        if cfg.get('sni'): q['sni'] = cfg['sni']
        if cfg.get('obfs'): q['obfs'] = cfg['obfs']
        qs = ('?' + urlencode(q)) if q else ''
        return f"hysteria2://{quote(password)}@{host}:{port}{qs}#{tag}"
    if p == 'TUIC':
        uid = cfg.get('uuid') or str(uuidlib.uuid4())
        password = cfg.get('password') or ''
        q = {'congestion_control': cfg.get('congestion_control', 'bbr')}
        if cfg.get('sni'): q['sni'] = cfg['sni']
        auth = f'{uid}:{password}' if password else uid
        return f"tuic://{auth}@{host}:{port}?{urlencode(q)}#{tag}"
    return None

def fetch_enabled_proxy_inbounds(node_id=None):
    with db() as c:
        query='''SELECT i.id, i.name, i.protocol, i.port, i.config_json, i.remark, n.host, n.name AS node_name, n.region, n.id AS node_id FROM inbounds i JOIN nodes n ON n.id=i.node_id WHERE i.enabled=1'''
        rows=c.execute(query + (' AND i.node_id=?' if node_id else '') + ' ORDER BY i.id ASC', (node_id,) if node_id else ()).fetchall()
    return [dict(r) for r in rows]

def ensure_client_creds(sub: dict) -> dict:
    """Guarantee each subscription has unique client uuid/password for core sync."""
    uid = (sub.get('client_uuid') or '').strip()
    pw = (sub.get('client_pass') or '').strip()
    if uid and pw:
        return sub
    uid = uid or str(uuidlib.uuid4())
    pw = pw or secrets.token_urlsafe(16)
    with db() as c:
        c.execute('UPDATE managed_subscriptions SET client_uuid=?, client_pass=? WHERE sub_id=?',
                  (uid, pw, sub['sub_id']))
    sub = dict(sub)
    sub['client_uuid'] = uid
    sub['client_pass'] = pw
    return sub

def desired_user_records(sub_rows):
    """Expand each subscription into its active per-device proxy credentials."""
    ids=[str(dict(row).get('sub_id') or '') for row in sub_rows]
    device_map={}
    if ids:
        with db() as c:
            for start in range(0,len(ids),800):
                chunk=ids[start:start+800]
                marks=','.join('?' for _ in chunk)
                rows=c.execute(f'SELECT sub_id,device_key,device_name,client_uuid,client_pass,active FROM subscription_devices WHERE sub_id IN ({marks})',chunk).fetchall()
                for device in rows:
                    device_map.setdefault(device['sub_id'],[]).append(dict(device))
    result=[]
    for row in sub_rows:
        sub=dict(row)
        ok,_=sub_is_servable(sub)
        if not ok: continue
        device_history=device_map.get(sub['sub_id']) or []
        devices=[d for d in device_history if d['active']]
        if device_history:
            for device in devices:
                result.append({'sub_id':sub['sub_id'],'username':sub['username'],
                    'uuid':device['client_uuid'],'password':device['client_pass'],
                    'email':sub['sub_id']+'::'+device['device_key'],
                    'device_name':device['device_name']})
        else:
            sub=ensure_client_creds(sub)
            result.append({'sub_id':sub['sub_id'],'username':sub['username'],
                'uuid':sub['client_uuid'],'password':sub['client_pass'],'email':sub['sub_id']})
    return result

def cfg_for_sub_user(inbound_cfg: dict, sub: dict) -> dict:
    """Override inbound template credentials with per-subscription identity."""
    cfg = dict(inbound_cfg or {})
    sub = ensure_client_creds(sub)
    cfg['uuid'] = sub['client_uuid']
    cfg['password'] = sub['client_pass']
    return cfg

def subscription_share_links(sub: dict | None = None, sub_username: str = '') -> list[str]:
    links = []
    username = (sub or {}).get('username') or sub_username or ''
    for row in fetch_enabled_proxy_inbounds((sub or {}).get('assigned_node_id')):
        if row['protocol'] not in PROXY_INBOUND_PROTOCOLS:
            continue
        cfg = load_inbound_cfg(row)
        if sub:
            cfg = cfg_for_sub_user(cfg, sub)
        label = f"{row['name']}" + (f" · {row['region']}" if row.get('region') else '')
        if username:
            label = f"{label} · {username}"
        link = build_share_link(row['protocol'], row['host'], int(row['port']), label, cfg)
        if link:
            links.append(link)
    return links

def subscription_payload_text(sub: dict | None = None, sub_username: str = '') -> str:
    links = subscription_share_links(sub, sub_username=sub_username)
    if not links:
        return (
            '# Multi-Tunnel\n'
            '# هنوز Inbound پروکسی فعالی (VLESS/VMess/Trojan/SS/Hysteria2/TUIC) ثبت نشده است.\n'
            '# از داشبورد مدیر → ورودی‌ها یک Inbound بسازید تا لینک اشتراک تولید شود.\n'
        )
    return '\n'.join(links) + '\n'

def subscription_payload_base64(sub: dict | None = None, sub_username: str = '') -> str:
    return _b64std(subscription_payload_text(sub, sub_username=sub_username))

def subscription_payload_clash(sub: dict | None = None, sub_username: str = '') -> str:
    """Minimal Clash Meta proxy list from enabled inbounds (per-user credentials)."""
    proxies = []
    names = []
    for row in fetch_enabled_proxy_inbounds((sub or {}).get('assigned_node_id')):
        if row['protocol'] not in PROXY_INBOUND_PROTOCOLS:
            continue
        cfg = load_inbound_cfg(row)
        if sub:
            cfg = cfg_for_sub_user(cfg, sub)
        name = f"{row['name']}-{row['id']}"
        p = row['protocol'].upper()
        host, port = row['host'], int(row['port'])
        item = None
        if p == 'VLESS':
            item = {
                'name': name, 'type': 'vless', 'server': host, 'port': port,
                'uuid': cfg.get('uuid'), 'network': cfg.get('network', 'tcp'),
                'tls': cfg.get('security') in ('tls', 'reality'),
                'servername': cfg.get('sni', ''), 'client-fingerprint': cfg.get('fp', 'chrome'),
                'udp': True,
            }
            if cfg.get('security') == 'reality':
                item['reality-opts'] = {'public-key': cfg.get('pbk', ''), 'short-id': cfg.get('sid', '')}
        elif p == 'VMESS':
            item = {
                'name': name, 'type': 'vmess', 'server': host, 'port': port,
                'uuid': cfg.get('uuid'), 'alterId': int(cfg.get('alterId', 0)),
                'cipher': cfg.get('security', 'auto'), 'network': cfg.get('network', 'tcp'),
                'tls': bool(cfg.get('tls')), 'udp': True,
            }
        elif p == 'TROJAN':
            item = {
                'name': name, 'type': 'trojan', 'server': host, 'port': port,
                'password': cfg.get('password'), 'sni': cfg.get('sni', ''), 'udp': True,
            }
        elif p == 'SHADOWSOCKS':
            item = {
                'name': name, 'type': 'ss', 'server': host, 'port': port,
                'cipher': cfg.get('method', 'chacha20-ietf-poly1305'),
                'password': cfg.get('password'), 'udp': True,
            }
        elif p == 'HYSTERIA2':
            item = {'name':name,'type':'hysteria2','server':host,'port':port,
                    'password':cfg.get('password'),'sni':cfg.get('sni',''),'udp':True}
            if cfg.get('obfs'):
                item['obfs']={'type':'salamander','password':cfg.get('obfs')}
        elif p == 'TUIC':
            item = {'name':name,'type':'tuic','server':host,'port':port,
                    'uuid':cfg.get('uuid'),'password':cfg.get('password'),
                    'congestion-controller':cfg.get('congestion_control','bbr'),
                    'udp':True,'sni':cfg.get('sni','')}
        if item:
            proxies.append(item)
            names.append(name)
    if not proxies:
        return 'proxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n'
    # YAML-ish minimal (enough for many importers)
    lines = ['proxies:']
    for px in proxies:
        lines.append(f"  - name: \"{px['name']}\"")
        for k, v in px.items():
            if k == 'name':
                continue
            if isinstance(v, bool):
                lines.append(f"    {k}: {'true' if v else 'false'}")
            elif isinstance(v, dict):
                lines.append(f"    {k}:")
                for kk, vv in v.items():
                    lines.append(f"      {kk}: \"{vv}\"")
            else:
                lines.append(f"    {k}: {json.dumps(v, ensure_ascii=False)}")
    lines.append('proxy-groups:')
    lines.append(f"  - name: \"Multi-Tunnel\"")
    lines.append(f"    type: select")
    lines.append(f"    proxies:")
    for n in names:
        lines.append(f"      - \"{n}\"")
    lines.append('rules:')
    lines.append('  - MATCH,Multi-Tunnel')
    return '\n'.join(lines) + '\n'

def get_sub_row(subscription_id: str):
    with db() as c:
        row = c.execute('SELECT * FROM managed_subscriptions WHERE sub_id=?', (subscription_id,)).fetchone()
    return dict(row) if row else None

def get_device_sub_row(subscription_id: str, device_key: str):
    sub=get_sub_row(subscription_id)
    if not sub: return None
    with db() as c:
        device=c.execute('SELECT * FROM subscription_devices WHERE sub_id=? AND device_key=? AND active=1',
                         (subscription_id,device_key)).fetchone()
        if not device: return None
        c.execute('UPDATE subscription_devices SET last_seen=? WHERE id=?',(now(),device['id']))
    result=dict(sub)
    result['client_uuid']=device['client_uuid']
    result['client_pass']=device['client_pass']
    result['device_key']=device['device_key']
    result['device_name']=device['device_name']
    return result

def active_subscription_devices(subscription_id: str):
    with db() as c:
        return [dict(x) for x in c.execute(
            'SELECT device_key,device_name,created_at,last_seen FROM subscription_devices WHERE sub_id=? AND active=1 ORDER BY id',
            (subscription_id,)).fetchall()]

def has_subscription_devices(subscription_id: str):
    with db() as c:
        return bool(c.execute('SELECT 1 FROM subscription_devices WHERE sub_id=? LIMIT 1',(subscription_id,)).fetchone())


def sub_is_servable(r: dict) -> tuple[bool, str]:
    if not r.get('active'):
        return False, 'اشتراک غیرفعال است'
    if expiry_passed(r.get('expiry') or ''):
        return False, 'اشتراک منقضی شده است'
    quota = float(r.get('quota_gb') or 0)
    used = float(r.get('used_gb') or 0)
    if quota > 0 and used >= quota:
        return False, 'حجم اشتراک به پایان رسیده است'
    return True, 'ok'

# --- authentication -------------------------------------------------------
@app.get('/login',response_class=HTMLResponse)
def login_page(request:Request):
    if current_account(request): return RedirectResponse('/',status_code=303)
    return templates.TemplateResponse('login.html',{'request':request,'error':None})
@app.post('/login',response_class=HTMLResponse)
def login(request:Request,username:str=Form(...),password:str=Form(...)):
    uname=username.strip()
    with db() as c:
        recent=c.execute("SELECT COUNT(*) n FROM login_attempts WHERE username=? AND attempted_at>? AND success=0",(uname,datetime.now(timezone.utc).replace(minute=0,second=0,microsecond=0).isoformat())).fetchone()['n']
        row=c.execute('SELECT * FROM accounts WHERE username=? AND active=1',(uname,)).fetchone()
        ok=bool(row and verify_password(password,row['password_hash']) and recent<10)
        c.execute('INSERT INTO login_attempts(username,attempted_at,success) VALUES(?,?,?)',(uname,now(),int(ok)))
    if not ok:
        return templates.TemplateResponse('login.html',{'request':request,'error':'ورود ناموفق است؛ اطلاعات را بررسی کنید یا بعداً تلاش کنید.'},status_code=401)
    request.session.clear(); request.session['account_id']=row['id']
    audit(uname,'login','ورود موفق')
    return RedirectResponse('/',status_code=303)
@app.post('/logout')
def logout(request:Request):
    a=current_account(request); request.session.clear()
    if a: audit(a['username'],'logout','خروج از پنل')
    return RedirectResponse('/login',status_code=303)

# --- main console ---------------------------------------------------------
@app.get('/',response_class=HTMLResponse)
def dashboard(request:Request):
    a=current_account(request)
    if not a: return RedirectResponse('/login',status_code=303)
    if a['role']=='reseller':
        page, offset, limit = _page_params(request)
        q = (request.query_params.get('q') or '').strip()
        subs, subs_total = all_subs(a['id'], limit=limit, offset=offset, q=q)
        reseller_theme=a.get('default_theme') if a.get('default_theme') in SUBSCRIPTION_THEMES else 'emerald'
        pages = max(1, (subs_total + limit - 1) // limit)
        return templates.TemplateResponse('reseller.html',{
            'request':request,'account':a,'subs':subs,'subs_total':subs_total,
            'page':page,'pages':pages,'page_size':limit,'q':q,
            'format_bytes':format_bytes,'themes':SUBSCRIPTION_THEMES,'reseller_theme':reseller_theme})
    refresh_node_health()
    page_c, off_c, lim_c = _page_params(request, 'c')
    page_n, off_n, lim_n = _page_params(request, 'n')
    q = (request.query_params.get('q') or '').strip()
    with db() as c:
        counts={
          'nodes':c.execute('SELECT COUNT(*) n FROM nodes').fetchone()['n'],
          'online':c.execute("SELECT COUNT(*) n FROM nodes WHERE status='online'").fetchone()['n'],
          'inbounds':c.execute('SELECT COUNT(*) n FROM inbounds').fetchone()['n'],
          'outbounds':c.execute('SELECT COUNT(*) n FROM outbounds').fetchone()['n'],
          'clients':c.execute('SELECT COUNT(*) n FROM managed_subscriptions').fetchone()['n'],
          'resellers':c.execute("SELECT COUNT(*) n FROM accounts WHERE role='reseller'").fetchone()['n']}
        reps=[dict(x) for x in c.execute(
            "SELECT id,username,active,created_at,balance,commission FROM accounts WHERE role='reseller' ORDER BY id DESC LIMIT ?",
            (LIST_HARD_CAP,)).fetchall()]
        theme_row=c.execute("SELECT setting_value FROM panel_settings WHERE setting_key='subscription_theme'").fetchone()
        subscription_theme=theme_row['setting_value'] if theme_row else 'emerald'
        logs=[dict(x) for x in c.execute('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 12').fetchall()]
        inbounds=[dict(x) for x in c.execute(
            'SELECT i.*,n.name node_name FROM inbounds i JOIN nodes n ON n.id=i.node_id ORDER BY i.id DESC LIMIT ?',
            (LIST_HARD_CAP,)).fetchall()]
        outbounds=[dict(x) for x in c.execute(
            'SELECT o.*,n.name node_name FROM outbounds o JOIN nodes n ON n.id=o.node_id ORDER BY o.id DESC LIMIT ?',
            (LIST_HARD_CAP,)).fetchall()]
    nodes, nodes_total = all_nodes(limit=lim_n, offset=off_n)
    subs, subs_total = all_subs(limit=lim_c, offset=off_c, q=q)
    return templates.TemplateResponse('dashboard.html',{
        'request':request,'account':a,'counts':counts,
        'nodes':nodes,'nodes_total':nodes_total,'n_page':page_n,'n_pages':max(1,(nodes_total+lim_n-1)//lim_n),
        'subs':subs,'subs_total':subs_total,'c_page':page_c,'c_pages':max(1,(subs_total+lim_c-1)//lim_c),
        'page_size':lim_c,'resellers':reps,'logs':logs,'inbounds':inbounds,'outbounds':outbounds,
        'demo':DEMO_MODE,'subscription_theme':subscription_theme,'select_nodes':nodes_for_select(),'q':q})

# --- nodes ---------------------------------------------------------------
@app.post('/admin/nodes')
def create_node(request:Request,name:str=Form(...),host:str=Form(...),region:str=Form('')):
    a=require_account(request,'admin'); nid='node_'+secrets.token_hex(5)
    if len(name.strip())<2 or len(host.strip())<3: raise HTTPException(400,'نام و آدرس نود معتبر نیست')
    with db() as c: c.execute('INSERT INTO nodes(id,name,host,region,status,created_at) VALUES(?,?,?,?,?,?)',(nid,name.strip()[:80],host.strip()[:255],region.strip()[:60],'pending',now()))
    audit(a['username'],'node.create',f'{name} · {host}'); return redirect_tab('nodes')
@app.post('/admin/nodes/{node_id}/delete')
def delete_node(request:Request,node_id:str):
    a=require_account(request,'admin')
    with db() as c: c.execute('DELETE FROM nodes WHERE id=?',(node_id,))
    audit(a['username'],'node.delete',node_id); return redirect_tab('nodes')

# --- inbounds (stored configuration catalogue; not yet applied to daemons) -
@app.post('/admin/inbounds')
def create_inbound(
    request: Request,
    name: str = Form(...),
    protocol: str = Form(...),
    port: int = Form(...),
    node_id: str = Form(...),
    remark: str = Form(''),
    config_json: str = Form(''),
):
    a = require_account(request, 'admin')
    allowed = {'VLESS', 'VMess', 'Trojan', 'Shadowsocks', 'WireGuard', 'Hysteria2', 'TUIC', 'OpenVPN', 'IPsec', 'GRE', 'IPIP', 'VXLAN', 'TCP Forward', 'UDP Forward', 'SSH'}
    if protocol not in allowed or not 1 <= port <= 65535:
        raise HTTPException(400, 'پروتکل یا پورت معتبر نیست')
    if config_json and config_json.strip():
        try:
            cfg = json.loads(config_json)
            if not isinstance(cfg, dict):
                raise ValueError('not object')
        except Exception:
            raise HTTPException(400, 'config_json باید JSON شیء معتبر باشد')
    else:
        cfg = default_inbound_config(protocol)
    with db() as c:
        if not c.execute('SELECT id FROM nodes WHERE id=?', (node_id,)).fetchone():
            raise HTTPException(404, 'نود پیدا نشد')
        c.execute(
            'INSERT INTO inbounds(name,protocol,port,node_id,remark,created_at,config_json) VALUES(?,?,?,?,?,?,?)',
            (name.strip()[:80], protocol, port, node_id, remark[:200], now(), json.dumps(cfg, ensure_ascii=False)),
        )
    audit(a['username'], 'inbound.create', f'{protocol}:{port} on {node_id}')
    return redirect_tab('inbounds')
@app.post('/admin/inbounds/{inbound_id}/toggle')
def toggle_inbound(request:Request,inbound_id:int):
    a=require_account(request,'admin')
    with db() as c:
        r=c.execute('SELECT enabled,name FROM inbounds WHERE id=?',(inbound_id,)).fetchone()
        if not r: raise HTTPException(404,'ورودی پیدا نشد')
        c.execute('UPDATE inbounds SET enabled=? WHERE id=?',(0 if r['enabled'] else 1,inbound_id))
    audit(a['username'],'inbound.toggle',r['name']); return redirect_tab('inbounds')
@app.post('/admin/inbounds/{inbound_id}/delete')
def delete_inbound(request:Request,inbound_id:int):
    a=require_account(request,'admin')
    with db() as c: c.execute('DELETE FROM inbounds WHERE id=?',(inbound_id,))
    audit(a['username'],'inbound.delete',str(inbound_id)); return redirect_tab('inbounds')

# --- outbounds -------------------------------------------------------------
OUTBOUND_TYPES = {
 'freedom','blackhole','dns','socks','http','shadowsocks','wireguard','openvpn','ipsec',
 'ssh','trojan','vless','vmess','hysteria2','tuic','tor','direct','reject','selector','urltest',
 'tcp','udp','wireguard-go','gre','ipip','vxlan','tproxy','tun','http-connect','socks5'
}

def validate_outbound_config(kind, raw):
    try: cfg=json.loads(raw or '{}')
    except json.JSONDecodeError: raise HTTPException(400,'ساختار تنظیمات باید JSON معتبر باشد')
    if not isinstance(cfg,dict): raise HTTPException(400,'تنظیمات باید یک شیء JSON باشد')
    endpoint_types={'socks','socks5','http','http-connect','ssh','trojan','vless','vmess','shadowsocks','hysteria2','tuic'}
    if kind in endpoint_types:
        server=cfg.get('server') or cfg.get('address') or cfg.get('endpoint')
        port=cfg.get('server_port',cfg.get('port'))
        if not isinstance(server,str) or not server.strip(): raise HTTPException(400,'برای این نوع Outbound مقدار server لازم است')
        if not isinstance(port,int) or not 1<=port<=65535: raise HTTPException(400,'پورت server_port باید بین 1 تا 65535 باشد')
    if kind=='dns':
        servers=cfg.get('servers')
        if not isinstance(servers,list) or not servers: raise HTTPException(400,'برای DNS حداقل یک سرور در آرایه servers وارد کنید')
        if any(not isinstance(x,(str,dict)) for x in servers): raise HTTPException(400,'هر DNS server باید متن یا شیء JSON باشد')
    if kind=='wireguard':
        iface=cfg.get('interface') if isinstance(cfg.get('interface'),dict) else cfg
        if not (iface.get('private_key') or iface.get('PrivateKey')): raise HTTPException(400,'کلید خصوصی WireGuard در interface.private_key لازم است')
        if not (iface.get('address') or iface.get('addresses')): raise HTTPException(400,'آدرس Interface در address لازم است')
        if not isinstance(cfg.get('peers'),list) or not cfg['peers']: raise HTTPException(400,'حداقل یک Peer در peers لازم است')
    if kind=='openvpn':
        text=cfg.get('config_text') or cfg.get('client_config')
        if not isinstance(text,str) or 'client' not in text.split() or not any(line.strip().startswith('remote ') for line in text.splitlines()):
            raise HTTPException(400,'برای OpenVPN کانفیگ کلاینت شامل client و remote در config_text لازم است')
    return cfg

@app.post('/admin/outbounds')
def create_outbound(request:Request,name:str=Form(...),kind:str=Form(...),node_id:str=Form(...),config_json:str=Form('{}')):
    a=require_account(request,'admin'); kind=kind.strip().lower()
    if kind not in OUTBOUND_TYPES: raise HTTPException(400,'نوع Outbound پشتیبانی نمی‌شود')
    if len(name.strip())<2: raise HTTPException(400,'نام Outbound معتبر نیست')
    cfg=validate_outbound_config(kind,config_json)
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        if not c.execute('SELECT id FROM nodes WHERE id=?',(node_id,)).fetchone(): raise HTTPException(404,'نود پیدا نشد')
        c.execute('INSERT INTO outbounds(name,type,node_id,config_json,created_at) VALUES(?,?,?,?,?)',(name.strip()[:80],kind,node_id,json.dumps(cfg,ensure_ascii=False),now()))
    audit(a['username'],'outbound.create',f'{kind} · {name} · {node_id}'); return redirect_tab('outbounds')

@app.post('/admin/outbounds/{outbound_id}/toggle')
def toggle_outbound(request:Request,outbound_id:int):
    a=require_account(request,'admin')
    with db() as c:
        r=c.execute('SELECT enabled,name FROM outbounds WHERE id=?',(outbound_id,)).fetchone()
        if not r: raise HTTPException(404,'Outbound پیدا نشد')
        c.execute('UPDATE outbounds SET enabled=? WHERE id=?',(0 if r['enabled'] else 1,outbound_id))
    audit(a['username'],'outbound.toggle',r['name']); return redirect_tab('outbounds')

@app.post('/admin/outbounds/{outbound_id}/delete')
def delete_outbound(request:Request,outbound_id:int):
    a=require_account(request,'admin')
    with db() as c: c.execute('DELETE FROM outbounds WHERE id=?',(outbound_id,))
    audit(a['username'],'outbound.delete',str(outbound_id)); return redirect_tab('outbounds')


# --- managed DNS forwarders with explicit client IP/CIDR ACLs --------------
def _parse_dns_profile_inputs(listen_ip: str, port: int, upstreams_raw: str, allowed_raw: str):
    try:
        bind_ip = str(ipaddress.ip_address(listen_ip.strip()))
    except ValueError:
        raise HTTPException(400, 'Listen IP معتبر نیست')
    if not 1 <= int(port) <= 65535:
        raise HTTPException(400, 'پورت DNS باید بین 1 تا 65535 باشد')
    try:
        upstreams = json.loads(upstreams_raw)
    except Exception:
        upstreams = [x.strip() for x in upstreams_raw.replace(',', '\n').splitlines() if x.strip()]
    if not isinstance(upstreams, list) or not upstreams:
        raise HTTPException(400, 'حداقل یک DNS upstream وارد کنید')
    clean_upstreams = []
    for item in upstreams:
        value = item.get('address') if isinstance(item, dict) else item
        if not isinstance(value, str) or not value.strip():
            raise HTTPException(400, 'آدرس upstream نامعتبر است')
        value = value.strip()
        # Unbound forward-addr accepts IP addresses; hostnames are intentionally rejected
        # to avoid bootstrapping loops and ambiguous resolver behavior.
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise HTTPException(400, f'Upstream باید IP باشد: {value}')
        clean_upstreams.append(value)
    allowed = []
    for item in allowed_raw.replace(',', '\n').splitlines():
        value = item.strip()
        if not value:
            continue
        try:
            network = ipaddress.ip_network(value, strict=False)
            if network.prefixlen == 0:
                raise HTTPException(400, 'استفاده از CIDR عمومی /0 برای جلوگیری از Open Resolver مجاز نیست')
            allowed.append(str(network))
        except ValueError:
            raise HTTPException(400, f'IP/CIDR مجاز نامعتبر است: {value}')
    if not allowed:
        raise HTTPException(400, 'برای جلوگیری از Open Resolver حداقل یک IP یا CIDR مجاز لازم است')
    return bind_ip, int(port), list(dict.fromkeys(clean_upstreams)), list(dict.fromkeys(allowed))

@app.get('/admin/dns', response_class=HTMLResponse)
def dns_management_page(request: Request):
    require_account(request, 'admin')
    with db() as c:
        profiles = [dict(x) for x in c.execute(
            'SELECT d.*,n.name AS node_name FROM dns_profiles d JOIN nodes n ON n.id=d.node_id ORDER BY d.id DESC'
        ).fetchall()]
        nodes = [dict(x) for x in c.execute('SELECT id,name FROM nodes ORDER BY name').fetchall()]
    node_options = ''.join(f'<option value="{html.escape(n["id"], quote=True)}">{html.escape(n["name"])}</option>' for n in nodes)
    rows = ''.join(
        '<tr><td>' + html.escape(p['name']) + '</td><td>' + html.escape(p['node_name']) +
        '</td><td>' + html.escape(p['listen_ip']) + ':' + str(p['port']) +
        '</td><td><code>' + html.escape(', '.join(json.loads(p['allowed_cidrs_json']))) +
        '</code></td><td>' + ('فعال' if p['enabled'] else 'غیرفعال') +
        '</td><td><form method="post" action="/admin/dns/' + str(p['id']) + '/toggle"><button>تغییر وضعیت</button></form> ' +
        '<form method="post" action="/admin/dns/' + str(p['id']) + '/delete"><button>حذف</button></form></td></tr>'
        for p in profiles
    ) or '<tr><td colspan="6">هنوز DNS تعریف نشده است.</td></tr>'
    return HTMLResponse('''<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
    <title>DNS مدیریت‌شده | Multi-Tunnel</title><style>body{font-family:Tahoma,Arial;background:#101522;color:#edf2f7;margin:32px}
    main{max-width:1000px;margin:auto}section{background:#1b2435;padding:22px;border-radius:14px;margin:18px 0}
    input,select,textarea,button{box-sizing:border-box;padding:10px;margin:6px 0;border-radius:8px;border:1px solid #46536b;background:#101827;color:white;width:100%}
    button{cursor:pointer;background:#167c67}table{width:100%;border-collapse:collapse}td,th{padding:10px;border-bottom:1px solid #39465b;text-align:right}
    code{direction:ltr;display:inline-block}small{color:#bdc8d8}</style><main><h1>مدیریت DNS</h1>
    <p><a href="/">بازگشت به داشبورد</a></p><section><h2>ساخت DNS Forwarder</h2>
    <form method="post" action="/admin/dns"><label>نام سرویس</label><input name="name" required minlength="2">
    <label>نود</label><select name="node_id" required>''' + node_options + '''</select>
    <label>آدرس Listen IP</label><input name="listen_ip" value="0.0.0.0" required>
    <label>پورت</label><input name="port" type="number" min="1" max="65535" value="5353" required>
    <label>Upstream DNS (هر IP در یک خط)</label><textarea name="upstreams" rows="3" placeholder="1.1.1.1&#10;8.8.8.8" required></textarea>
    <label>IP یا CIDRهای مجاز (هرکدام در یک خط)</label><textarea name="allowed_cidrs" rows="4" placeholder="203.0.113.10/32&#10;2001:db8::/64" required></textarea>
    <small>دسترسی پیش‌فرض مسدود است؛ فقط IP/CIDRهای بالا اجازه Query دارند. برای هر نود فعلاً یک پروفایل DNS تعریف می‌شود.</small>
    <button type="submit">ذخیره DNS</button></form></section><section><h2>DNSهای تعریف‌شده</h2>
    <table><thead><tr><th>نام</th><th>نود</th><th>Listen</th><th>IPهای مجاز</th><th>وضعیت</th><th>عملیات</th></tr></thead><tbody>''' + rows + '''</tbody></table></section></main></html>''')

@app.post('/admin/dns')
def create_dns_profile(
    request: Request, name: str = Form(...), node_id: str = Form(...),
    listen_ip: str = Form('0.0.0.0'), port: int = Form(5353),
    upstreams: str = Form(...), allowed_cidrs: str = Form(...)
):
    account = require_account(request, 'admin')
    bind_ip, dns_port, servers, cidrs = _parse_dns_profile_inputs(listen_ip, port, upstreams, allowed_cidrs)
    if len(name.strip()) < 2:
        raise HTTPException(400, 'نام DNS باید حداقل دو حرف باشد')
    with db() as c:
        if not c.execute('SELECT id FROM nodes WHERE id=?', (node_id,)).fetchone():
            raise HTTPException(404, 'نود پیدا نشد')
        if c.execute('SELECT id FROM dns_profiles WHERE node_id=?', (node_id,)).fetchone():
            raise HTTPException(409, 'برای هر نود فقط یک DNS profile تعریف کنید تا ACLها با هم تداخل نداشته باشند')
        c.execute('''INSERT INTO dns_profiles(name,node_id,listen_ip,port,upstreams_json,allowed_cidrs_json,created_at)
                     VALUES(?,?,?,?,?,?,?)''',
                  (name.strip()[:80], node_id, bind_ip, dns_port, json.dumps(servers), json.dumps(cidrs), now()))
        profile_id = c.execute('SELECT last_insert_rowid()').fetchone()[0]
    audit(account['username'], 'dns.create', f'{name} · {node_id} · {len(cidrs)} ACL entries')
    return RedirectResponse('/admin/dns', status_code=303)

@app.post('/admin/dns/{profile_id}/toggle')
def toggle_dns_profile(request: Request, profile_id: int):
    account = require_account(request, 'admin')
    with db() as c:
        row = c.execute('SELECT enabled,name FROM dns_profiles WHERE id=?', (profile_id,)).fetchone()
        if not row:
            raise HTTPException(404, 'DNS profile پیدا نشد')
        c.execute('UPDATE dns_profiles SET enabled=? WHERE id=?', (0 if row['enabled'] else 1, profile_id))
    audit(account['username'], 'dns.toggle', row['name'])
    return RedirectResponse('/admin/dns', status_code=303)

@app.post('/admin/dns/{profile_id}/delete')
def delete_dns_profile(request: Request, profile_id: int):
    account = require_account(request, 'admin')
    with db() as c:
        row = c.execute('SELECT name FROM dns_profiles WHERE id=?', (profile_id,)).fetchone()
        if not row:
            raise HTTPException(404, 'DNS profile پیدا نشد')
        c.execute('DELETE FROM dns_profiles WHERE id=?', (profile_id,))
    audit(account['username'], 'dns.delete', row['name'])
    return RedirectResponse('/admin/dns', status_code=303)

# --- clients and subscriptions -------------------------------------------
def choose_least_loaded_node(c):
    rows=c.execute("""SELECT n.id,n.status,n.cpu,n.ram,n.disk,
        (SELECT COUNT(*) FROM managed_subscriptions s WHERE s.assigned_node_id=n.id AND s.active=1) AS users
        FROM nodes n ORDER BY CASE WHEN n.status='online' THEN 0 ELSE 1 END,
        CASE WHEN EXISTS (SELECT 1 FROM inbounds i WHERE i.node_id=n.id AND i.enabled=1 AND UPPER(i.protocol) IN ('VLESS','VMESS','TROJAN','SHADOWSOCKS','HYSTERIA2','TUIC')) THEN 0 ELSE 1 END,
        (COALESCE(n.cpu,0)*0.35+COALESCE(n.ram,0)*0.35+COALESCE(n.disk,0)*0.10+
         MIN(100,(SELECT COUNT(*) FROM managed_subscriptions s WHERE s.assigned_node_id=n.id AND s.active=1)*2.0)*0.20) ASC,
        n.created_at ASC LIMIT 1""").fetchone()
    return rows['id'] if rows else None

def notify_telegram(message: str):
    token=os.getenv('MULTITUNNEL_TELEGRAM_BOT_TOKEN','').strip()
    chat_id=os.getenv('MULTITUNNEL_TELEGRAM_CHAT_ID','').strip()
    if not token or not chat_id: return False
    try:
        import requests
        response=requests.post(f'https://api.telegram.org/bot{token}/sendMessage',
            json={'chat_id':chat_id,'text':message[:3900],'disable_web_page_preview':True},timeout=4)
        return response.ok
    except Exception: return False

def make_subscription(owner_id,username,plan,quota,expiry,note='',subscription_theme='',max_devices=3):
    sid=secrets.token_urlsafe(12).replace('-','').replace('_','')
    client_uuid=str(uuidlib.uuid4())
    client_pass=secrets.token_urlsafe(16)
    device_key=secrets.token_urlsafe(24)
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        assigned_node=choose_least_loaded_node(c)
        c.execute(
            'INSERT INTO managed_subscriptions(username,sub_id,owner_id,plan,quota_gb,expiry,created_at,note,subscription_theme,client_uuid,client_pass,assigned_node_id,max_devices) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
            (username,sid,owner_id,plan,quota,expiry,now(),note[:200],subscription_theme,client_uuid,client_pass,assigned_node,max(1,min(20,int(max_devices)))))
        c.execute('INSERT INTO subscription_devices(sub_id,device_key,device_name,client_uuid,client_pass,created_at) VALUES(?,?,?,?,?,?)',
                  (sid,device_key,'دستگاه اول',client_uuid,client_pass,now()))
    notify_telegram(f'اشتراک جدید در Multi-Tunnel\nکاربر: {username}\\nحجم: {quota} GB\\nانقضا: {expiry}\\nنود تخصیص‌یافته: {assigned_node or "تخصیص‌نیافته"}')
    return sid
@app.post('/admin/subscriptions')
def admin_create_subscription(request:Request,username:str=Form(...),plan:str=Form(''),quota_gb:int=Form(...),expiry:str=Form(...),note:str=Form(''),max_devices:int=Form(3)):
    a=require_account(request,'admin'); username=username.strip(); plan=(plan or '').strip() or 'سفارشی'
    if len(username)<3 or not 0<=quota_gb<=100000 or expiry_passed(expiry) or not 1<=max_devices<=20: raise HTTPException(400,'اطلاعات اشتراک معتبر نیست')
    sid=make_subscription(a['id'],username,plan[:60],quota_gb,expiry,note,get_subscription_theme(),max_devices)
    audit(a['username'],'subscription.create',f'{username} · {sid}'); return RedirectResponse('/#clients',status_code=303)
@app.post('/reseller/subscriptions')
def reseller_create_subscription(
    request: Request,
    username: str = Form(...),
    plan: str = Form(''),
    quota_gb: int = Form(30),
    expiry: str = Form(...),
    note: str = Form(''),
    theme: str = Form(''),
    max_devices: int = Form(3),
):
    """نماینده فقط می‌تواند اشتراک متعلق به خودش بسازد و قالب همان اشتراک را انتخاب کند."""
    a = require_account(request, 'reseller')
    username = username.strip()
    plan = (plan or '').strip() or 'سفارشی'
    if len(username) < 3 or not 0 <= quota_gb <= 100000 or expiry_passed(expiry) or not 1 <= max_devices <= 20:
        raise HTTPException(400, 'اطلاعات اشتراک معتبر نیست')
    # قالب فقط برای کانفیگ‌هایی که خود نماینده می‌سازد؛ در صورت نبود/نامعتبر از قالب پیش‌فرض خودش
    chosen = (theme or '').strip()
    if chosen not in SUBSCRIPTION_THEMES:
        chosen = a.get('default_theme') if a.get('default_theme') in SUBSCRIPTION_THEMES else 'emerald'
    sid = make_subscription(a['id'], username, plan[:60], quota_gb, expiry, note, chosen, max_devices)
    audit(a['username'], 'subscription.create', f'{username} · {sid} · theme={chosen}')
    return RedirectResponse('/', status_code=303)

@app.post('/reseller/subscription-theme')
def reseller_set_subscription_theme(request: Request, theme: str = Form(...)):
    """نماینده فقط قالب پیش‌فرض خودش را عوض می‌کند (روی کانفیگ‌های بعدی خودش اثر دارد)."""
    a = require_account(request, 'reseller')
    if theme not in SUBSCRIPTION_THEMES:
        raise HTTPException(400, 'قالب انتخاب‌شده معتبر نیست')
    with db() as c:
        c.execute('UPDATE accounts SET default_theme=? WHERE id=?', (theme, a['id']))
    audit(a['username'], 'reseller.theme', SUBSCRIPTION_THEMES[theme])
    return RedirectResponse('/', status_code=303)
@app.post('/admin/subscriptions/{sub_id}/toggle')
def toggle_subscription(request:Request,sub_id:str):
    a=require_account(request,'admin')
    with db() as c:
        r=c.execute('SELECT active,username FROM managed_subscriptions WHERE sub_id=?',(sub_id,)).fetchone()
        if not r: raise HTTPException(404,'اشتراک پیدا نشد')
        c.execute('UPDATE managed_subscriptions SET active=? WHERE sub_id=?',(0 if r['active'] else 1,sub_id))
    audit(a['username'],'subscription.toggle',r['username']); return redirect_tab('clients')
@app.post('/admin/subscriptions/{sub_id}/delete')
def delete_subscription(request:Request,sub_id:str):
    a=require_account(request,'admin')
    with db() as c: c.execute('DELETE FROM managed_subscriptions WHERE sub_id=?',(sub_id,))
    audit(a['username'],'subscription.delete',sub_id); return redirect_tab('clients')

@app.post('/admin/subscriptions/{sub_id}/reset-traffic')
def admin_reset_traffic(request: Request, sub_id: str):
    a = require_account(request, 'admin')
    with db() as c:
        r = c.execute('SELECT username FROM managed_subscriptions WHERE sub_id=?', (sub_id,)).fetchone()
        if not r:
            raise HTTPException(404, 'اشتراک پیدا نشد')
        c.execute('UPDATE managed_subscriptions SET used_gb=0 WHERE sub_id=?', (sub_id,))
    audit(a['username'], 'subscription.reset_traffic', r['username'])
    return redirect_tab('clients')

@app.post('/admin/subscriptions/{sub_id}/extend')
def admin_extend_sub(request: Request, sub_id: str, days: int = Form(30)):
    a = require_account(request, 'admin')
    days = max(1, min(3650, int(days)))
    with db() as c:
        r = c.execute('SELECT username,expiry FROM managed_subscriptions WHERE sub_id=?', (sub_id,)).fetchone()
        if not r:
            raise HTTPException(404, 'اشتراک پیدا نشد')
        try:
            base = date.fromisoformat(str(r['expiry'])[:10])
        except Exception:
            base = date.today()
        if base < date.today():
            base = date.today()
        new_exp = (base + timedelta(days=days)).isoformat()
        c.execute('UPDATE managed_subscriptions SET expiry=? WHERE sub_id=?', (new_exp, sub_id))
    audit(a['username'], 'subscription.extend', f"{r['username']} +{days}d")
    return redirect_tab('clients')


# --- bulk subscription operations ----------------------------------------
def _bulk_apply_subscriptions(account, sub_ids, action, reseller=False, days=30):
    ids=list(dict.fromkeys([str(x).strip() for x in (sub_ids or []) if str(x).strip()]))[:200]
    if not ids: raise HTTPException(400,'حداقل یک اشتراک انتخاب کنید')
    if action not in {'enable','disable','toggle','reset_traffic','delete','extend','rebalance'}:
        raise HTTPException(400,'عملیات گروهی نامعتبر است')
    if action=='extend': days=max(1,min(3650,int(days)))
    changed=0
    with db() as c:
        c.execute('BEGIN IMMEDIATE')
        for sid in ids:
            query='SELECT * FROM managed_subscriptions WHERE sub_id=?'
            args=[sid]
            if reseller:
                query+=' AND owner_id=?'
                args.append(account['id'])
            row=c.execute(query,args).fetchone()
            if not row: continue
            if action in ('enable','disable','toggle'):
                active=(1 if action=='enable' else 0 if action=='disable' else 0 if row['active'] else 1)
                c.execute('UPDATE managed_subscriptions SET active=? WHERE sub_id=?',(active,sid))
            elif action=='reset_traffic':
                c.execute('UPDATE managed_subscriptions SET used_gb=0 WHERE sub_id=?',(sid,))
            elif action=='rebalance':
                if reseller: raise HTTPException(403,'تغییر نود فقط توسط مدیر مجاز است')
                c.execute('UPDATE managed_subscriptions SET assigned_node_id=NULL WHERE sub_id=?',(sid,))
                target=choose_least_loaded_node(c)
                c.execute('UPDATE managed_subscriptions SET assigned_node_id=? WHERE sub_id=?',(target,sid))
            elif action=='delete':
                c.execute('DELETE FROM managed_subscriptions WHERE sub_id=?',(sid,))
            elif action=='extend':
                try: base=date.fromisoformat(str(row['expiry'])[:10])
                except Exception: base=date.today()
                if base<date.today(): base=date.today()
                c.execute('UPDATE managed_subscriptions SET expiry=? WHERE sub_id=?',((base+timedelta(days=days)).isoformat(),sid))
            changed+=1
    audit(account['username'],'subscription.bulk',f'action={action}; changed={changed}')
    notify_telegram(f'عملیات گروهی اشتراک‌ها\\nاپراتور: {account["username"]}\\nعملیات: {action}\\nتعداد: {changed}')
    return changed

@app.post('/admin/subscriptions/bulk')
def admin_bulk_subscriptions(request:Request, sub_ids:list[str]=Form(...), action:str=Form(...), days:int=Form(30)):
    a=require_account(request,'admin')
    _bulk_apply_subscriptions(a,sub_ids,action,False,days)
    return redirect_tab('clients')

@app.post('/reseller/subscriptions/bulk')
def reseller_bulk_subscriptions(request:Request, sub_ids:list[str]=Form(...), action:str=Form(...), days:int=Form(30)):
    a=require_account(request,'reseller')
    _bulk_apply_subscriptions(a,sub_ids,action,True,days)
    return RedirectResponse('/',status_code=303)

# --- reseller self-service on OWN subscriptions only ---------------------
def _reseller_owned_sub(account_id: int, sub_id: str):
    with db() as c:
        r = c.execute(
            'SELECT * FROM managed_subscriptions WHERE sub_id=? AND owner_id=?',
            (sub_id, account_id),
        ).fetchone()
    if not r:
        raise HTTPException(404, 'اشتراک پیدا نشد یا متعلق به شما نیست')
    return dict(r)

@app.post('/reseller/subscriptions/{sub_id}/toggle')
def reseller_toggle_sub(request: Request, sub_id: str):
    a = require_account(request, 'reseller')
    r = _reseller_owned_sub(a['id'], sub_id)
    with db() as c:
        c.execute('UPDATE managed_subscriptions SET active=? WHERE sub_id=? AND owner_id=?',
                  (0 if r['active'] else 1, sub_id, a['id']))
    audit(a['username'], 'reseller.sub.toggle', r['username'])
    return RedirectResponse('/', status_code=303)

@app.post('/reseller/subscriptions/{sub_id}/delete')
def reseller_delete_sub(request: Request, sub_id: str):
    a = require_account(request, 'reseller')
    r = _reseller_owned_sub(a['id'], sub_id)
    with db() as c:
        c.execute('DELETE FROM managed_subscriptions WHERE sub_id=? AND owner_id=?', (sub_id, a['id']))
    audit(a['username'], 'reseller.sub.delete', r['username'])
    return RedirectResponse('/', status_code=303)

@app.post('/reseller/subscriptions/{sub_id}/reset-traffic')
def reseller_reset_traffic(request: Request, sub_id: str):
    a = require_account(request, 'reseller')
    r = _reseller_owned_sub(a['id'], sub_id)
    with db() as c:
        c.execute('UPDATE managed_subscriptions SET used_gb=0 WHERE sub_id=? AND owner_id=?', (sub_id, a['id']))
    audit(a['username'], 'reseller.sub.reset_traffic', r['username'])
    return RedirectResponse('/', status_code=303)

@app.post('/reseller/subscriptions/{sub_id}/extend')
def reseller_extend_sub(request: Request, sub_id: str, days: int = Form(30)):
    a = require_account(request, 'reseller')
    r = _reseller_owned_sub(a['id'], sub_id)
    days = max(1, min(3650, int(days)))
    try:
        base = date.fromisoformat(str(r['expiry'])[:10])
    except Exception:
        base = date.today()
    if base < date.today():
        base = date.today()
    new_exp = (base + timedelta(days=days)).isoformat()
    with db() as c:
        c.execute('UPDATE managed_subscriptions SET expiry=? WHERE sub_id=? AND owner_id=?',
                  (new_exp, sub_id, a['id']))
    audit(a['username'], 'reseller.sub.extend', f"{r['username']} +{days}d")
    return RedirectResponse('/', status_code=303)

# --- resellers ------------------------------------------------------------
@app.post('/admin/resellers')
def create_reseller(request:Request,username:str=Form(...),password:str=Form(...),commission:float=Form(0)):
    a=require_account(request,'admin'); username=username.strip()
    if len(username)<3 or len(password)<10 or not 0<=commission<=100: raise HTTPException(400,'نام حداقل ۳، رمز حداقل ۱۰ کاراکتر و درصد کمیسیون بین صفر تا صد باشد')
    try:
        with db() as c: c.execute('INSERT INTO accounts(username,password_hash,role,created_at,commission) VALUES(?,?,?,?,?)',(username,hash_password(password),'reseller',now(),commission))
    except sqlite3.IntegrityError: raise HTTPException(409,'این نام کاربری قبلاً ثبت شده است')
    audit(a['username'],'reseller.create',username); return redirect_tab('resellers')
@app.post('/admin/resellers/{rid}/toggle')
def toggle_reseller(request:Request,rid:int):
    a=require_account(request,'admin')
    with db() as c:
        r=c.execute("SELECT active,username FROM accounts WHERE id=? AND role='reseller'",(rid,)).fetchone()
        if not r: raise HTTPException(404,'نماینده پیدا نشد')
        c.execute('UPDATE accounts SET active=? WHERE id=?',(0 if r['active'] else 1,rid))
    audit(a['username'],'reseller.toggle',r['username']); return redirect_tab('resellers')
# --- subscription appearance settings ------------------------------------
SUBSCRIPTION_THEMES = {
    'emerald': 'سبز نئونی',
    'midnight': 'نیمه‌شب بنفش',
    'ocean': 'اقیانوسی',
    'light': 'روشن مینیمال',
    'crimson': 'قرمز سایبر',
    'aurora': 'شفق قطبی · چیدمان جدید',
    'terminal': 'ترمینال · چیدمان فنی',
    'glass': 'گلس · چیدمان شیشه‌ای',
    'paper': 'پرمیوم · چیدمان روشن',
    'goldgreen': 'Gold Green · داشبورد زمردی',
    'royal': 'رویال کلاسیک · حلقه مصرف',
    'noir': 'نوآر · نوار زمانی',
    'pulse': 'پالس نئون · گیج دایره‌ای',
    'sand': 'شنی گرم · کارت‌های آماری'
}

@app.post('/admin/subscription-theme')
def set_subscription_theme(request:Request, theme:str=Form(...)):
    a=require_account(request,'admin')
    if theme not in SUBSCRIPTION_THEMES:
        raise HTTPException(400,'قالب انتخاب‌شده معتبر نیست')
    with db() as c:
        c.execute("INSERT INTO panel_settings(setting_key,setting_value) VALUES('subscription_theme',?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value",(theme,))
    audit(a['username'],'subscription.theme',SUBSCRIPTION_THEMES[theme])
    return redirect_tab('subscription-design')

# --- subscription endpoints ----------------------------------------------
def get_subscription_theme():
    with db() as c:
        row=c.execute("SELECT setting_value FROM panel_settings WHERE setting_key='subscription_theme'").fetchone()
    value=row['setting_value'] if row else 'emerald'
    return value if value in SUBSCRIPTION_THEMES else 'emerald'

def _preview_subscription_page(request:Request, theme:str|None):
    """Render sample subscription page for any theme without activating it."""
    chosen = (theme or '').strip()
    if chosen not in SUBSCRIPTION_THEMES:
        chosen = get_subscription_theme()
    sample={'username':'sample_user','active':True,'used_bytes':12*1024**3,'limit_bytes':50*1024**3,'expiry':date.today().isoformat()}
    return templates.TemplateResponse('subscription.html',{'request':request,'user':sample,'active':True,'remaining_days':30,'traffic_percent':24,'raw_sub_url':'https://example.invalid/sub/preview-only','format_bytes':format_bytes,'subscription_theme':chosen})

@app.get('/admin/subscription-preview',response_class=HTMLResponse)
def subscription_preview(request:Request, theme:str=''):
    require_account(request,'admin')
    return _preview_subscription_page(request, theme)

@app.get('/reseller/subscription-preview',response_class=HTMLResponse)
def reseller_subscription_preview(request:Request, theme:str=''):
    require_account(request,'reseller')
    return _preview_subscription_page(request, theme)

def render_subscription_page(request:Request, subscription_id:str, device_key:str|None=None):
    r=get_device_sub_row(subscription_id,device_key) if device_key else get_sub_row(subscription_id)
    if not r: raise HTTPException(404,'اشتراک یا دستگاه پیدا نشد')
    limit=float(r['quota_gb'] or 0)*1024**3; used=int(float(r['used_gb'] or 0)*1024**3)
    ok,_reason=sub_is_servable(r)
    try: remaining=(date.fromisoformat(str(r['expiry'])[:10])-date.today()).days
    except Exception: remaining=None
    sub={'username':r['username'],'active':ok,'used_bytes':used,'limit_bytes':limit,'expiry':r['expiry'],'status':'فعال' if ok else 'غیرفعال'}
    percent=min(100,round((used/limit)*100)) if limit else 0
    devices=active_subscription_devices(subscription_id)
    if device_key:
        raw=str(request.base_url).rstrip('/')+f'/sub/{subscription_id}/device/{device_key}'
        clash_url=raw+'/clash'
        link_sub=r
    elif devices:
        first=devices[0]
        raw=str(request.base_url).rstrip('/')+f'/sub/{subscription_id}/device/{first["device_key"]}'
        clash_url=raw+'/clash'
        link_sub=get_device_sub_row(subscription_id,first['device_key'])
    elif has_subscription_devices(subscription_id):
        raw=''; clash_url=''; link_sub=None
    else:
        raw=str(request.url_for('raw_subscription',subscription_id=subscription_id))
        clash_url=str(request.base_url).rstrip('/')+f'/sub/{subscription_id}/clash'
        link_sub=r
    links=subscription_share_links(link_sub) if ok and link_sub else []
    device_views=[{'name':d['device_name'],'url':str(request.base_url).rstrip('/')+f'/s/{subscription_id}/device/{d["device_key"]}',
                   'active':True,'last_seen':d.get('last_seen') or 'هنوز استفاده نشده',
                   'revoke_url':str(request.base_url).rstrip('/')+f'/s/{subscription_id}/device/{d["device_key"]}/revoke'} for d in devices]
    return templates.TemplateResponse('subscription.html',{
        'request':request,'user':sub,'active':ok,'remaining_days':remaining,'traffic_percent':percent,
        'raw_sub_url':raw,'clash_sub_url':clash_url,'link_count':len(links),
        'format_bytes':format_bytes,
        'subscription_theme':(r.get('subscription_theme') if r.get('subscription_theme') in SUBSCRIPTION_THEMES else get_subscription_theme()),
        'devices':device_views,'device_count':len(devices),'max_devices':int(r.get('max_devices') or 3),
        'current_device':r.get('device_name','') if device_key else ''})

@app.get('/s/{subscription_id}',response_class=HTMLResponse)
def subscription_page(request:Request,subscription_id:str):
    return render_subscription_page(request,subscription_id)

@app.get('/s/{subscription_id}/device/{device_key}',response_class=HTMLResponse)
def subscription_device_page(request:Request,subscription_id:str,device_key:str):
    return render_subscription_page(request,subscription_id,device_key)

@app.post('/s/{subscription_id}/register-device')
def register_subscription_device(request:Request,subscription_id:str,device_name:str=Form('دستگاه جدید')):
    sub=get_sub_row(subscription_id)
    if not sub: raise HTTPException(404,'اشتراک پیدا نشد')
    ok,reason=sub_is_servable(sub)
    if not ok: raise HTTPException(410,reason)
    name=(device_name or 'دستگاه جدید').strip()[:60] or 'دستگاه جدید'
    with db() as c:
        rows=c.execute('SELECT device_key FROM subscription_devices WHERE sub_id=? AND active=1',(subscription_id,)).fetchall()
        maximum=max(1,min(20,int(sub.get('max_devices') or 3)))
        if len(rows)>=maximum: raise HTTPException(409,f'ظرفیت دستگاه پر است؛ حداکثر {maximum} دستگاه')
        history=c.execute('SELECT 1 FROM subscription_devices WHERE sub_id=? LIMIT 1',(subscription_id,)).fetchone()
        if not history:
            uid=sub.get('client_uuid') or str(uuidlib.uuid4())
            password=sub.get('client_pass') or secrets.token_urlsafe(16)
        else:
            uid=str(uuidlib.uuid4()); password=secrets.token_urlsafe(20)
        key=secrets.token_urlsafe(24)
        c.execute('INSERT INTO subscription_devices(sub_id,device_key,device_name,client_uuid,client_pass,created_at) VALUES(?,?,?,?,?,?)',
                  (subscription_id,key,name,uid,password,now()))
    audit('subscription-link','device.register',f'{sub["username"]} · {name}')
    return RedirectResponse(f'/s/{subscription_id}/device/{key}',status_code=303)

@app.post('/s/{subscription_id}/device/{device_key}/revoke')
def revoke_subscription_device(subscription_id:str,device_key:str):
    with db() as c:
        row=c.execute('SELECT device_name FROM subscription_devices WHERE sub_id=? AND device_key=? AND active=1',
                      (subscription_id,device_key)).fetchone()
        if not row: raise HTTPException(404,'دستگاه پیدا نشد')
        c.execute('UPDATE subscription_devices SET active=0 WHERE sub_id=? AND device_key=?',(subscription_id,device_key))
    audit('subscription-link','device.revoke',f'{subscription_id} · {row["device_name"]}')
    return RedirectResponse(f'/s/{subscription_id}',status_code=303)

@app.get('/sub/{subscription_id}',response_class=PlainTextResponse,name='raw_subscription')
def raw_subscription(subscription_id:str, format: str = Query('base64')):
    r = get_sub_row(subscription_id)
    if not r: raise HTTPException(404,'اشتراک پیدا نشد')
    if has_subscription_devices(subscription_id): raise HTTPException(403,'برای دریافت اشتراک از لینک اختصاصی دستگاه استفاده کنید')
    ok, reason = sub_is_servable(r)
    if not ok: raise HTTPException(410, reason)
    r = ensure_client_creds(r)
    fmt = (format or 'base64').lower()
    if fmt in ('plain', 'text', 'raw'):
        body = subscription_payload_text(r)
        return PlainTextResponse(body, media_type='text/plain; charset=utf-8')
    if fmt == 'clash':
        return PlainTextResponse(subscription_payload_clash(r), media_type='text/yaml; charset=utf-8')
    # default: base64 list of share links (v2rayN / many clients)
    return PlainTextResponse(subscription_payload_base64(r), media_type='text/plain; charset=utf-8')

@app.get('/sub/{subscription_id}/device/{device_key}',response_class=PlainTextResponse)
def raw_device_subscription(subscription_id:str,device_key:str,format:str=Query('base64')):
    r=get_device_sub_row(subscription_id,device_key)
    if not r: raise HTTPException(404,'دستگاه پیدا نشد یا لغو شده است')
    ok,reason=sub_is_servable(r)
    if not ok: raise HTTPException(410,reason)
    fmt=(format or 'base64').lower()
    if fmt in ('plain','text','raw'):
        return PlainTextResponse(subscription_payload_text(r),media_type='text/plain; charset=utf-8')
    if fmt=='clash':
        return PlainTextResponse(subscription_payload_clash(r),media_type='text/yaml; charset=utf-8')
    return PlainTextResponse(subscription_payload_base64(r),media_type='text/plain; charset=utf-8')

@app.get('/sub/{subscription_id}/device/{device_key}/clash',response_class=PlainTextResponse)
def clash_device_subscription(subscription_id:str,device_key:str):
    r=get_device_sub_row(subscription_id,device_key)
    if not r: raise HTTPException(404,'دستگاه پیدا نشد یا لغو شده است')
    ok,reason=sub_is_servable(r)
    if not ok: raise HTTPException(410,reason)
    return PlainTextResponse(subscription_payload_clash(r),media_type='text/yaml; charset=utf-8')

@app.get('/sub/{subscription_id}/clash', response_class=PlainTextResponse)
def clash_subscription(subscription_id: str):
    r = get_sub_row(subscription_id)
    if not r: raise HTTPException(404, 'اشتراک پیدا نشد')
    if active_subscription_devices(subscription_id): raise HTTPException(403,'برای دریافت اشتراک از لینک اختصاصی دستگاه استفاده کنید')
    ok, reason = sub_is_servable(r)
    if not ok: raise HTTPException(410, reason)
    r = ensure_client_creds(r)
    return PlainTextResponse(subscription_payload_clash(r), media_type='text/yaml; charset=utf-8')


# --- administrator database backup ----------------------------------------
@app.get('/admin/backup')
def download_database_backup(request: Request):
    account = require_account(request, 'admin')
    fd, backup_path = tempfile.mkstemp(prefix='multitunnel-backup-', suffix='.sqlite3')
    os.close(fd)
    try:
        source = sqlite3.connect(DB_PATH, timeout=30)
        destination = sqlite3.connect(backup_path)
        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()
        audit(account['username'], 'database.backup', 'SQLite consistent snapshot')
        filename = 'multi-tunnel-backup-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S') + '.sqlite3'
        return FileResponse(
            backup_path,
            media_type='application/vnd.sqlite3',
            filename=filename,
            background=BackgroundTask(lambda: os.path.exists(backup_path) and os.unlink(backup_path)),
        )
    except Exception:
        if os.path.exists(backup_path):
            os.unlink(backup_path)
        raise

# --- APIs / agent telemetry ----------------------------------------------
@app.get('/api/health')
def health(): return {'ok':True,'product':'Multi-Tunnel Panel','version':'1.2.0','mode':'demo' if DEMO_MODE else 'management-core'}
@app.get('/api/overview')
def api_overview(request:Request):
    require_account(request,'admin')
    refresh_node_health()
    with db() as c:
        return {'nodes':c.execute('SELECT COUNT(*) FROM nodes').fetchone()[0],'online_nodes':c.execute("SELECT COUNT(*) FROM nodes WHERE status='online'").fetchone()[0], 'inbounds':c.execute('SELECT COUNT(*) FROM inbounds').fetchone()[0], 'outbounds':c.execute('SELECT COUNT(*) FROM outbounds').fetchone()[0], 'subscriptions':c.execute('SELECT COUNT(*) FROM managed_subscriptions').fetchone()[0]}
@app.post('/api/nodes/heartbeat')
def node_heartbeat(payload:dict,authorization:str|None=Header(default=None)):
    token=(authorization or '').removeprefix('Bearer ')
    if not API_TOKEN or API_TOKEN.startswith('CHANGE-') or not secrets.compare_digest(token,API_TOKEN): raise HTTPException(401,'Node API token is not configured or invalid')
    node_id=str(payload.get('node_id',''))
    try:
        cpu=float(payload.get('cpu_percent',0)); ram=float(payload.get('memory_percent',0)); disk=float(payload.get('disk_percent',0))
    except (TypeError, ValueError): raise HTTPException(400,'Invalid node metrics')
    if any(not 0 <= value <= 100 for value in (cpu,ram,disk)):
        raise HTTPException(400,'Node metrics must be percentages between 0 and 100')
    with db() as c:
        r=c.execute('SELECT id,name,status FROM nodes WHERE id=?',(node_id,)).fetchone()
        if not r: raise HTTPException(404,'Node must be registered by admin first')
        c.execute('UPDATE nodes SET status=?,cpu=?,ram=?,disk=?,last_seen=? WHERE id=?',('online',cpu,ram,disk,now(),node_id))
    if r['status']!='online': notify_telegram(f'نود آنلاین شد: {r["name"]} ({node_id})')
    return {'accepted':True,'node_id':node_id}
def _require_node_token(authorization: str | None):
    token = (authorization or '').removeprefix('Bearer ')
    if not API_TOKEN or API_TOKEN.startswith('CHANGE-') or not secrets.compare_digest(token, API_TOKEN):
        raise HTTPException(401, 'Node API token is not configured or invalid')

def _node_exists(node_id: str):
    with db() as c:
        if not c.execute('SELECT id FROM nodes WHERE id=?', (node_id,)).fetchone():
            raise HTTPException(404, 'Unknown node')


@app.post('/api/nodes/traffic')
def node_traffic_report(payload:dict,authorization:str|None=Header(default=None)):
    _require_node_token(authorization)
    node_id=str(payload.get('node_id',''))
    samples=payload.get('users',[])
    if not isinstance(samples,list) or len(samples)>5000:
        raise HTTPException(400,'Invalid traffic sample list')
    total_delta=0
    alerts=[]
    with db() as c:
        if not c.execute('SELECT id FROM nodes WHERE id=?',(node_id,)).fetchone():
            raise HTTPException(404,'Unknown node')
        for sample in samples:
            if not isinstance(sample,dict): continue
            sub_id=str(sample.get('sub_id',''))
            try:
                up=int(sample.get('uplink_bytes',0)); down=int(sample.get('downlink_bytes',0))
            except (TypeError,ValueError):
                continue
            if up<0 or down<0 or up>2**63-1 or down>2**63-1: continue
            exists=c.execute('SELECT sub_id FROM managed_subscriptions WHERE sub_id=?',(sub_id,)).fetchone()
            if not exists: continue
            device_key=str(sample.get('device_key') or 'legacy')[:120]
            old=c.execute('SELECT uplink_bytes,downlink_bytes FROM node_device_counters WHERE node_id=? AND sub_id=? AND device_key=?',(node_id,sub_id,device_key)).fetchone()
            delta_up=up if not old or up<old['uplink_bytes'] else up-old['uplink_bytes']
            delta_down=down if not old or down<old['downlink_bytes'] else down-old['downlink_bytes']
            delta=max(0,delta_up)+max(0,delta_down)
            c.execute('''INSERT INTO node_device_counters(node_id,sub_id,device_key,uplink_bytes,downlink_bytes,updated_at)
                         VALUES(?,?,?,?,?,?) ON CONFLICT(node_id,sub_id,device_key) DO UPDATE SET
                         uplink_bytes=excluded.uplink_bytes,downlink_bytes=excluded.downlink_bytes,updated_at=excluded.updated_at''',
                      (node_id,sub_id,device_key,up,down,now()))
            if delta:
                before=c.execute('SELECT username,quota_gb,used_gb FROM managed_subscriptions WHERE sub_id=?',(sub_id,)).fetchone()
                increment=delta/(1024**3)
                previous=float(before['used_gb'] or 0)
                after=previous+increment
                c.execute('UPDATE managed_subscriptions SET used_gb=? WHERE sub_id=?',(after,sub_id))
                total_delta+=delta
                quota=float(before['quota_gb'] or 0)
                if quota>0 and previous<quota*0.8<=after:
                    alerts.append(f'هشدار مصرف ۸۰٪\\nکاربر: {before["username"]}\\nمصرف: {after:.2f} از {quota:.2f} GB')
                if quota>0 and previous<quota<=after:
                    alerts.append(f'حجم اشتراک تمام شد\\nکاربر: {before["username"]}\\nمصرف: {after:.2f} GB\\nاشتراک از desired state حذف می‌شود.')

    for message in alerts:
        notify_telegram(message)
    return {'accepted':True,'node_id':node_id,'updated_users':len(samples),'delta_bytes':total_delta}

@app.get('/api/nodes/{node_id}/desired-outbounds')
def desired_outbounds(node_id:str, authorization:str|None=Header(default=None)):
    _require_node_token(authorization)
    _node_exists(node_id)
    with db() as c:
        rows=c.execute('SELECT id,name,type,config_json FROM outbounds WHERE node_id=? AND enabled=1 ORDER BY id',(node_id,)).fetchall()
    result=[]
    for r in rows:
        try: cfg=json.loads(r['config_json'])
        except Exception: continue
        result.append({'id':r['id'],'name':r['name'],'type':r['type'],'config':cfg})
    return {'node_id':node_id,'outbounds':result,'generated_at':now()}

@app.get('/api/nodes/{node_id}/desired-users')
def desired_users(node_id: str, authorization: str | None = Header(default=None)):
    """Active subscription identities that must exist on this node's proxy core."""
    _require_node_token(authorization)
    _node_exists(node_id)
    users = []
    with db() as c:
        # All currently servable subscriptions (shared multi-node catalogue model)
        rows = c.execute(
            '''SELECT sub_id, username, client_uuid, client_pass, quota_gb, used_gb, expiry, active
               FROM managed_subscriptions WHERE active=1 AND (assigned_node_id IS NULL OR assigned_node_id=?) ORDER BY id ASC''',
            (node_id,),
        ).fetchall()
        # Inbounds on this node drive which protocols the agent should inject users into
        inbounds = c.execute(
            '''SELECT id, name, protocol, port, config_json FROM inbounds
               WHERE node_id=? AND enabled=1 ORDER BY id ASC''',
            (node_id,),
        ).fetchall()
    users = desired_user_records(rows)
    ib = []
    for row in inbounds:
        d = dict(row)
        if d['protocol'] not in PROXY_INBOUND_PROTOCOLS:
            continue
        cfg = load_inbound_cfg(d)
        ib.append({
            'id': d['id'],
            'name': d['name'],
            'protocol': d['protocol'],
            'port': d['port'],
            'tag': f"mt-in-{d['id']}",
            'config': cfg,
        })
    return {
        'node_id': node_id,
        'users': users,
        'inbounds': ib,
        'user_count': len(users),
        'generated_at': now(),
    }

@app.get('/api/nodes/{node_id}/desired-state')
def desired_state(node_id: str, authorization: str | None = Header(default=None)):
    """Combined desired outbounds + users for one agent poll."""
    _require_node_token(authorization)
    _node_exists(node_id)
    with db() as c:
        ob_rows=c.execute('SELECT id,name,type,config_json FROM outbounds WHERE node_id=? AND enabled=1 ORDER BY id',(node_id,)).fetchall()
        sub_rows=c.execute('SELECT sub_id, username, client_uuid, client_pass, quota_gb, used_gb, expiry, active FROM managed_subscriptions WHERE active=1 AND (assigned_node_id IS NULL OR assigned_node_id=?) ORDER BY id ASC',(node_id,)).fetchall()
        ib_rows=c.execute('SELECT id, name, protocol, port, config_json FROM inbounds WHERE node_id=? AND enabled=1 ORDER BY id ASC',(node_id,)).fetchall()
    outbounds=[]
    for r in ob_rows:
        try: cfg=json.loads(r['config_json'])
        except Exception: continue
        outbounds.append({'id':r['id'],'name':r['name'],'type':r['type'],'config':cfg})
    users=desired_user_records(sub_rows)
    inbounds=[]
    for row in ib_rows:
        d=dict(row)
        if d['protocol'] not in PROXY_INBOUND_PROTOCOLS: continue
        cfg=load_inbound_cfg(d)
        inbounds.append({'id':d['id'],'name':d['name'],'protocol':d['protocol'],'port':d['port'],'tag':f"mt-in-{d['id']}",'config':cfg})
    with db() as c:
        dns_rows = c.execute('''SELECT id,name,listen_ip,port,upstreams_json,allowed_cidrs_json
                                FROM dns_profiles WHERE node_id=? AND enabled=1 ORDER BY id''', (node_id,)).fetchall()
    dns_profiles = []
    for row in dns_rows:
        d = dict(row)
        try:
            upstreams = json.loads(d.pop('upstreams_json'))
            allowed_cidrs = json.loads(d.pop('allowed_cidrs_json'))
        except Exception:
            continue
        dns_profiles.append({'id': d['id'], 'name': d['name'], 'listen_ip': d['listen_ip'],
                             'port': d['port'], 'upstreams': upstreams, 'allowed_cidrs': allowed_cidrs})
    return {'node_id':node_id,'outbounds':outbounds,'users':users,'inbounds':inbounds,
            'dns_profiles':dns_profiles,'user_count':len(users),'generated_at':now()}

@app.get('/api/state')
def state(request:Request):
    require_account(request,'admin')
    with db() as c:
        outbounds=[dict(x) for x in c.execute(
            'SELECT id,name,type,node_id,enabled,created_at FROM outbounds ORDER BY id DESC LIMIT ?',
            (LIST_HARD_CAP,)).fetchall()]
    nodes, nodes_total = all_nodes(limit=LIST_HARD_CAP)
    subs, subs_total = all_subs(limit=LIST_HARD_CAP)
    return {
        'nodes': nodes, 'nodes_total': nodes_total,
        'subscriptions': subs, 'subscriptions_total': subs_total,
        'outbounds': outbounds,
        'inbounds_note': 'Definitions are stored in the control panel; not applied to protocol daemons yet.',
        'list_hard_cap': LIST_HARD_CAP,
    }

@app.get('/robots.txt',response_class=PlainTextResponse)
def robots(): return 'User-agent: *\nDisallow: /\n'
