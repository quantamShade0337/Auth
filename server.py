#!/usr/bin/env python3
import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import urllib.parse
import urllib.request
import smtplib
import subprocess
from email.message import EmailMessage
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB_PATH = os.environ.get("GUARDFORGE_DB", "guardforge.db")
AUTH_SECRET = os.environ.get("AUTH_SECRET", "dev-auth-secret-change-me")
AUTH_BASE_URL = os.environ.get("AUTH_BASE_URL", "http://localhost:8000")
APP_BASE_URL = os.environ.get("APP_BASE_URL", AUTH_BASE_URL)
ENV = os.environ.get("ENV", "development")
IS_PROD = ENV == "production"

GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
GITHUB_CLIENT_ID = os.environ.get("GITHUB_CLIENT_ID", "")
GITHUB_CLIENT_SECRET = os.environ.get("GITHUB_CLIENT_SECRET", "")
ALLOWED_REDIRECT_ORIGINS = [o.strip() for o in os.environ.get("ALLOWED_REDIRECT_ORIGINS", APP_BASE_URL).split(",") if o.strip()]

SMTP_HOST = os.environ.get("GUARDFORGE_SMTP_HOST")
SMTP_PORT = int(os.environ.get("GUARDFORGE_SMTP_PORT", "587"))
SMTP_USER = os.environ.get("GUARDFORGE_SMTP_USER")
SMTP_PASS = os.environ.get("GUARDFORGE_SMTP_PASS")
SMTP_FROM = os.environ.get("GUARDFORGE_SMTP_FROM")
EMAIL_AUTH_ENABLED = all([SMTP_HOST, SMTP_USER, SMTP_PASS, SMTP_FROM])
KMS_ENCRYPT_CMD = os.environ.get("GUARDFORGE_KMS_ENCRYPT_CMD", "")
KMS_DECRYPT_CMD = os.environ.get("GUARDFORGE_KMS_DECRYPT_CMD", "")
CSRF_COOKIE_NAME = "gf_csrf"


def now(): return int(time.time())
def db(): return sqlite3.connect(DB_PATH)
def sha256(s: str): return hashlib.sha256(s.encode()).hexdigest()
def b64url(data: bytes): return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def json_body(handler):
    l = int(handler.headers.get("Content-Length", 0));
    if not l: return {}
    return json.loads(handler.rfile.read(l).decode())



RATE = {}

def hash_password(password):
    salt=secrets.token_hex(16)
    d=hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200000).hex()
    return f"{salt}${d}"

def verify_password(password, stored):
    if not stored or "$" not in stored: return False
    salt,digest=stored.split("$",1)
    t=hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200000).hex()
    return hmac.compare_digest(digest,t)

def rate_limit(key, limit, window=60):
    now_ts=now(); b=RATE.setdefault(key,[])
    b[:] = [t for t in b if t > now_ts-window]
    if len(b) >= limit: return False
    b.append(now_ts); return True

def require_safe_prod_config():
    if IS_PROD and not AUTH_BASE_URL.startswith("https://"):
        raise RuntimeError("AUTH_BASE_URL must use HTTPS in production")


def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, email_verified INTEGER NOT NULL,
            name TEXT, avatar_url TEXT, password_hash TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS accounts (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL, provider TEXT NOT NULL, provider_account_id TEXT NOT NULL,
            email TEXT, access_token_enc TEXT, refresh_token_enc TEXT, expires_at INTEGER,
            created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
            UNIQUE(provider, provider_account_id))""")
        c.execute("""CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
            expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
            user_agent TEXT, ip_address TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS oauth_states (
            id TEXT PRIMARY KEY, provider TEXT NOT NULL, state_hash TEXT UNIQUE NOT NULL,
            redirect_to TEXT NOT NULL, code_verifier_hash TEXT NOT NULL, nonce_hash TEXT,
            expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, used_at INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS email_codes (
            id TEXT PRIMARY KEY, email TEXT NOT NULL, code_hash TEXT NOT NULL,
            expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS rate_limits (
            id TEXT PRIMARY KEY, scope_key TEXT NOT NULL, bucket INTEGER NOT NULL,
            count INTEGER NOT NULL, created_at INTEGER NOT NULL,
            UNIQUE(scope_key, bucket))""")
        c.execute("""CREATE TABLE IF NOT EXISTS login_failures (
            key TEXT PRIMARY KEY, failures INTEGER NOT NULL, locked_until INTEGER NOT NULL, updated_at INTEGER NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY, owner_user_id TEXT NOT NULL, name TEXT NOT NULL,
            created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS api_clients (
            id TEXT PRIMARY KEY, project_id TEXT NOT NULL, client_id TEXT UNIQUE NOT NULL,
            client_secret_hash TEXT NOT NULL, secret_hint TEXT, revoked_at INTEGER,
            created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)""")


def set_security_headers(h):
    h.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
    h.send_header("X-Content-Type-Options", "nosniff")
    if IS_PROD:
        h.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")


def json_response(h, status, payload):
    b = json.dumps(payload).encode()
    h.send_response(status); set_security_headers(h)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(b))); h.end_headers(); h.wfile.write(b)


def safe_redirect_path(value):
    if not value: return "/dashboard"
    d = urllib.parse.unquote(value)
    if "\\" in d or d.startswith("//"):
        return "/dashboard"
    if d.startswith("http://") or d.startswith("https://"):
        try:
            u = urllib.parse.urlparse(d)
            origin = f"{u.scheme}://{u.netloc}"
            if origin in ALLOWED_REDIRECT_ORIGINS:
                return u.path or "/dashboard"
        except Exception:
            pass
        return "/dashboard"
    if not d.startswith("/"): return "/dashboard"
    return d


def callback_url(provider):
    return f"{AUTH_BASE_URL}/auth/{provider}/callback"


def token_encrypt(plain):
    # simple XOR stream with derived key (placeholder; replace with KMS in production)
    key = hashlib.sha256(AUTH_SECRET.encode()).digest()
    data = plain.encode(); out = bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])
    return base64.b64encode(out).decode()


def create_session(user_id, ua, ip):
    raw = secrets.token_urlsafe(48)
    with db() as c:
        c.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?)", (
            secrets.token_hex(8), user_id, sha256(raw), now()+30*24*3600, now(), now(), ua, ip
        ))
    return raw


def get_user_by_session(raw):
    if not raw: return None
    with db() as c:
        cur = c.cursor()
        cur.execute("SELECT user_id,expires_at FROM sessions WHERE token_hash=?", (sha256(raw),))
        s = cur.fetchone()
        if not s or s[1] < now(): return None
        cur.execute("SELECT id,email,email_verified,name,avatar_url,password_hash FROM users WHERE id=?", (s[0],))
        u = cur.fetchone()
        if not u: return None
    return {"id":u[0],"email":u[1],"emailVerified":bool(u[2]),"name":u[3],"avatarUrl":u[4]}


def destroy_session(raw):
    if not raw: return
    with db() as c: c.execute("DELETE FROM sessions WHERE token_hash=?", (sha256(raw),))


def parse_session_cookie(headers):
    c = SimpleCookie(); c.load(headers.get("Cookie", ""))
    return c.get("gf_session").value if c.get("gf_session") else None


def session_cookie(value):
    secure = "; Secure" if IS_PROD else ""
    return f"gf_session={value}; HttpOnly{secure}; SameSite=Lax; Path=/; Max-Age={30*24*3600}"


def clear_session_cookie():
    secure = "; Secure" if IS_PROD else ""
    return f"gf_session=; HttpOnly{secure}; SameSite=Lax; Path=/; Max-Age=0"




def set_csrf_cookie_header():
    token = secrets.token_urlsafe(32)
    secure = "; Secure" if IS_PROD else ""
    return token, f"{CSRF_COOKIE_NAME}={token};{secure} SameSite=Lax; Path=/; Max-Age={24*3600}"

def parse_cookie(headers, name):
    c = SimpleCookie(); c.load(headers.get("Cookie", ""))
    return c.get(name).value if c.get(name) else None

def enforce_csrf(handler):
    if handler.command != "POST":
        return True
    if urllib.parse.urlparse(handler.path).path in ["/complete-login", "/v1/auth/email/request", "/v1/auth/email/verify"]:
        return True
    cookie = parse_cookie(handler.headers, CSRF_COOKIE_NAME)
    token = handler.headers.get("X-CSRF-Token", "")
    return bool(cookie and token and hmac.compare_digest(cookie, token))

def kms_encrypt(plain: str):
    if not plain:
        return None
    if not KMS_ENCRYPT_CMD:
        return None
    out = subprocess.check_output(KMS_ENCRYPT_CMD.split(), input=plain.encode(), timeout=5)
    return out.decode().strip()

def kms_decrypt(cipher: str):
    if not cipher:
        return None
    if not KMS_DECRYPT_CMD:
        return None
    out = subprocess.check_output(KMS_DECRYPT_CMD.split(), input=cipher.encode(), timeout=5)
    return out.decode().strip()

def distributed_rate_limit(scope_key, limit, window=60):
    ts = now(); bucket = ts // window
    with db() as c:
        cur = c.cursor()
        cur.execute("DELETE FROM rate_limits WHERE created_at < ?", (ts - (window * 3),))
        cur.execute("SELECT count FROM rate_limits WHERE scope_key=? AND bucket=?", (scope_key, bucket))
        row = cur.fetchone()
        if row and row[0] >= limit:
            return False
        if row:
            cur.execute("UPDATE rate_limits SET count=count+1, created_at=? WHERE scope_key=? AND bucket=?", (ts, scope_key, bucket))
        else:
            cur.execute("INSERT INTO rate_limits VALUES (?,?,?,?,?)", (secrets.token_hex(8), scope_key, bucket, 1, ts))
    return True



def is_locked(login_key):
    with db() as c:
        row = c.execute("SELECT failures, locked_until FROM login_failures WHERE key=?", (login_key,)).fetchone()
    return bool(row and row[1] > now())

def record_login_failure(login_key):
    ts = now()
    with db() as c:
        row = c.execute("SELECT failures, locked_until FROM login_failures WHERE key=?", (login_key,)).fetchone()
        if row:
            failures = row[0] + 1
            lock_for = min(900, 30 * (2 ** min(failures, 6)))
            locked_until = ts + lock_for if failures >= 5 else row[1]
            c.execute("UPDATE login_failures SET failures=?, locked_until=?, updated_at=? WHERE key=?", (failures, locked_until, ts, login_key))
        else:
            c.execute("INSERT INTO login_failures VALUES (?,?,?,?)", (login_key, 1, 0, ts))

def clear_login_failures(login_key):
    with db() as c:
        c.execute("DELETE FROM login_failures WHERE key=?", (login_key,))

def send_support_email(to_email, subject, body):
    if not EMAIL_AUTH_ENABLED: return False
    msg = EmailMessage(); msg["Subject"] = subject; msg["From"] = SMTP_FROM; msg["To"] = to_email; msg.set_content(body)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as smtp:
        smtp.starttls(); smtp.login(SMTP_USER, SMTP_PASS); smtp.send_message(msg)
    return True


def build_google_auth_url(state, verifier, redirect_to):
    params = {
        "client_id": GOOGLE_CLIENT_ID, "redirect_uri": callback_url("google"), "response_type": "code",
        "scope": "openid email profile", "state": state,
        "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256",
        "nonce": secrets.token_urlsafe(16),
    }
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params)


def build_github_auth_url(state, verifier, redirect_to):
    params = {
        "client_id": GITHUB_CLIENT_ID, "redirect_uri": callback_url("github"),
        "scope": "read:user user:email", "state": state,
        "code_challenge": b64url(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256",
    }
    return "https://github.com/login/oauth/authorize?" + urllib.parse.urlencode(params)


def http_json(url, method="GET", data=None, headers=None):
    req = urllib.request.Request(url, method=method, headers=headers or {})
    if data is not None:
        req.data = urllib.parse.urlencode(data).encode()
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


def exchange_google(code, verifier):
    tok = http_json("https://oauth2.googleapis.com/token", "POST", {
        "code": code, "client_id": GOOGLE_CLIENT_ID, "client_secret": GOOGLE_CLIENT_SECRET,
        "redirect_uri": callback_url("google"), "grant_type": "authorization_code", "code_verifier": verifier,
    })
    user = http_json("https://openidconnect.googleapis.com/v1/userinfo", headers={"Authorization": f"Bearer {tok['access_token']}"})
    return {"provider":"google","providerAccountId":user.get("sub"),"email":user.get("email"),"emailVerified":bool(user.get("email_verified")),"name":user.get("name"),"avatarUrl":user.get("picture"),"accessToken":tok.get("access_token")}


def exchange_github(code, verifier):
    tok = http_json("https://github.com/login/oauth/access_token", "POST", {
        "client_id": GITHUB_CLIENT_ID, "client_secret": GITHUB_CLIENT_SECRET,
        "code": code, "redirect_uri": callback_url("github"), "code_verifier": verifier,
    }, headers={"Accept":"application/json"})
    profile = http_json("https://api.github.com/user", headers={"Authorization":f"Bearer {tok['access_token']}","User-Agent":"GuardForge"})
    emails = http_json("https://api.github.com/user/emails", headers={"Authorization":f"Bearer {tok['access_token']}","User-Agent":"GuardForge"})
    best = next((e for e in emails if e.get("primary") and e.get("verified")), None) or next((e for e in emails if e.get("verified")), None)
    return {"provider":"github","providerAccountId":str(profile.get("id")),"email":best.get("email") if best else None,"emailVerified":bool(best and best.get("verified")),"name":profile.get("name") or profile.get("login"),"avatarUrl":profile.get("avatar_url"),"accessToken":tok.get("access_token")}


def link_or_create_user(identity):
    if not identity.get("email"): return None, "Email not available"
    with db() as c:
        cur=c.cursor()
        cur.execute("SELECT user_id FROM accounts WHERE provider=? AND provider_account_id=?", (identity["provider"], identity["providerAccountId"]))
        row = cur.fetchone()
        if row: return row[0], None
        if identity.get("emailVerified"):
            cur.execute("SELECT id FROM users WHERE email=?", (identity["email"],)); u=cur.fetchone()
            if u:
                uid=u[0]
                c.execute("INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)", (secrets.token_hex(8),uid,identity["provider"],identity["providerAccountId"],identity["email"],kms_encrypt(identity.get("accessToken","")),None,None,now(),now()))
                return uid, None
        elif identity["provider"] != "email":
            return None, "Email not verified"
        uid=secrets.token_hex(8)
        c.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)", (uid,identity["email"],1 if identity.get("emailVerified") else 0,identity.get("name"),identity.get("avatarUrl"),None,now(),now()))
        c.execute("INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)", (secrets.token_hex(8),uid,identity["provider"],identity["providerAccountId"],identity["email"],kms_encrypt(identity.get("accessToken","")),None,None,now(),now()))
        return uid, None




def require_session_user(handler):
    user = get_user_by_session(parse_session_cookie(handler.headers))
    return user

def create_project(owner_user_id, name):
    pid = "prj_" + secrets.token_hex(8)
    with db() as c:
        c.execute("INSERT INTO projects VALUES (?,?,?,?,?)", (pid, owner_user_id, name, now(), now()))
    return pid

def issue_client_credentials(project_id):
    client_id = "gf_cli_" + secrets.token_urlsafe(18)
    client_secret = "gf_sec_" + secrets.token_urlsafe(36)
    hint = client_secret[-6:]
    with db() as c:
        c.execute("INSERT INTO api_clients VALUES (?,?,?,?,?,?,?,?)", (
            secrets.token_hex(8), project_id, client_id, sha256(client_secret), hint, None, now(), now()
        ))
    return client_id, client_secret, hint

def rotate_client_secret(project_id, client_id):
    new_secret = "gf_sec_" + secrets.token_urlsafe(36)
    hint = new_secret[-6:]
    with db() as c:
        c.execute("UPDATE api_clients SET client_secret_hash=?, secret_hint=?, updated_at=? WHERE project_id=? AND client_id=? AND revoked_at IS NULL",
                  (sha256(new_secret), hint, now(), project_id, client_id))
    return new_secret, hint

def revoke_client(project_id, client_id):
    with db() as c:
        c.execute("UPDATE api_clients SET revoked_at=?, updated_at=? WHERE project_id=? AND client_id=?", (now(), now(), project_id, client_id))

def list_project_clients(project_id):
    with db() as c:
        rows = c.execute("SELECT client_id, secret_hint, revoked_at, created_at FROM api_clients WHERE project_id=?", (project_id,)).fetchall()
    return [{"clientId":r[0],"secretHint":r[1],"revokedAt":r[2],"createdAt":r[3]} for r in rows]

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        p = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(p.query)
        if p.path == "/health": return json_response(self,200,{"ok":True,"email_auth_enabled":EMAIL_AUTH_ENABLED})
        if p.path == "/login": return self.render_login(q.get("error", [""])[0])
        if p.path == "/dashboard": return self.dashboard()
        if p.path == "/start":
            code=secrets.token_urlsafe(18); SESSIONS[code]={"status":"pending","user":None};
            return json_response(self,200,{"code":code,"login_url":f"{AUTH_BASE_URL}/login?code={code}"})
        if p.path == "/status":
            s=SESSIONS.get(q.get("code",[None])[0]); return json_response(self,200,s) if s else json_response(self,404,{"error":"Invalid code"})
        if p.path == "/v1/me":
            u = get_user_by_session(parse_session_cookie(self.headers))
            return json_response(self,200,{"user":u}) if u else json_response(self,401,{"error":"Session expired"})
        if p.path == "/v1/projects":
            u = require_session_user(self)
            if not u: return json_response(self,401,{"error":"Unauthorized"})
            with db() as c:
                rows = c.execute("SELECT id,name,created_at FROM projects WHERE owner_user_id=?", (u['id'],)).fetchall()
            return json_response(self,200,{"projects":[{"id":r[0],"name":r[1],"createdAt":r[2]} for r in rows]})
        if p.path in ["/auth/google","/auth/github"]:
            provider = p.path.split("/")[-1]
            return self.oauth_start(provider, q.get("redirectTo", ["/dashboard"])[0])
        if p.path in ["/auth/google/callback","/auth/github/callback"]:
            provider = p.path.split("/")[-2]
            return self.oauth_callback(provider, q)
        self.send_error(404)

    def do_POST(self):
        p = urllib.parse.urlparse(self.path)
        if not enforce_csrf(self): return json_response(self,403,{"error":"CSRF validation failed"})
        payload = json_body(self)
        if p.path == "/auth/logout": return self.logout()
        if p.path == "/v1/auth/email/request": return self.email_request(payload)
        if p.path == "/v1/auth/email/verify": return self.email_verify(payload)
        if p.path == "/complete-login": return self.email_password(payload)
        if p.path == "/v1/auth/session":
            u = get_user_by_session(payload.get("sessionToken"));
            return json_response(self,200,{"valid":bool(u),"user":u})
        if p.path == "/v1/projects":
            return self.create_project_api(payload)
        if p.path == "/v1/projects/clients/issue":
            return self.issue_client_api(payload)
        if p.path == "/v1/projects/clients/rotate":
            return self.rotate_client_api(payload)
        if p.path == "/v1/projects/clients/revoke":
            return self.revoke_client_api(payload)
        if p.path == "/v1/projects/clients/list":
            return self.list_clients_api(payload)
        self.send_error(404)

    def redirect(self, location, cookie=None):
        self.send_response(302); set_security_headers(self)
        if cookie: self.send_header("Set-Cookie", cookie)
        self.send_header("Location", location); self.end_headers()

    def render_login(self, error=""):
        msg = ("<p>" + error + "</p>") if error else ""
        html = """<html><body><h1>GuardForge Sign in</h1>__ERR__
<a href='/auth/google'>Continue with Google</a><br/><a href='/auth/github'>Continue with GitHub</a>
<form method='post' action='/complete-login'><input name='code' placeholder='terminal code optional'><input name='name' placeholder='name'><input name='email'><input name='password' type='password'><button>Email Sign In</button></form>
</body></html>""".replace("__ERR__", msg)
        b=html.encode(); csrf, cset = set_csrf_cookie_header(); self.send_response(200); set_security_headers(self); self.send_header("Set-Cookie", cset); self.send_header("Content-Type","text/html"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)

    def dashboard(self):
        u = get_user_by_session(parse_session_cookie(self.headers))
        if not u: return self.redirect("/login?error=Session+expired")
        html = """<html><body><h1>Dashboard</h1><p>__EMAIL__</p><button onclick='doLogout()'>Logout</button><script>async function doLogout(){const m=document.cookie.match(/(?:^|; )gf_csrf=([^;]+)/);const t=m?decodeURIComponent(m[1]):'';await fetch('/auth/logout',{method:'POST',headers:{'X-CSRF-Token':t}});location='/login';}</script></body></html>""".replace("__EMAIL__", u['email'])
        b=html.encode()
        self.send_response(200); set_security_headers(self); self.send_header("Content-Type","text/html"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)

    def oauth_start(self, provider, redirect_to):
        
        if not distributed_rate_limit(f"oauth:{self.client_address[0]}", 30, 300):
            return self.redirect("/login?error=Too+many+requests")
        redirect_to=safe_redirect_path(redirect_to)
        state=secrets.token_urlsafe(32); verifier=secrets.token_urlsafe(64); nonce=secrets.token_urlsafe(24)
        with db() as c:
            c.execute("DELETE FROM oauth_states WHERE expires_at < ?", (now()-60,))
            c.execute("DELETE FROM email_codes WHERE expires_at < ?", (now()-60,))
            c.execute("INSERT INTO oauth_states VALUES (?,?,?,?,?,?,?,?,?)", (secrets.token_hex(8),provider,sha256(state),redirect_to,sha256(verifier),sha256(nonce),now()+600,now(),None))
        url = build_google_auth_url(state,verifier,redirect_to) if provider=="google" else build_github_auth_url(state,verifier,redirect_to)
        # store raw verifier in short-lived cookie (httpOnly)
        self.redirect(url, f"gf_pkce_{provider}={verifier}; HttpOnly{'; Secure' if IS_PROD else ''}; SameSite=Lax; Path=/; Max-Age=600")

    def oauth_callback(self, provider, q):
        code=q.get("code",[None])[0]; state=q.get("state",[None])[0]
        if not code or not state: return self.redirect("/login?error=Provider+denied+access")
        c=SimpleCookie(); c.load(self.headers.get("Cookie","")); verifier=(c.get(f"gf_pkce_{provider}").value if c.get(f"gf_pkce_{provider}") else "")
        with db() as conn:
            cur=conn.cursor(); cur.execute("SELECT id,provider,redirect_to,code_verifier_hash,expires_at,used_at FROM oauth_states WHERE state_hash=?", (sha256(state),)); row=cur.fetchone()
            if not row: return self.redirect("/login?error=OAuth+state+invalid")
            oid,prov,redirect_to,vhash,exp,used=row
            if prov!=provider: return self.redirect("/login?error=OAuth+provider+mismatch")
            if used: return self.redirect("/login?error=OAuth+state+reused")
            if exp < now(): return self.redirect("/login?error=OAuth+state+expired")
            if sha256(verifier)!=vhash: return self.redirect("/login?error=OAuth+PKCE+invalid")
            conn.execute("UPDATE oauth_states SET used_at=? WHERE id=?", (now(), oid))
        try:
            ident = exchange_google(code, verifier) if provider=="google" else exchange_github(code, verifier)
            uid, err = link_or_create_user(ident)
            if err: return self.redirect("/login?error="+urllib.parse.quote(err))
            token=create_session(uid, self.headers.get("User-Agent"), self.client_address[0])
            return self.redirect(redirect_to, session_cookie(token))
        except Exception:
            distributed_rate_limit(f"oauth_cb_fail:{self.client_address[0]}", 5, 300)
            return self.redirect("/login?error=OAuth+callback+failed")

    def email_password(self, payload):
        if not payload and self.headers.get("Content-Type","").startswith("application/x-www-form-urlencoded"):
            l=int(self.headers.get("Content-Length",0)); payload={k:v[0] for k,v in urllib.parse.parse_qs(self.rfile.read(l).decode()).items()}
        if not distributed_rate_limit(f"pwd:{self.client_address[0]}", 20, 300): return json_response(self,429,{"error":"Too many attempts"})
        email=(payload.get("email") or "").strip().lower(); name=(payload.get("name") or email.split("@")[0]); password=payload.get("password") or ""
        if not email or not password: return json_response(self,400,{"error":"Invalid credentials"})
        login_key=f"pwd:{email}:{self.client_address[0]}"
        if is_locked(login_key): return json_response(self,429,{"error":"Too many attempts"})
        with db() as c:
            cur=c.cursor(); cur.execute("SELECT id,password_hash FROM users WHERE email=?", (email,)); u=cur.fetchone()
            if u:
                uid,pw_hash=u
                if not verify_password(password, pw_hash):
                    record_login_failure(login_key)
                    return json_response(self,401,{"error":"Invalid credentials"})
            else:
                uid=secrets.token_hex(8); c.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)", (uid,email,1,name,None,hash_password(password),now(),now()))
                c.execute("INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)", (secrets.token_hex(8),uid,"email",email,email,None,None,None,now(),now()))
        clear_login_failures(login_key)
        token=create_session(uid,self.headers.get("User-Agent"),self.client_address[0])
        self.redirect("/dashboard", session_cookie(token))

    def email_request(self,payload):
        email=(payload.get("email") or "").strip().lower();
        if not distributed_rate_limit(f"otp_req:{self.client_address[0]}", 10, 300): return json_response(self,429,{"ok":True})
        if not email: return json_response(self,200,{"ok":True})
        code=f"{secrets.randbelow(1000000):06d}"
        with db() as c: c.execute("INSERT INTO email_codes VALUES (?,?,?,?,?,?)", (secrets.token_hex(8),email,sha256(code),now()+600,0,now()))
        sent=send_support_email(email,"GuardForge code",f"Your code is {code}") if EMAIL_AUTH_ENABLED else False
        return json_response(self,200,{"ok":True,"dev_code":None if sent else code})

    def email_verify(self,payload):
        email=(payload.get("email") or "").strip().lower(); code=payload.get("code") or ""
        if not distributed_rate_limit(f"otp_verify:{self.client_address[0]}", 20, 300): return json_response(self,429,{"error":"Too many attempts"})
        with db() as c:
            cur=c.cursor(); cur.execute("SELECT id FROM email_codes WHERE email=? AND code_hash=? AND used=0 AND expires_at>? ORDER BY created_at DESC LIMIT 1", (email,sha256(code),now())); row=cur.fetchone()
            if not row: return json_response(self,401,{"error":"Invalid code"})
            c.execute("UPDATE email_codes SET used=1 WHERE id=?", (row[0],))
            cur.execute("SELECT id FROM users WHERE email=?", (email,)); u=cur.fetchone(); uid=u[0] if u else secrets.token_hex(8)
            if not u:
                c.execute("INSERT INTO users VALUES (?,?,?,?,?,?,?,?)", (uid,email,1,email.split('@')[0],None,hash_password(secrets.token_urlsafe(20)),now(),now()))
                c.execute("INSERT INTO accounts VALUES (?,?,?,?,?,?,?,?,?,?)", (secrets.token_hex(8),uid,"email",email,email,None,None,None,now(),now()))
        token=create_session(uid,self.headers.get("User-Agent"),self.client_address[0]); self.redirect("/dashboard", session_cookie(token))


    def create_project_api(self, payload):
        u=require_session_user(self)
        if not u: return json_response(self,401,{"error":"Unauthorized"})
        name=(payload.get("name") or "My Project").strip()
        pid=create_project(u["id"], name)
        return json_response(self,200,{"projectId":pid,"name":name})

    def _assert_project_owner(self, user_id, project_id):
        with db() as c:
            row=c.execute("SELECT id FROM projects WHERE id=? AND owner_user_id=?", (project_id, user_id)).fetchone()
        return bool(row)

    def issue_client_api(self, payload):
        u=require_session_user(self)
        if not u: return json_response(self,401,{"error":"Unauthorized"})
        project_id=payload.get("projectId")
        if not self._assert_project_owner(u["id"], project_id): return json_response(self,403,{"error":"Forbidden"})
        cid, secret, hint = issue_client_credentials(project_id)
        return json_response(self,200,{"clientId":cid,"clientSecret":secret,"secretHint":hint,"warning":"Secret shown once. Store now."})

    def rotate_client_api(self, payload):
        u=require_session_user(self)
        if not u: return json_response(self,401,{"error":"Unauthorized"})
        project_id=payload.get("projectId"); client_id=payload.get("clientId")
        if not self._assert_project_owner(u["id"], project_id): return json_response(self,403,{"error":"Forbidden"})
        secret, hint = rotate_client_secret(project_id, client_id)
        return json_response(self,200,{"clientId":client_id,"clientSecret":secret,"secretHint":hint,"warning":"Secret rotated; old secret invalid."})

    def revoke_client_api(self, payload):
        u=require_session_user(self)
        if not u: return json_response(self,401,{"error":"Unauthorized"})
        project_id=payload.get("projectId"); client_id=payload.get("clientId")
        if not self._assert_project_owner(u["id"], project_id): return json_response(self,403,{"error":"Forbidden"})
        revoke_client(project_id, client_id)
        return json_response(self,200,{"ok":True})

    def list_clients_api(self, payload):
        u=require_session_user(self)
        if not u: return json_response(self,401,{"error":"Unauthorized"})
        project_id=payload.get("projectId")
        if not self._assert_project_owner(u["id"], project_id): return json_response(self,403,{"error":"Forbidden"})
        return json_response(self,200,{"clients":list_project_clients(project_id)})

    def logout(self):
        destroy_session(parse_session_cookie(self.headers)); self.redirect("/login", clear_session_cookie())


if __name__ == "__main__":
    require_safe_prod_config(); init_db()
    port = int(os.environ.get("PORT", "8000"))
    s=ThreadingHTTPServer(("0.0.0.0", port), H)
    print(f"GuardForge on :{port}")
    s.serve_forever()
