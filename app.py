import os, sqlite3, secrets, hashlib, hmac, json, time, threading, re
from datetime import datetime, timezone, timedelta
from pathlib import Path
from http.cookies import SimpleCookie
from wsgiref.simple_server import make_server, WSGIServer
from socketserver import ThreadingMixIn

BASE=Path(__file__).resolve().parent
DB=Path(os.environ.get('DB_PATH',str(BASE/'data'/'nidaa.sqlite3')))
DB.parent.mkdir(parents=True,exist_ok=True)
SECURE=os.environ.get('HTTPS_ONLY','0')=='1'
TZ=timezone(timedelta(hours=3))
LOCK=threading.Lock(); attempts={}

def day(): return datetime.now(TZ).date().isoformat()
def connect():
    c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c

def pw_hash(p,s=None):
    s=s or secrets.token_hex(16); return s+':'+hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=16384,r=8,p=1).hex()
def check(p,h):
    return hmac.compare_digest(pw_hash(p,h.split(':')[0]),h)
def digest(t): return hashlib.sha256(t.encode()).hexdigest()
def init():
    with connect() as c:
        c.executescript('''PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL, student TEXT NOT NULL DEFAULT '', grade TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS calls(id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE, day TEXT NOT NULL, created INTEGER NOT NULL, state TEXT NOT NULL);
        CREATE UNIQUE INDEX IF NOT EXISTS active_once ON calls(user_id,day) WHERE state='waiting';''')
        for name,role,env in [('school','staff','SCHOOL_PASSWORD'),('screen','screen','SCREEN_PASSWORD')]:
            if not c.execute('SELECT 1 FROM users WHERE username=?',(name,)).fetchone():
                p=os.environ.get(env)
                if not p:
                    if SECURE: raise RuntimeError('Set '+env+' before first startup.')
                    p=secrets.token_urlsafe(13); print(f'Initial login {name}: {p}',flush=True)
                if len(p)<12: raise RuntimeError(env+' must be at least 12 characters')
                c.execute('INSERT INTO users(username,password,role) VALUES(?,?,?)',(name,pw_hash(p),role))
init()

def response(start,status,data,ctype='application/json; charset=utf-8',extra=()):
    b=data.encode('utf-8') if isinstance(data,str) else data
    headers=[('Content-Type',ctype),('Content-Length',str(len(b))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('X-Frame-Options','DENY'),('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")]+list(extra)
    start(status,headers); return [b]
def js(start,data,status='200 OK',extra=()):return response(start,status,json.dumps(data,ensure_ascii=False),extra=extra)
def err(start,msg,status='400 Bad Request'):return js(start,{'error':msg},status)
def cookie(t='',age=0):return ('Set-Cookie',f'nidaa={t}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}'+('; Secure' if SECURE else ''))
def token_from(e):
    try:
        ck=SimpleCookie(e.get('HTTP_COOKIE','')); return ck['nidaa'].value if 'nidaa' in ck else ''
    except Exception:return ''
def limited(key,success=False):
    now=time.time()
    with LOCK:
        for k in list(attempts):
            if attempts[k][1]<now: del attempts[k]
        if success: attempts.pop(key,None);return False
        n,expiry=attempts.get(key,(0,now+300)); attempts[key]=(n+1,expiry); return n>=30

def application(e,start):
    path=e.get('PATH_INFO','/'); method=e['REQUEST_METHOD']
    if method=='GET' and path in ('/','/parent','/school','/screen','/style.css','/app.js'):
        name=path[1:] if path in ('/style.css','/app.js') else 'index.html'
        typ={'index.html':'text/html','app.js':'application/javascript','style.css':'text/css'}[name]
        return response(start,'200 OK',(BASE/name).read_bytes(),typ+'; charset=utf-8')
    if method=='GET' and path=='/health':return js(start,{'ok':True})
    if not path.startswith('/api/'):return err(start,'الصفحة غير موجودة','404 Not Found')
    data={}; token=token_from(e)
    if method=='POST':
        # Require a custom header and JSON; cross-origin forms cannot issue these requests.
        if e.get('HTTP_X_NIDAA_REQUEST')!='1' or not e.get('CONTENT_TYPE','').startswith('application/json'):
            return err(start,'طلب غير صالح','403 Forbidden')
        try:
            n=int(e.get('CONTENT_LENGTH') or '0')
            if not 0<n<=8192: raise ValueError()
            data=json.loads(e['wsgi.input'].read(n)); assert isinstance(data,dict)
        except Exception:return err(start,'بيانات غير صالحة')
    try:
        with connect() as c:
            if path=='/api/login' and method=='POST':
                name=str(data.get('username','')).strip().lower()[:80]; password=str(data.get('password',''))[:256]
                key=e.get('REMOTE_ADDR','')+':'+name
                if limited(key):return err(start,'محاولات كثيرة. حاول بعد خمس دقائق.','429 Too Many Requests')
                u=c.execute('SELECT * FROM users WHERE username=?',(name,)).fetchone()
                if not u or not check(password,u['password']):return err(start,'اسم المستخدم أو كلمة المرور غير صحيحة','401 Unauthorized')
                limited(key,True); t=secrets.token_urlsafe(32); expires=86400*7 if u['role']=='parent' else 86400
                c.execute('DELETE FROM sessions WHERE expires<?',(int(time.time()),))
                c.execute('INSERT INTO sessions VALUES(?,?,?)',(digest(t),u['id'],int(time.time())+expires))
                return js(start,{'role':u['role']},extra=[cookie(t,expires)])
            u=c.execute('SELECT u.* FROM users u JOIN sessions s ON u.id=s.user_id WHERE s.token=? AND s.expires>?',(digest(token),int(time.time()))).fetchone() if token else None
            if not u:return err(start,'يرجى تسجيل الدخول','401 Unauthorized')
            role=u['role']; uid=u['id']
            if path=='/api/logout' and method=='POST':
                c.execute('DELETE FROM sessions WHERE token=?',(digest(token),));return js(start,{'ok':True},extra=[cookie()])
            if path=='/api/me' and method=='GET':return js(start,dict(role=role,student=u['student'],grade=u['grade']))
            if role=='parent':
                if path=='/api/status' and method=='GET':
                    r=c.execute('SELECT state,created FROM calls WHERE user_id=? AND day=? ORDER BY id DESC LIMIT 1',(uid,day())).fetchone()
                    return js(start,dict(r) if r else {'state':'none'})
                if path=='/api/arrive' and method=='POST':
                    c.execute('DELETE FROM calls WHERE day<?',(day(),))
                    c.execute("INSERT OR IGNORE INTO calls(user_id,day,created,state) VALUES(?,?,?,'waiting')",(uid,day(),int(time.time())))
                    return js(start,{'ok':True})
                if path=='/api/cancel' and method=='POST':
                    c.execute("UPDATE calls SET state='cancelled' WHERE user_id=? AND day=? AND state='waiting'",(uid,day()));return js(start,{'ok':True})
            if role in ('staff','screen') and path=='/api/queue' and method=='GET':
                rows=c.execute("SELECT c.id,c.created,u.student,u.grade FROM calls c JOIN users u ON c.user_id=u.id WHERE c.day=? AND c.state='waiting' ORDER BY c.id",(day(),)).fetchall();return js(start,{'calls':[dict(r) for r in rows]})
            if role=='staff':
                if path=='/api/done' and method=='POST':
                    c.execute("UPDATE calls SET state='done' WHERE id=? AND day=? AND state='waiting'",(int(data.get('id',0)),day()));return js(start,{'ok':True})
                if path=='/api/accounts' and method=='GET':
                    return js(start,{'accounts':[dict(r) for r in c.execute("SELECT id,username,student,grade FROM users WHERE role='parent' ORDER BY student")]})
                if path=='/api/accounts' and method=='POST':
                    student=str(data.get('student','')).strip();grade=str(data.get('grade','')).strip()
                    if not 2<=len(student)<=80 or grade not in ('الأول الثانوي','الثاني الثانوي','الثالث الثانوي'):return err(start,'أدخل اسم الطالبة والصف')
                    username='p'+secrets.token_hex(5);password=secrets.token_urlsafe(12)
                    c.execute("INSERT INTO users(username,password,role,student,grade) VALUES(?,?,'parent',?,?)",(username,pw_hash(password),student,grade));return js(start,{'username':username,'password':password})
                if path=='/api/reset' and method=='POST':
                    id=int(data.get('id',0));p=secrets.token_urlsafe(12)
                    r=c.execute("SELECT username FROM users WHERE id=? AND role='parent'",(id,)).fetchone()
                    if not r:return err(start,'الحساب غير موجود','404 Not Found')
                    c.execute('UPDATE users SET password=? WHERE id=?',(pw_hash(p),id));c.execute('DELETE FROM sessions WHERE user_id=?',(id,));return js(start,{'username':r['username'],'password':p})
                if path=='/api/delete' and method=='POST':
                    c.execute("DELETE FROM users WHERE id=? AND role='parent'",(int(data.get('id',0)),));return js(start,{'ok':True})
            return err(start,'غير مسموح','403 Forbidden')
    except (ValueError,TypeError):return err(start,'بيانات غير صالحة')
    except sqlite3.Error:
        return err(start,'تعذر حفظ البيانات. حاول مرة أخرى.','503 Service Unavailable')

class ThreadingServer(ThreadingMixIn,WSGIServer):daemon_threads=True
if __name__=='__main__':
    port=int(os.environ.get('PORT','8000'));host=os.environ.get('HOST','127.0.0.1')
    print(f'Open http://localhost:{port} — Ctrl+C to stop',flush=True)
    with make_server(host,port,application,server_class=ThreadingServer) as server:server.serve_forever()
