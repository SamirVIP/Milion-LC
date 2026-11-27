import os, re, math, json, time, base64, shutil, hashlib, secrets, asyncio, traceback, multiprocessing as mp
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, Form, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
import engine

MB = 1 << 20
DATA = Path(os.getenv('DATA_DIR', './data')).resolve(); (DATA / 'jobs').mkdir(parents=True, exist_ok=True)
DBP = str(DATA / 'app.db'); HERE = Path(__file__).parent
MAX_JOBS = int(os.getenv('MAX_JOBS', '2'))
def cpus():  # real CPU budget of the container (os.cpu_count() reports the whole host on Render and would spawn far too many processes)
    n = len(os.sched_getaffinity(0)) if hasattr(os, 'sched_getaffinity') else (os.cpu_count() or 1)
    try:
        q, p = open('/sys/fs/cgroup/cpu.max').read().split()
        if q != 'max': n = min(n, max(1, math.ceil(int(q) / int(p))))
    except Exception:
        try: n = min(n, max(1, math.ceil(int(open('/sys/fs/cgroup/cpu/cpu.cfs_quota_us').read()) / int(open('/sys/fs/cgroup/cpu/cpu.cfs_period_us').read()))))
        except Exception: pass
    return max(1, n)
PROCS = max(1, int(os.getenv('ENGINE_PROCS', cpus())))
SIGNUP = os.getenv('SIGNUP', '1') == '1'
MAX_TOTAL = int(os.getenv('MAX_TOTAL', '1000000000'))
DB = engine.connect(DBP); DB.executescript(engine.SCHEMA)  # used only from the event-loop thread
app = FastAPI()
PH = engine.PH; PH_RE = re.compile(r'\(word\)', re.I)

tasks = set()
def bg(c):
    t = asyncio.create_task(c); tasks.add(t)
    t.add_done_callback(lambda x: (tasks.discard(x), (not x.cancelled()) and x.exception() and print('task error', repr(x.exception()), flush=True)))

# ---------------- auth ----------------
def hpw(pw, salt): return hashlib.pbkdf2_hmac('sha256', pw.encode(), salt, 150_000).hex()
def secure(req): return req.headers.get('x-forwarded-proto') == 'https' or req.url.scheme == 'https'
def start_session(res, req, uid):
    tok = secrets.token_urlsafe(32)
    DB.execute('insert into sessions values (?,?,?)', (tok, uid, int(time.time()) + 30 * 86400))
    res.set_cookie('sid', tok, httponly=True, samesite='lax', secure=secure(req), max_age=30 * 86400)
def me(req):
    r = DB.execute('select u.* from sessions s join users u on u.id=s.user_id where s.token=? and s.exp>?', (req.cookies.get('sid', ''), int(time.time()))).fetchone()
    if not r: raise HTTPException(401, 'login required')
    return r

fails = {}
@app.post('/api/register')
async def register(req: Request, res: Response):
    if not SIGNUP: raise HTTPException(403, 'registration is closed')
    b = await req.json(); u = str(b.get('username', '')).strip(); p = str(b.get('password', ''))
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,24}', u): raise HTTPException(400, 'username: 3-24 letters, numbers, _ . -')
    if len(p) < 6: raise HTTPException(400, 'password needs at least 6 characters')
    if DB.execute('select 1 from users where username=?', (u,)).fetchone(): raise HTTPException(409, 'username already taken')
    salt = secrets.token_bytes(16); h = await asyncio.to_thread(hpw, p, salt)
    uid = DB.execute('insert into users(username,pw,salt,created) values (?,?,?,?)', (u, h, salt.hex(), int(time.time()))).lastrowid
    start_session(res, req, uid); return {'ok': 1}

@app.post('/api/login')
async def login(req: Request, res: Response):
    ip = (req.headers.get('x-forwarded-for') or req.client.host).split(',')[0].strip(); n, t = fails.get(ip, (0, 0))
    if n >= 8 and time.time() - t < 300: raise HTTPException(429, 'too many attempts, wait 5 minutes')
    b = await req.json(); r = DB.execute('select * from users where username=?', (str(b.get('username', '')).strip(),)).fetchone()
    ok = False
    if r: h = await asyncio.to_thread(hpw, str(b.get('password', '')), bytes.fromhex(r['salt'])); ok = secrets.compare_digest(h, r['pw'])
    if not ok: fails[ip] = (n + 1, time.time()); raise HTTPException(401, 'wrong username or password')
    fails.pop(ip, None); start_session(res, req, r['id']); return {'ok': 1}

@app.post('/api/logout')
async def logout(req: Request, res: Response):
    DB.execute('delete from sessions where token=?', (req.cookies.get('sid', ''),)); res.delete_cookie('sid'); return {'ok': 1}

@app.get('/api/me')
async def whoami(req: Request):
    u = me(req); return {'username': u['username'], 'notify': bool(u['notify']), 'vapid': vapid()[1] if webpush_ok else None}

# ---------------- web push (notifications even when the site is closed) ----------------
try:
    from pywebpush import webpush, WebPushException; from py_vapid import Vapid
    from cryptography.hazmat.primitives import serialization; webpush_ok = True
except Exception: webpush_ok = False
_vap = {}
def vapid():
    if not _vap:
        pem = DATA / 'vapid_private.pem'
        if pem.exists(): v = Vapid.from_file(str(pem))
        else: v = Vapid(); v.generate_keys(); v.save_key(str(pem))
        pub = v.public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        _vap['k'] = (str(pem), base64.urlsafe_b64encode(pub).rstrip(b'=').decode())
    return _vap['k']
def send_push(subs, payload):
    dead = []
    for sid, data in subs:
        try: webpush(json.loads(data), json.dumps(payload), vapid_private_key=vapid()[0], vapid_claims={'sub': 'mailto:admin@linkscan.local'})
        except WebPushException as e:
            if e.response is not None and e.response.status_code in (404, 410): dead.append(sid)
        except Exception as e: print('push failed', repr(e), flush=True)
    return dead
async def notify_done(jid):
    j = DB.execute('select * from jobs where id=?', (jid,)).fetchone()
    if not j or not webpush_ok: return
    u = DB.execute('select notify from users where id=?', (j['user_id'],)).fetchone()
    if not u or not u['notify']: return
    ag = agg(j, DB.execute('select * from shards where job_id=?', (jid,)).fetchall())
    subs = [(r['id'], r['data']) for r in DB.execute('select id,data from push_subs where user_id=?', (j['user_id'],))]
    dead = await asyncio.to_thread(send_push, subs, {'title': 'Check completed', 'body': f"{j['name']}: {ag['ok']:,} working links found, {j['total']:,} checked", 'url': f'/#job={jid}', 'tag': jid})
    for d in dead: DB.execute('delete from push_subs where id=?', (d,))

@app.post('/api/push/subscribe')
async def sub(req: Request):
    u = me(req); b = await req.json(); s = b.get('subscription') or {}
    if not s.get('endpoint'): raise HTTPException(400, 'bad subscription')
    DB.execute('insert or replace into push_subs(user_id,endpoint,data) values (?,?,?)', (u['id'], s['endpoint'], json.dumps(s))); return {'ok': 1}
@app.post('/api/push/unsubscribe')
async def unsub(req: Request):
    u = me(req); b = await req.json(); DB.execute('delete from push_subs where user_id=? and endpoint=?', (u['id'], b.get('endpoint', ''))); return {'ok': 1}
@app.post('/api/notify')
async def notify(req: Request):
    u = me(req); b = await req.json(); DB.execute('update users set notify=? where id=?', (1 if b.get('on') else 0, u['id'])); return {'ok': 1}

# ---------------- upload + normalize ----------------
def normalize(wtmp, ltmp, jd):
    jd.mkdir(parents=True, exist_ok=True); W = blank = 0
    with open(wtmp, 'rb') as f, open(jd / 'words.txt', 'w', encoding='utf-8') as o:
        for raw in f:
            w = raw.decode('utf-8', 'ignore').strip().lstrip('\ufeff')
            if not w: blank += 1; continue
            o.write(w + '\n'); W += 1
    seen, links, bad, dup, ex = set(), [], 0, 0, []
    with open(ltmp, 'rb') as f:
        for raw in f:
            t = raw.decode('utf-8', 'ignore').strip().lstrip('\ufeff')
            if not t: continue
            why = None
            if not re.match(r'^https?://', t, re.I): why = 'must start with http:// or https://'
            elif not PH_RE.search(t): why = 'missing the (Word) placeholder'
            else:
                t = PH_RE.sub(PH, t); hp = t.split('://', 1)[1]; cuts = [hp.find(c) for c in '/?#' if hp.find(c) >= 0]
                if PH in hp[:min(cuts) if cuts else len(hp)]: why = 'placeholder inside the hostname is not supported'
            if why:
                bad += 1
                if len(ex) < 6: ex.append({'line': t[:160], 'why': why})
            elif t in seen: dup += 1
            else: seen.add(t); links.append(t)
    (jd / 'links.txt').write_text('\n'.join(links) + '\n', encoding='utf-8')
    return {'words': W, 'blank': blank, 'links': len(links), 'invalid': bad, 'dup': dup, 'examples': ex}

async def save_upload(f: UploadFile, dest, limit):
    n = 0
    with open(dest, 'wb') as o:
        while c := await f.read(MB):
            n += len(c)
            if n > limit: raise HTTPException(413, f'file too large (max {limit // MB} MB)')
            o.write(c)

def clampi(v, lo, hi, d):
    try: return max(lo, min(hi, int(v)))
    except Exception: return d

def make_shards(jid, total, procs):
    P = clampi(procs, 1, 16, PROCS) if procs else PROCS
    P = max(1, min(P, 16 if total >= 20000 else 1, total))
    for i in range(P): DB.execute('insert into shards(job_id,no,lo,hi,ck) values (?,?,?,?,?)', (jid, i, i * total // P, (i + 1) * total // P, '{}'))

@app.post('/api/jobs')
async def create(req: Request, name: str = Form(''), wordlist: UploadFile = File(...), linklist: UploadFile = File(...), conns: int = Form(400), timeout: int = Form(8),
                 retries: int = Form(2), method: str = Form('auto'), depth: int = Form(8), nopipe: str = Form('0'), require_image: str = Form('1'), encode: str = Form('1'), procs: int = Form(0)):
    u = me(req); jid = secrets.token_hex(5); jd = DATA / 'jobs' / jid; tw, tl = DATA / f'up-{jid}-w', DATA / f'up-{jid}-l'
    try:
        await save_upload(wordlist, tw, 400 * MB); await save_upload(linklist, tl, 100 * MB)
        info = await asyncio.to_thread(normalize, tw, tl, jd)
    finally:
        tw.unlink(missing_ok=True); tl.unlink(missing_ok=True)
    if info['words'] == 0 or info['links'] == 0:
        shutil.rmtree(jd, ignore_errors=True)
        raise HTTPException(400, 'wordlist has no words' if info['words'] == 0 else 'no valid links. Every link must contain the (Word) placeholder, e.g. https://site.com/path/(Word)_1202.png')
    total = info['words'] * info['links']
    if total > MAX_TOTAL: shutil.rmtree(jd, ignore_errors=True); raise HTTPException(400, f'{total:,} combinations is over the limit ({MAX_TOTAL:,})')
    opts = {'conns': clampi(conns, 10, 3000, 400), 'timeout': clampi(timeout, 3, 60, 8), 'retries': clampi(retries, 0, 5, 2), 'method': method if method in ('auto', 'head', 'get') else 'auto',
            'depth': clampi(depth, 1, 64, 8), 'nopipe': nopipe == '1', 'require_image': require_image == '1', 'encode': encode == '1', 'batch': 100}
    nm = (name or '').strip()[:60] or f'Check {time.strftime("%Y-%m-%d %H:%M")}'
    DB.execute('insert into jobs(id,user_id,name,state,created,words,links,total,invalid,blank,opts,note) values (?,?,?,?,?,?,?,?,?,?,?,?)',
               (jid, u['id'], nm, 'queued', int(time.time()), info['words'], info['links'], total, info['invalid'], info['blank'], json.dumps(opts), json.dumps({'dup': info['dup'], 'examples': info['examples']})))
    make_shards(jid, total, procs); return {'id': jid, 'total': total, **info}

# ---------------- views ----------------
def agg(j, shs):
    live = engine.blank(); rps = pk = 0; last = ''; lu = 0; now = time.time(); sh = []; lats = []; dep = 0
    for s in shs:
        l = json.loads(s['live']) if s['live'] else engine.blank(); l.setdefault('pk', 0); pk += l['pk']; engine.merge(live, l); dep = max(dep, l.get('dep', 0))
        if l.get('lat'): lats.append(l['lat'])
        r = s['rps'] if (j['state'] == 'running' and now - s['upd'] < 6) else 0; rps += r
        if s['upd'] >= lu and s['last']: lu = s['upd']; last = s['last']
        sh.append({'no': s['no'], 'lo': s['lo'], 'hi': s['hi'], 'chk': l['chk'], 'rps': round(r), 'fin': s['fin']})
    total = j['total']; rem = max(0, total - live['chk']); avg = round(live['chk'] / j['active']) if j['active'] > 5 else 0; rate = rps if rps > 1 else avg
    return {**live, 'rps': round(rps), 'pk': round(pk), 'last': last, 'shards': sh, 'remaining': rem, 'pct': round(live['chk'] / total * 100, 3) if total else 0,
            'eta': round(rem / rate) if rate > 0 and j['state'] == 'running' else None, 'avg': avg, 'lat': round(sum(lats) / len(lats)) if lats else 0, 'dep': dep}
def view(j, shs):
    return {'id': j['id'], 'name': j['name'], 'state': j['state'], 'created': j['created'], 'started': j['started'], 'finished': j['finished'], 'words': j['words'], 'links': j['links'],
            'total': j['total'], 'invalid': j['invalid'], 'blank': j['blank'], 'opts': json.loads(j['opts']), 'note': json.loads(j['note'] or '{}'), 'elapsed': round(j['active']), **agg(j, shs)}
def own(req, jid):
    u = me(req); j = DB.execute('select * from jobs where id=? and user_id=?', (jid, u['id'])).fetchone()
    if not j: raise HTTPException(404, 'job not found')
    return j

@app.get('/api/jobs')
async def jobs(req: Request):
    u = me(req); js = DB.execute('select * from jobs where user_id=? order by created desc', (u['id'],)).fetchall()
    out = []
    for j in js: out.append(view(j, DB.execute('select * from shards where job_id=?', (j['id'],)).fetchall()))
    return out

_tc = {}
@app.get('/api/jobs/{jid}')
async def job(jid: str, req: Request):
    j = own(req, jid); shs = DB.execute('select * from shards where job_id=?', (jid,)).fetchall(); v = view(j, shs)
    now = time.time(); c = _tc.get(jid)
    if not c or now - c[0] > 4 or j['state'] == 'done' and c[2] != 'done':
        okc = {r['tpl']: r['c'] for r in DB.execute('select tpl,count(*) c from hits where job_id=? group by tpl', (jid,))}
        links = [x for x in (DATA / 'jobs' / jid / 'links.txt').read_text(encoding='utf-8').split('\n') if x][:300] if (DATA / 'jobs' / jid / 'links.txt').exists() else []
        _tc[jid] = c = (now, (okc, links), j['state'])
    okc, links = c[1]; W = j['words']
    v['tpls'] = [{'url': t, 'ok': okc.get(i, 0), 'done': max(0, min(sum(max(0, min(s['lo'] + s['done'], (i + 1) * W) - max(s['lo'], i * W)) for s in shs), W))} for i, t in enumerate(links)]
    v['recent'] = [dict(r) for r in DB.execute('select id,url,word,status from hits where job_id=? order by id desc limit 8', (jid,))]
    return v

@app.get('/api/jobs/{jid}/hits')
async def hits(jid: str, req: Request, before: int = 0, limit: int = 48, q: str = '', tpl: int = -1):
    own(req, jid); sql = 'select id,url,word,tpl,status,ctype,size from hits where job_id=?'; a = [jid]
    if before: sql += ' and id<?'; a.append(before)
    if q: sql += " and url like ? escape '\\'"; a.append('%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%')
    if tpl >= 0: sql += ' and tpl=?'; a.append(tpl)
    rows = [dict(r) for r in DB.execute(sql + ' order by id desc limit ?', a + [clampi(limit, 1, 200, 48)])]
    return {'items': rows, 'next': rows[-1]['id'] if len(rows) >= clampi(limit, 1, 200, 48) else 0}

@app.get('/api/jobs/{jid}/hits.txt')
async def hits_txt(jid: str, req: Request):
    j = own(req, jid)
    def gen():
        c = engine.connect(DBP); cur = c.execute('select url from hits where job_id=? order by id', (jid,))
        while True:
            rows = cur.fetchmany(5000)
            if not rows: break
            yield ''.join(r[0] + '\n' for r in rows)
        c.close()
    return StreamingResponse(gen(), media_type='text/plain', headers={'Content-Disposition': f'attachment; filename="{re.sub(r"[^A-Za-z0-9_.-]+", "_", j["name"])}-working.txt"'})

# ---------------- actions ----------------
def kill_job(jid):
    for (a, n), p in list(procs.items()):
        if a == jid and p.is_alive(): p.terminate()

@app.post('/api/jobs/{jid}/{act}')
async def act(jid: str, act: str, req: Request):
    j = own(req, jid)
    if act == 'pause':
        if j['state'] in ('running', 'queued'): DB.execute("update jobs set state='paused' where id=?", (jid,))
    elif act == 'resume':
        if j['state'] in ('paused', 'error'): DB.execute("update jobs set state='queued' where id=?", (jid,)); DB.execute('update shards set restarts=0 where job_id=?', (jid,))
    elif act == 'rename':
        b = await req.json(); DB.execute('update jobs set name=? where id=?', (str(b.get('name', '')).strip()[:60] or j['name'], jid))
    elif act == 'recheck':
        nid = secrets.token_hex(5); nd = DATA / 'jobs' / nid; nd.mkdir(parents=True)
        for f in ('words.txt', 'links.txt'):
            try: os.link(DATA / 'jobs' / jid / f, nd / f)
            except OSError: shutil.copy(DATA / 'jobs' / jid / f, nd / f)
        o = json.loads(j['opts'])
        if o.get('depth', 1) <= 1 and not o.get('nopipe'): o['depth'] = 8  # earlier jobs defaulted to no pipelining
        o['timeout'] = min(o.get('timeout', 8), 8)
        DB.execute('insert into jobs(id,user_id,name,state,created,words,links,total,invalid,blank,opts,note) values (?,?,?,?,?,?,?,?,?,?,?,?)',
                   (nid, j['user_id'], (re.sub(r' \(re-check.*\)$', '', j['name']) + ' (re-check)')[:60], 'queued', int(time.time()), j['words'], j['links'], j['total'], j['invalid'], j['blank'], json.dumps(o), j['note']))
        make_shards(nid, j['total'], 0); return {'id': nid}
    else: raise HTTPException(400, 'unknown action')
    return {'ok': 1}

@app.delete('/api/jobs/{jid}')
async def delete(jid: str, req: Request):
    own(req, jid); DB.execute("update jobs set state='paused' where id=?", (jid,)); kill_job(jid)
    for t in ('hits', 'shards'): DB.execute(f'delete from {t} where job_id=?', (jid,))
    DB.execute('delete from jobs where id=?', (jid,)); shutil.rmtree(DATA / 'jobs' / jid, ignore_errors=True); _tc.pop(jid, None); return {'ok': 1}

# ---------------- scheduler / supervisor (jobs run in separate processes, independent of any browser) ----------------
ctx = mp.get_context('spawn'); procs = {}; stop_since = {}; last_tick = time.time()
def spawn(jid, no):
    p = ctx.Process(target=engine.shard_main, args=(DBP, jid, no), daemon=True); p.start(); procs[(jid, no)] = p

def tick():
    global last_tick
    now = time.time(); dt = now - last_tick; last_tick = now
    for k, p in list(procs.items()):
        if not p.is_alive(): p.join(0); procs.pop(k, None)
    nrun = DB.execute("select count(*) c from jobs where state='running'").fetchone()['c']
    for j in DB.execute("select id from jobs where state='queued' order by created").fetchall():
        if nrun >= MAX_JOBS: break
        DB.execute("update jobs set state='running', started=coalesce(started,?) where id=?", (int(now), j['id'])); nrun += 1
    for j in DB.execute("select * from jobs where state='running'").fetchall():
        DB.execute('update jobs set active=active+? where id=?', (dt, j['id']))
        pend = [s for s in DB.execute('select * from shards where job_id=?', (j['id'],)) if not s['fin']]
        if not pend:
            DB.execute("update jobs set state='done', finished=? where id=?", (int(now), j['id'])); bg(notify_done(j['id'])); continue
        for s in pend:
            if (j['id'], s['no']) in procs: continue
            if s['restarts'] >= 6: DB.execute("update jobs set state='error' where id=?", (j['id'],)); break
            DB.execute('update shards set restarts=restarts+1 where job_id=? and no=?', (j['id'], s['no'])); spawn(j['id'], s['no'])
    for (jid, no), p in list(procs.items()):  # make sure paused/deleted jobs really stop
        r = DB.execute('select state from jobs where id=?', (jid,)).fetchone()
        if r and r['state'] == 'running': stop_since.pop(jid, None)
        else:
            t0 = stop_since.setdefault(jid, now)
            if now - t0 > 25 and p.is_alive(): p.terminate()

async def supervisor():
    while True:
        await asyncio.sleep(1)
        try: tick()
        except Exception: traceback.print_exc()

@app.on_event('startup')
async def boot():
    DB.execute("update jobs set state='queued' where state='running'")  # resume exactly where the watermark left off
    DB.execute('delete from sessions where exp<?', (int(time.time()),)); bg(supervisor())

@app.on_event('shutdown')
async def down():
    for p in procs.values():
        if p.is_alive(): p.terminate()

@app.get('/health')
async def health(): return {'ok': 1}
@app.get('/')
async def home(): return FileResponse(HERE / 'index.html')
@app.get('/icon.svg')
async def icon(): return Response('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#101827"/><path d="M20 32l8 8 16-18" fill="none" stroke="#2dd4bf" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/></svg>', media_type='image/svg+xml')
@app.get('/sw.js')
async def sw(): return FileResponse(HERE / 'sw.js', media_type='application/javascript')
