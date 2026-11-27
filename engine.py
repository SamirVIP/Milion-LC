"""LinkScan engine: one process per shard. Raw asyncio HTTP/1.1 client (keep-alive, optional pipelining),
exact resumable checkpoints (watermark), results written straight to SQLite."""
import asyncio, itertools, json, os, random, socket, sqlite3, ssl, sys, time, traceback
from collections import deque
from urllib.parse import quote, urlsplit

PH = '(Word)'
ACCEPT = (200, 206)
THR = (429, 502, 503, 504)
UA = b'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36'

SCHEMA = """
create table if not exists users(id integer primary key, username text unique collate nocase, pw text, salt text, notify integer default 1, created integer);
create table if not exists sessions(token text primary key, user_id integer, exp integer);
create table if not exists push_subs(id integer primary key, user_id integer, endpoint text unique, data text);
create table if not exists jobs(id text primary key, user_id integer, name text, state text, created integer, started integer, finished integer,
  words integer, links integer, total integer, invalid integer, blank integer, opts text, note text, active real default 0);
create table if not exists shards(job_id text, no integer, lo integer, hi integer, done integer default 0, ck text, live text, rps real default 0,
  last text, upd real default 0, fin integer default 0, restarts integer default 0, primary key(job_id,no));
create table if not exists hits(id integer primary key autoincrement, job_id text, url text, word text, tpl integer, status integer, ctype text, size integer, ts integer,
  unique(job_id,url));
create index if not exists hits_job on hits(job_id,id);
create index if not exists hits_tpl on hits(job_id,tpl);
"""

def connect(path):
    c = sqlite3.connect(path, timeout=60, isolation_level=None, check_same_thread=False)
    c.execute('pragma journal_mode=wal'); c.execute('pragma synchronous=normal'); c.execute('pragma busy_timeout=60000')
    c.row_factory = sqlite3.Row
    return c

def blank():
    return {'chk': 0, 'ok': 0, 'er': 0, 'rt': 0, 'ni': 0, 'st': {}}

def merge(d, s, sg=1):
    for k in ('chk', 'ok', 'er', 'rt', 'ni'): d[k] += sg * s[k]
    for k, v in s['st'].items():
        n = d['st'].get(k, 0) + sg * v
        if n: d['st'][k] = n
        else: d['st'].pop(k, None)

def parse_tpl(t):
    """returns ((scheme, host, port), path_template_with_placeholder)"""
    sp = urlsplit(t.replace(PH, 'x')); scheme = sp.scheme
    port = sp.port or (443 if scheme == 'https' else 80)
    base = t.split('://', 1)[1]
    cuts = [base.find(c) for c in '/?#' if base.find(c) >= 0]
    rest = base[min(cuts):] if cuts else '/'
    rest = rest.split('#', 1)[0]
    if not rest.startswith('/'): rest = '/' + rest
    return (scheme, sp.hostname, port), quote(rest, safe="/:@!$&'()*+,;=-._~%?[]")

def quiet(loop, ctx):  # swallow benign "transport closed" noise on shutdown/timeouts
    e = ctx.get('exception'); m = str(e or ctx.get('message', ''))
    if isinstance(e, (ConnectionError, ssl.SSLError, asyncio.CancelledError)) or 'closed' in m or 'SSL' in m: return
    print('loop error:', ctx.get('message'), repr(e), file=sys.stderr, flush=True)

class Shard:
    def __init__(s, dbp, jid, no):
        s.dbp, s.jid, s.no = dbp, jid, no
        s.db = connect(dbp)
        j = s.db.execute('select * from jobs where id=?', (jid,)).fetchone()
        sh = s.db.execute('select * from shards where job_id=? and no=?', (jid, no)).fetchone()
        o = json.loads(j['opts']); s.o = o
        s.W, s.lo, s.hi = j['words'], sh['lo'], sh['hi']
        d = os.path.join(os.path.dirname(dbp), 'jobs', jid)
        s.wp = os.path.join(d, 'words.txt')
        s.links = [x for x in open(os.path.join(d, 'links.txt'), encoding='utf-8').read().split('\n') if x]
        s.tpl = [parse_tpl(t) for t in s.links]
        s.nw = max(1, int(o.get('conns', 400)) // int(sh_count(s.db, jid)))
        s.timeout = float(o.get('timeout', 8)); s.ct = min(5.0, s.timeout)
        s.retries = int(o.get('retries', 2))
        s.maxd = max(1, min(64, int(o.get('depth', 8))))
        if s.maxd <= 1 and not o.get('nopipe'): s.maxd = 8   # old jobs stored depth 1 as a default: upgrade to adaptive pipelining
        s.depth = min(s.maxd, 8); s.good = s.bad = 0; s.pen = 0.0; s.lat = 0.0; s.lat_s = 0.0; s.lat_n = 0
        s.infl = blank(); s.hist = deque(maxlen=16)
        m = o.get('method', 'auto'); s.use_get = m == 'get'; s.auto = m == 'auto'
        s.req_img = bool(o.get('require_image', True)); s.enc = bool(o.get('encode', True))
        s.ck = blank(); s.ck.update(json.loads(sh['ck'] or '{}')); s.ckdone = sh['done']
        s.live = json.loads(json.dumps(s.ck))
        s.hits, s.fin, s.mk, s.k = [], {}, 0, 0
        s.stop = s.prod_done = s.end = False
        s.rt_pend = 0; s.rps = 0.0; s.pk = 0.0; s.last = ''
        s.dns, s.rr, s.tails = {}, 0, {}

    # ---------- network ----------
    async def resolve(s, host, port):
        if host not in s.dns:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
            v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
            s.dns[host] = list(dict.fromkeys(v4 or [i[4][0] for i in infos]))
        return s.dns[host]

    async def connect(s, org):
        scheme, host, port = org
        ips = await s.resolve(host, port); ip = ips[s.rr % len(ips)]; s.rr += 1
        tls = scheme == 'https'
        async with asyncio.timeout(s.ct):
            return await asyncio.open_connection(ip, port, ssl=s.ctx if tls else None, server_hostname=host if tls else None, limit=1 << 17)

    def req(s, org, path, get):
        key = (org, get)
        if key not in s.tails:
            hp = org[1] if org[2] in (80, 443) else f'{org[1]}:{org[2]}'
            s.tails[key] = (b' HTTP/1.1\r\nHost: ' + hp.encode() + b'\r\nUser-Agent: ' + UA + b'\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: keep-alive\r\n'
                            + (b'Range: bytes=0-0\r\n' if get else b'') + b'\r\n')
        return (b'GET ' if get else b'HEAD ') + path.encode('utf-8') + s.tails[key]

    async def read_resp(s, r, get):
        hdr = await r.readuntil(b'\r\n\r\n')
        st = int(hdr[9:12]); low = hdr.lower()
        close = low.startswith(b'http/1.0') or b'\r\nconnection: close' in low
        i = low.find(b'\r\ncontent-type:'); ct = low[i + 15:low.find(b'\r\n', i + 2)].strip() if i >= 0 else b''
        i = low.find(b'\r\ncontent-length:'); cl = int(low[i + 17:low.find(b'\r\n', i + 2)]) if i >= 0 else None
        if get:  # GET fallback: drain tiny bodies so the connection stays reusable
            if cl is not None and cl <= 65536 and b'\r\ntransfer-encoding' not in low:
                if cl: await r.readexactly(cl)
            else: close = True
        return st, ct, cl, close

    async def _part(s, ws, org, part, get):
        reqs = b''.join(s.req(org, p, get) for p in part); attempt = 0; piped = len(part) > 1
        while True:
            c = ws.get(org); reused = c is not None
            try:
                if c is None: c = ws[org] = await s.connect(org)
                t0 = time.monotonic(); c[1].write(reqs); res = []; closed = False
                async with asyncio.timeout(s.timeout * (1 + len(part) // 8)):
                    for _ in part:
                        st, ct, cl, close = await s.read_resp(c[0], get)
                        res.append((st, ct, cl))
                        if close: closed = True; break
                s.lat_s += time.monotonic() - t0; s.lat_n += 1
                if closed:
                    c[1].close(); ws.pop(org, None)
                if len(res) < len(part):  # server cut the pipeline: finish the rest one by one
                    s.bad += 1
                    for p in part[len(res):]: res += await s._part(ws, org, [p], get)
                return res
            except (OSError, EOFError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ssl.SSLError, ValueError):
                old = ws.pop(org, None)
                if old:
                    try: old[1].close()
                    except Exception: pass
                if reused: continue  # stale keep-alive connection: reconnect for free
                if piped: return [(0, b'', None)] * len(part)
                attempt += 1
                if attempt > s.retries: return [(0, b'', None)] * len(part)
                s.rt_pend += 1; await asyncio.sleep(0.1 * attempt)

    def shrink(s): s.depth = max(1, s.depth // 2); s.good = 0

    async def fetch(s, ws, org, rest, words):
        paths = [rest.replace(PH, quote(w, safe='') if s.enc else w) for w in words]
        if s.pen > 0.02: await asyncio.sleep(s.pen * (0.5 + random.random()))
        out = []; get = s.use_get; i = 0
        while i < len(paths):
            part = paths[i:i + s.depth]; i += len(part)
            r = await s._part(ws, org, part, get)
            if len(part) > 1 and (s.bad or any(x[0] == 0 for x in r)):  # pipelining not working here: retry failures singly, halve the window
                s.bad = 0; s.shrink()
                for j, x in enumerate(r):
                    if x[0] == 0: r[j] = (await s._part(ws, org, [part[j]], get))[0]
            else:
                s.good += len(part) if len(part) == 1 else 1
                if s.good >= (150 if s.depth > 1 else 3000) and s.depth < s.maxd: s.depth = max(2, min(s.maxd, s.depth * 2)); s.good = 0
            if s.auto and not get and any(x[0] in (405, 501) for x in r):
                s.use_get = get = True; r = []
                for p in part: r += await s._part(ws, org, [p], True)
            out += r
        thr = [k for k, r in enumerate(out) if r[0] in THR]  # rate limited: adaptive slow-down instead of freezing everything
        for a in range(s.retries):
            if not thr: break
            s.pen = min(5.0, s.pen + 0.25 * len(thr) ** 0.5); s.rt_pend += len(thr)
            await asyncio.sleep(0.6 * (a + 1) + random.random() * 0.6)
            for k in thr: out[k] = (await s._part(ws, org, [paths[k]], get))[0]
            thr = [k for k in thr if out[k][0] in THR]
        if thr: s.pen = min(5.0, s.pen + 0.25 * len(thr) ** 0.5)
        return out

    # ---------- batches ----------
    def classify(s, sm, hits, li, w, r):
        st, ct, cl = r
        if st == 0: sm['er'] += 1; return
        k = str(st); sm['st'][k] = sm['st'].get(k, 0) + 1
        if st in ACCEPT:
            if s.req_img and not ct.startswith(b'image/'): sm['ni'] += 1; return
            sm['ok'] += 1
            hits.append((s.jid, s.links[li].replace(PH, quote(w, safe='') if s.enc else w), w, li, st, ct.decode('latin-1'), cl, int(time.time())))

    async def do_batch(s, ws, li, lines):
        org, rest = s.tpl[li]; words = [x.rstrip('\r\n') for x in lines]
        sm = blank(); redo = []; i = 0
        while i < len(words):
            if s.stop: return None
            chunk = words[i:i + max(1, s.depth) * 4]; i += len(chunk)
            res = await s.fetch(ws, org, rest, chunk); cc = blank(); cc['chk'] = len(chunk)
            for w, r in zip(chunk, res):
                if r[0] == 0: redo.append(w)
                else: s.classify(cc, s.hits, li, w, r)
            merge(sm, cc); merge(s.infl, cc)
        if redo and not s.stop:  # second chance for network failures
            await asyncio.sleep(0.5)
            for w in redo:
                r = (await s.fetch(ws, org, rest, [w]))[0]; cc = blank(); s.classify(cc, s.hits, li, w, r); merge(sm, cc); merge(s.infl, cc)
        if s.stop: return None
        sm['rt'] = s.rt_pend; s.rt_pend = 0
        s.last = s.links[li].replace(PH, quote(words[-1], safe=''))
        return sm

    def complete(s, k, sm):
        merge(s.live, sm); merge(s.infl, sm, -1); s.fin[k] = sm
        while s.mk in s.fin:  # advance the exact watermark in order
            b = s.fin.pop(s.mk); merge(s.ck, b); s.ckdone += b['chk']; s.mk += 1

    async def worker(s):
        ws = {}
        try:
            while True:
                try: item = await asyncio.wait_for(s.q.get(), 1.0)
                except asyncio.TimeoutError:
                    if s.stop or s.prod_done: break
                    continue
                if s.stop: break
                k, li, lines = item
                sm = await s.do_batch(ws, li, lines)
                if sm is None: break
                s.complete(k, sm)
        finally:
            for c in ws.values():
                try: c[1].close()
                except Exception: pass

    async def producer(s):
        idx = s.lo + s.ckdone; B = int(s.o.get('batch', 100))
        while idx < s.hi and not s.stop:
            li, wi = divmod(idx, s.W); n_pass = min((li + 1) * s.W, s.hi) - idx
            with open(s.wp, 'r', encoding='utf-8', errors='ignore') as f:
                it = itertools.islice(f, wi, wi + n_pass); got = 0
                while not s.stop:
                    chunk = list(itertools.islice(it, B))
                    if not chunk: break
                    item = (s.k, li, chunk)
                    while not s.stop:  # never block forever on a full queue: pause/stop must always get through
                        try: await asyncio.wait_for(s.q.put(item), 1.0); break
                        except asyncio.TimeoutError: pass
                    if s.stop: break
                    s.k += 1; idx += len(chunk); got += len(chunk)
            if got < n_pass and not s.stop: raise RuntimeError('words file shorter than expected')

    # ---------- persistence ----------
    def flush(s, fin=0):
        hits, s.hits = s.hits, []
        live = json.loads(json.dumps(s.live)); merge(live, s.infl); live['rt'] += s.rt_pend; live['pk'] = round(s.pk, 1); live['lat'] = round(s.lat); live['dep'] = s.depth
        try:
            s.db.execute('begin immediate')
            if hits: s.db.executemany('insert or ignore into hits(job_id,url,word,tpl,status,ctype,size,ts) values (?,?,?,?,?,?,?,?)', hits)
            s.db.execute('update shards set done=?,ck=?,live=?,rps=?,last=?,upd=?,fin=? where job_id=? and no=?',
                         (s.ckdone, json.dumps(s.ck), json.dumps(live), round(s.rps, 1), s.last, time.time(), fin, s.jid, s.no))
            s.db.execute('commit')
        except Exception:
            try: s.db.execute('rollback')
            except Exception: pass
            s.hits = hits + s.hits; raise

    async def ticker(s):
        s.hist.append((time.time(), s.live['chk'] + s.infl['chk']))
        while not s.end:
            await asyncio.sleep(1)
            now = time.time(); tot = s.live['chk'] + s.infl['chk']; s.hist.append((now, tot))
            t0, c0 = s.hist[0]; s.rps = (tot - c0) / max(now - t0, 1e-3); s.pk = max(s.pk, s.rps)  # rolling ~15s window: smooth, no bursty ETA
            if s.lat_n: s.lat = s.lat_s / s.lat_n * 1000
            s.lat_s = 0.0; s.lat_n = 0; s.pen = s.pen * 0.85 if s.pen > 0.02 else 0.0
            row = s.db.execute('select state from jobs where id=?', (s.jid,)).fetchone()
            if not row or row['state'] != 'running': s.stop = True
            try: s.flush()
            except Exception as e: print('flush failed', e, file=sys.stderr, flush=True)

    async def run(s):
        asyncio.get_running_loop().set_exception_handler(quiet)
        total = s.hi - s.lo
        if s.ckdone < total:
            s.ctx = ssl.create_default_context(); s.ctx.set_alpn_protocols(['http/1.1'])
            s.q = asyncio.Queue(maxsize=2 * s.nw)
            tasks = [asyncio.create_task(s.worker()) for _ in range(s.nw)]
            tk = asyncio.create_task(s.ticker())
            try: await s.producer()
            finally: s.prod_done = True
            await asyncio.gather(*tasks)
            s.end = True; await tk
        s.rps = 0.0
        s.flush(1 if s.ckdone >= total else 0)

def sh_count(db, jid):
    return max(1, db.execute('select count(*) c from shards where job_id=?', (jid,)).fetchone()['c'])

def shard_main(dbp, jid, no):
    lf = None
    if os.getenv('USE_UVLOOP', '1') == '1':
        try:
            import uvloop; lf = uvloop.new_event_loop
        except Exception: pass
    try: asyncio.run(Shard(dbp, jid, no).run(), loop_factory=lf)
    except Exception:
        traceback.print_exc(); sys.exit(1)
