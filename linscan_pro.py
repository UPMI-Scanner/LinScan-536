"""Freeze-hardened helpers for LinScan-536 (SQLite store + non-blocking pipe sink)."""
from __future__ import annotations
import logging, queue, sqlite3, subprocess, threading
from pathlib import Path


class AsyncPipeSink:
    def __init__(self, cmd: list[str], max_chunks: int = 120):
        self.q: queue.Queue[bytes | None] = queue.Queue(maxsize=max_chunks)
        self.alive = True
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        self._t = threading.Thread(target=self._writer, daemon=True)
        self._t.start()

    def push(self, chunk: bytes) -> bool:
        if not self.alive or self.proc.poll() is not None: return False
        try: self.q.put_nowait(chunk)
        except queue.Full:
            try: self.q.get_nowait()
            except queue.Empty: pass
            try: self.q.put_nowait(chunk)
            except queue.Full: pass
        return True

    def _writer(self):
        try:
            while True:
                item = self.q.get()
                if item is None: break
                if self.proc.stdin: self.proc.stdin.write(item); self.proc.stdin.flush()
        except (BrokenPipeError, OSError): pass
        finally:
            self.alive = False; self._reap()

    def _reap(self):
        try:
            if self.proc.stdin: self.proc.stdin.close()
        except Exception: pass
        try: self.proc.wait(timeout=1.5)
        except Exception:
            try: self.proc.kill(); self.proc.wait(timeout=1.0)
            except Exception: pass

    def close(self, wait: bool = False):
        self.alive = False
        while True:
            try: self.q.put_nowait(None); break
            except queue.Full:
                try: self.q.get_nowait()
                except queue.Empty: break
        if wait and self._t.is_alive(): self._t.join(timeout=2.5)


class CallStore:
    def __init__(self, db_path: Path):
        self._lock = threading.Lock(); self._writes = 0
        self.conn = sqlite3.connect(str(db_path), timeout=3.0, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=3000")
        self.conn.execute("CREATE TABLE IF NOT EXISTS calls (id INTEGER PRIMARY KEY AUTOINCREMENT,ts TEXT,t_short TEXT,sys TEXT,dept TEXT,chan TEXT,fm TEXT,tgid TEXT,uid TEXT,dur REAL,clip TEXT,tag TEXT)")
        self.conn.commit()

    def add_call(self, row: tuple, keep: int = 2500) -> int:
        try:
            with self._lock:
                c = self.conn.execute("INSERT INTO calls (ts,t_short,sys,dept,chan,fm,tgid,uid,dur,clip,tag) VALUES (?,?,?,?,?,?,?,?,?,?,?)", row)
                rid = int(c.lastrowid or 0); self._writes += 1
                if self._writes % 50 == 0:
                    self.conn.execute("DELETE FROM calls WHERE id NOT IN (SELECT id FROM calls ORDER BY id DESC LIMIT ?)", (keep,))
                self.conn.commit(); return rid
        except sqlite3.Error as err:
            logging.warning("CallStore write skipped: %s", err); return 0

    def update_clip(self, row_id: int, clip_path: str):
        if row_id <= 0: return
        try:
            with self._lock:
                self.conn.execute("UPDATE calls SET clip=? WHERE id=?", (clip_path, row_id))
                self.conn.commit()
        except sqlite3.Error: pass

    def recent(self, limit: int = 500) -> list[tuple]:
        q = "SELECT ts,t_short,sys,dept,chan,fm,tgid,uid,dur,clip,tag FROM (SELECT * FROM calls ORDER BY id DESC LIMIT ?) ORDER BY id ASC"
        try:
            with self._lock: return self.conn.execute(q, (limit,)).fetchall()
        except sqlite3.Error: return []

    def clear(self):
        try:
            with self._lock: self.conn.execute("DELETE FROM calls"); self.conn.commit()
        except sqlite3.Error: pass

    def close(self):
        try:
            with self._lock: self.conn.close()
        except Exception: pass


def _skey(val: str):
    s = str(val).strip()
    if s.isdigit(): return (0, float(s), "")
    if ":" in s and all(p.isdigit() for p in s.split(":")):
        return (0, float(sum(int(p)*(60**i) for i, p in enumerate(reversed(s.split(":"))))), "")
    return (1, 0.0, s.lower())


def attach_sorting(tree):
    st = {}
    for col in tree["columns"]:
        def _sort(c=col):
            rev = not st.get(c, False); st[c] = rev
            rows = [(tree.set(k, c), k) for k in tree.get_children("")]
            rows.sort(key=lambda x: _skey(x[0]), reverse=rev)
            for i, (_, k) in enumerate(rows): tree.move(k, "", i)
        tree.heading(col, command=_sort)


def sync_uid_trees(app, uid_key: str):
    disp = app.format_uid_display(uid_key)
    for t in (app.log_tree, app.hist_tree):
        ids = list(t.get_children("")) + list(app._hidden.get(t, []))
        for iid in ids:
            if not t.exists(iid): continue
            v = list(t.item(iid, "values"))
            if len(v) > 6 and (v[6] == uid_key or v[6].endswith(f"({uid_key})")):
                v[6] = disp; t.item(iid, values=v)


def apply_filter(tree, hidden: dict, query: str):
    q = query.strip().lower()
    for iid in list(hidden.get(tree, [])):
        if tree.exists(iid): tree.reattach(iid, "", "end")
    hidden[tree] = []
    if not q: return
    for iid in list(tree.get_children("")):
        if q not in " ".join(str(x) for x in tree.item(iid, "values")).lower():
            tree.detach(iid); hidden[tree].append(iid)


def restore_history(app):
    for i, r in enumerate(app.call_store.recent(500)):
        ts, tsh, sy, dp, ch, fm, tg, uid, dur, clp, tag = r
        k = tg if tg else (f"{dp}_{ch}" if dp else ch)
        app.call_times[k] = app.call_times.get(k, 0.0) + float(dur or 0)
        app.tg_hits[k] = app.tg_hits.get(k, 0) + 1
        m, s = divmod(int(app.call_times[k]), 60); h, m = divmod(m, 60)
        tt = f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"
        ud = app.format_uid_display(uid)
        rv = (tsh, sy, dp, ch, fm, tg, ud, app.tg_hits[k], tt)
        if app.log_tree.exists(k):
            app.log_tree.item(k, values=rv, tags=(tag,)); app.log_tree.move(k, "", 0)
        else: app.log_tree.insert("", 0, iid=k, values=rv, tags=(tag,))
        _restore_row(app, i, r, ud)


def _restore_row(app, i: int, r: tuple, ud: str):
    ts, tsh, sy, dp, ch, fm, tg, uid, dur, clp, tag = r
    cm, cs = divmod(max(1, int(round(dur or 1))), 60)
    hid = f"DB_{i}"
    cl = f"▶ {Path(clp).name}" if clp and Path(clp).exists() else ""
    hv = (ts, sy, dp, ch, fm, tg, ud, f"{cm:02d}:{cs:02d}", cl)
    app.hist_tree.insert("", 0, iid=hid, values=hv, tags=(tag,))
    if cl: app.history_clips[hid] = clp
    if uid:
        app.uid_hits[uid] = app.uid_hits.get(uid, 0) + 1
        uv = (uid, app.uid_aliases.get(uid, ""), f"{dp} - {ch}".strip(" -"), tsh, app.uid_hits[uid])
        if app.uid_tree.exists(uid):
            app.uid_tree.item(uid, values=uv, tags=(tag,)); app.uid_tree.move(uid, "", 0)
        else: app.uid_tree.insert("", 0, iid=uid, values=uv, tags=(tag,))
