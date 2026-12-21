"""Lightweight ProScan-class storage, sorting, and filtering helpers for LinScan-536."""
from __future__ import annotations

import datetime
import logging
from pathlib import Path
import queue
import re
import sqlite3
import subprocess
import threading

_FULL_TS_FMT = "%Y-%m-%d %I:%M:%S %p"
_SHORT_TS_FMT = "%I:%M:%S %p"
_FLOAT_PREFIX_RE = re.compile(r"^\s*([+-]?\d+(?:\.\d+)?)\b")


class AsyncPipeSink:
    """Non-blocking background pipe writer so stalled ffmpeg/ffplay never freezes RTSP."""

    def __init__(self, cmd: list[str], max_chunks: int = 120):
        self.q: queue.Queue[bytes | None] = queue.Queue(maxsize=max_chunks)
        self.alive = True
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        self._t = threading.Thread(target=self._writer, daemon=True)
        self._t.start()

    def push(self, chunk: bytes) -> bool:
        if not self.alive or self.proc.poll() is not None:
            return False
        try:
            self.q.put_nowait(chunk)
        except queue.Full:
            try:
                self.q.get_nowait()
            except queue.Empty:
                pass
            try:
                self.q.put_nowait(chunk)
            except queue.Full:
                pass
        return True

    def _writer(self):
        try:
            while True:
                item = self.q.get()
                if item is None:
                    break
                if self.proc.stdin:
                    self.proc.stdin.write(item)
                    self.proc.stdin.flush()
        except (BrokenPipeError, OSError):
            pass
        finally:
            self.alive = False
            self._reap()

    def _reap(self):
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=1.5)
        except Exception:
            try:
                self.proc.kill()
                self.proc.wait(timeout=1.0)
            except Exception:
                pass

    def close(self, wait: bool = False):
        self.alive = False
        while True:
            try:
                self.q.put_nowait(None)
                break
            except queue.Full:
                try:
                    self.q.get_nowait()
                except queue.Empty:
                    break
        if wait and self._t.is_alive():
            self._t.join(timeout=2.5)


class CallStore:
    """Thread-safe SQLite call history store with batched pruning."""

    def __init__(self, db_path: Path, prune_every: int = 50):
        self._lock = threading.Lock()
        self._inserts_since_prune = 0
        self._prune_every = max(1, int(prune_every))
        self.conn = sqlite3.connect(str(db_path), timeout=3.0, check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA busy_timeout=3000")
        self.conn.execute("PRAGMA temp_store=MEMORY")
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS calls ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, t_short TEXT,"
            "sys TEXT, dept TEXT, chan TEXT, fm TEXT, tgid TEXT,"
            "uid TEXT, dur REAL, clip TEXT, tag TEXT)"
        )
        self.conn.commit()

    def add_call(self, row: tuple, keep: int = 2500) -> int:
        """Insert a call record and return its row ID."""
        try:
            with self._lock:
                cur = self.conn.execute(
                    "INSERT INTO calls (ts,t_short,sys,dept,chan,fm,tgid,"
                    "uid,dur,clip,tag) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    row,
                )
                row_id = int(cur.lastrowid or 0)
                self._inserts_since_prune += 1
                if keep > 0 and self._inserts_since_prune >= self._prune_every:
                    self._prune_unlocked(keep)
                    self._inserts_since_prune = 0
                self.conn.commit()
                return row_id
        except sqlite3.Error as err:
            logging.warning("CallStore write skipped: %s", err)
            return 0

    def _prune_unlocked(self, keep: int):
        cutoff_row = self.conn.execute(
            "SELECT id FROM calls ORDER BY id DESC LIMIT 1 OFFSET ?",
            (keep,),
        ).fetchone()
        if cutoff_row is not None:
            self.conn.execute("DELETE FROM calls WHERE id <= ?", (cutoff_row[0],))

    def prune(self, keep: int = 2500):
        """Explicitly trim stored history to the newest `keep` records."""
        if keep <= 0:
            return
        try:
            with self._lock:
                self._prune_unlocked(keep)
                self.conn.commit()
        except sqlite3.Error:
            pass

    def update_clip(self, row_id: int, clip_path: str):
        """Attach a finalized audio clip path to an existing call record."""
        if row_id <= 0:
            return
        try:
            with self._lock:
                self.conn.execute(
                    "UPDATE calls SET clip = ? WHERE id = ?",
                    (clip_path, row_id),
                )
                self.conn.commit()
        except sqlite3.Error:
            pass

    def recent(self, limit: int = 2500) -> list[tuple]:
        """Return up to `limit` most recent calls in chronological order."""
        q = (
            "SELECT ts,t_short,sys,dept,chan,fm,tgid,uid,dur,clip,tag "
            "FROM (SELECT * FROM calls ORDER BY id DESC LIMIT ?) "
            "ORDER BY id ASC"
        )
        try:
            with self._lock:
                return self.conn.execute(q, (limit,)).fetchall()
        except sqlite3.Error:
            return []

    def clear(self):
        try:
            with self._lock:
                self.conn.execute("DELETE FROM calls")
                self._inserts_since_prune = 0
                self.conn.commit()
        except sqlite3.Error:
            pass

    def close(self):
        with self._lock:
            try:
                self.conn.close()
            except Exception:
                pass


def _skey(val: str) -> tuple:
    """Sort key supporting timestamps, durations, frequencies, numbers, and text."""
    s = str(val).strip()
    if not s:
        return (3, 0.0, "")

    # 1. Full timestamp: YYYY-MM-DD HH:MM:SS AM/PM
    if len(s) >= 20 and s[4] == "-" and s[7] == "-":
        try:
            dt = datetime.datetime.strptime(s, _FULL_TS_FMT)
            return (0, dt.timestamp(), "")
        except ValueError:
            pass

    # 2. Short 12-hour time: HH:MM:SS AM/PM
    upper = s.upper()
    if upper.endswith((" AM", " PM")) and ":" in s:
        try:
            t = datetime.datetime.strptime(upper, _SHORT_TS_FMT)
            secs = (t.hour * 3600) + (t.minute * 60) + t.second
            return (0, float(secs), "")
        except ValueError:
            pass

    # 3. Duration: MM:SS or HH:MM:SS
    if ":" in s:
        parts = s.split(":")
        if len(parts) in (2, 3) and all(p.isdigit() for p in parts):
            sec = sum(int(p) * (60 ** i) for i, p in enumerate(reversed(parts)))
            return (0, float(sec), "")

    # 4. Plain integer or leading float (e.g. TGID, hits, "155.4750 MHz NFM")
    if s.isdigit():
        return (1, float(s), "")
    m = _FLOAT_PREFIX_RE.match(s)
    if m:
        rest = s[m.end():].strip().lower()
        return (1, float(m.group(1)), rest)

    return (2, 0.0, s.lower())


def attach_sorting(tree):
    """Enable clickable ascending/descending column sorting on a ttk.Treeview."""
    state: dict[str, bool] = {}
    for col in tree["columns"]:
        def _sort(c=col):
            rev = not state.get(c, False)
            state[c] = rev
            rows = [(tree.set(k, c), k) for k in tree.get_children("")]
            rows.sort(key=lambda x: _skey(x[0]), reverse=rev)
            for i, (_, k) in enumerate(rows):
                tree.move(k, "", i)
        tree.heading(col, command=_sort)


def item_matches_filter(values, query: str) -> bool:
    """Return True if the row values match the case-insensitive search query."""
    q = query.strip().lower()
    if not q:
        return True
    return q in " ".join(str(x) for x in values).lower()


def apply_filter(tree, hidden: dict, query: str):
    """Filter visible Treeview rows while tracking detached IDs without duplicates."""
    q = query.strip().lower()
    hidden_set: set[str] = hidden.setdefault(tree, set())

    # Reattach previously hidden rows that still exist
    stale = []
    for iid in list(hidden_set):
        if tree.exists(iid):
            tree.reattach(iid, "", "end")
        else:
            stale.append(iid)
    for iid in stale:
        hidden_set.discard(iid)
    hidden_set.clear()

    if not q:
        return

    for iid in list(tree.get_children("")):
        vals = tree.item(iid, "values")
        if not item_matches_filter(vals, q):
            tree.detach(iid)
            hidden_set.add(iid)


def place_row_with_filter(tree, hidden: dict, iid: str, query: str, index: int = 0):
    """Keep a newly inserted or updated row attached at `index` or detached per filter."""
    hidden_set: set[str] = hidden.setdefault(tree, set())
    vals = tree.item(iid, "values")
    if item_matches_filter(vals, query):
        if iid in hidden_set:
            tree.reattach(iid, "", index)
            hidden_set.discard(iid)
        else:
            tree.move(iid, "", index)
    else:
        tree.detach(iid)
        hidden_set.add(iid)


def clear_tree_completely(tree, hidden: dict):
    """Delete both visible and detached (filtered-out) items so none leak in Tcl/Tk."""
    hidden_set: set[str] = hidden.get(tree, set())
    for iid in list(hidden_set):
        if tree.exists(iid):
            tree.delete(iid)
    hidden_set.clear()
    children = tree.get_children("")
    if children:
        tree.delete(*children)


def sync_uid_trees(app, uid_key: str):
    """Propagate updated UID alias across Summary and History tabs (visible + hidden)."""
    disp = app.format_uid_display(uid_key)
    query = app.filter_entry.get() if hasattr(app, "filter_entry") else ""
    active_tree = None
    if hasattr(app, "notebook"):
        try:
            active_tree = (app.log_tree, app.hist_tree, app.uid_tree)[
                app.notebook.index(app.notebook.select())
            ]
        except Exception:
            active_tree = None

    for tree in (app.log_tree, app.hist_tree):
        hidden_set = app._hidden.setdefault(tree, set())
        all_ids = list(tree.get_children("")) + list(hidden_set)
        for iid in all_ids:
            if not tree.exists(iid):
                hidden_set.discard(iid)
                continue
            vals = list(tree.item(iid, "values"))
            if len(vals) > 6 and (vals[6] == uid_key or vals[6].endswith(f"({uid_key})")):
                vals[6] = disp
                tree.item(iid, values=vals)
                if tree is active_tree and query.strip():
                    place_row_with_filter(tree, app._hidden, iid, query, index=0)


def restore_history(app, limit: int = 2500):
    """Restore persisted SQLite call history efficiently without O(N^2) Treeview churn."""
    rows = app.call_store.recent(limit)
    if not rows:
        return

    # Aggregate summary and UID tables in memory first (chronological order)
    summary_latest: dict[str, tuple[tuple, str]] = {}
    uid_latest: dict[str, tuple[tuple, str]] = {}

    for i, r in enumerate(rows):
        ts, tsh, sy, dp, ch, fm, tg, uid, dur, clp, tag = r
        k = tg if tg else (f"{dp}_{ch}" if dp else ch)
        if not k:
            continue
        dur_f = float(dur or 0.0)
        app.call_times[k] = app.call_times.get(k, 0.0) + dur_f
        app.tg_hits[k] = app.tg_hits.get(k, 0) + 1
        m, s = divmod(int(app.call_times[k]), 60)
        h, m = divmod(m, 60)
        tt = f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"
        ud = app.format_uid_display(uid)
        prev_entry = summary_latest.pop(k, None)
        if prev_entry is not None:
            prev_vals = prev_entry[0]
            if not ud and prev_vals[6]:
                ud = prev_vals[6]
            if not tg and prev_vals[5]:
                tg = prev_vals[5]
            if not fm and prev_vals[4]:
                fm = prev_vals[4]
        summary_latest[k] = ((tsh, sy, dp, ch, fm, tg, ud, app.tg_hits[k], tt), tag)

        cm, cs = divmod(max(1, int(round(dur_f or 1.0))), 60)
        hid = f"DB_{i}"
        clip_exists = bool(clp) and Path(clp).exists()
        cl = f"▶ {Path(clp).name}" if clip_exists else ""
        hv = (ts, sy, dp, ch, fm, tg, app.format_uid_display(uid), f"{cm:02d}:{cs:02d}", cl)
        app.hist_tree.insert("", 0, iid=hid, values=hv, tags=(tag,))
        if clip_exists:
            app.history_clips[hid] = clp

        if uid:
            app.uid_hits[uid] = app.uid_hits.get(uid, 0) + 1
            uv = (uid, app.uid_aliases.get(uid, ""), f"{dp} - {ch}".strip(" -"), tsh, app.uid_hits[uid])
            uid_latest.pop(uid, None)
            uid_latest[uid] = (uv, tag)

    # Insert each unique summary & UID row once (most recently seen ends up at index 0)
    for k, (rv, tag) in summary_latest.items():
        app.log_tree.insert("", 0, iid=k, values=rv, tags=(tag,))
    for uid, (uv, tag) in uid_latest.items():
        app.uid_tree.insert("", 0, iid=uid, values=uv, tags=(tag,))
