#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""session_search — full-text search over PAST CONVERSATION TRANSCRIPTS.

Durable memory (mem.py) stores distilled knowledge; this searches the raw conversation history
instead — "what did we actually discuss weeks ago?". Zero LLM cost: a derived SQLite FTS5 index
over the Claude Code transcript .jsonl files that capture.py already records pointers to in
staging/sessions.jsonl. Returns real messages, never summarized (same idea as Hermes Agent's
session_search).

The index (store/.sessions.db) is derived + gitignored; rebuilt INCREMENTALLY on demand — only
sessions whose transcript changed since last run are re-read. It is not all derived, though: a
session whose transcript is gone from disk stays in the index, which is then the only copy of it.
rebuild_index() reads every transcript again and carries those sessions over. Self-contained: every
function takes the data_dir explicitly, so this module never imports mem (no circular import).

Security note: this index is still a data-at-rest copy of your conversation history in ONE file.
Secrets are stripped before indexing (redact.redact, the same policy mem.py uses on its writes) and
the db is created owner-only (0600), but the plaintext of your dialogue lives there — keep it out of
anything world-readable/served. Text is capped per message so a huge pasted blob can't make search hang.
"""
import json
import os
import re
import sqlite3
import time

import redact  # same-dir module; strips secrets before they land in the session index

MAX_MSG_CHARS = 12000  # cap per message: bounds FTS5 snippet() cost + index size on huge pasted blobs
REBUILD_WAIT = 30.0    # seconds a rebuild waits for another process to be done with the index, then gives up
REBUILD_PAGES = 262144 # pages of the new index a rebuild holds in memory before it writes any to the file: 1 GiB

_COLUMNS = ("session_id UNINDEXED, ts UNINDEXED, cwd UNINDEXED, project UNINDEXED, "
            "role UNINDEXED, text")
_INSERT = "INSERT INTO %s (session_id, ts, cwd, project, role, text) VALUES (?,?,?,?,?,?)"
_LISTED = "INSERT OR REPLACE INTO indexed (session_id, path, mtime, nmsg) VALUES (?,?,?,?)"


def _db_path(data_dir):
    return os.path.join(data_dir, "store", ".sessions.db")


def _staging(data_dir):
    return os.path.join(data_dir, "staging", "sessions.jsonl")


# Injected/harness noise that isn't real dialogue — stripped before indexing so a search for
# "wireguard" doesn't match the memory block or a hook dump echoed inside a turn.
_NOISE = re.compile(
    r"<system-reminder>.*?</system-reminder>"
    r"|<local-command-[a-z-]+>.*?</local-command-[a-z-]+>"
    r"|<command-[a-z-]+>.*?</command-[a-z-]+>",
    re.S | re.I)


def _clean(text):
    return _NOISE.sub(" ", text or "").strip()


def _iter_pointers(data_dir):
    """Latest pointer record per session_id from staging/sessions.jsonl (last write wins)."""
    path = _staging(data_dir)
    latest = {}
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            sid, tp = rec.get("session_id"), rec.get("transcript_path")
            if sid and tp:
                latest[sid] = rec
    return list(latest.values())


def _extract_messages(path, session_ts):
    """Yield (role, text, ts) for user/assistant messages that carry real dialogue text."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:   # one bad byte must not kill the index
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except ValueError:
                    continue
                if d.get("type") not in ("user", "assistant") or d.get("isSidechain"):
                    continue
                msg = d.get("message")
                if not isinstance(msg, dict):
                    continue
                content = msg.get("content")
                if isinstance(content, str):          # user turns: content is the plain text
                    text = content
                elif isinstance(content, list):       # assistant turns: list of blocks; keep text blocks
                    text = "\n".join(b.get("text", "") for b in content
                                     if isinstance(b, dict) and b.get("type") == "text")
                else:
                    continue                          # tool_use / tool_result / other -> not dialogue
                text = _clean(text)
                if not text:
                    continue
                if redact.enabled():                      # keep live secrets out of the at-rest index
                    text = redact.redact(text)[0]
                if len(text) > MAX_MSG_CHARS:             # bound snippet() cost; be honest it was cut
                    text = text[:MAX_MSG_CHARS] + " …[truncated]"
                out.append((msg.get("role") or d.get("type"), text, d.get("timestamp") or session_ts or ""))
    except OSError:
        return []
    return out


def _connect(data_dir, timeout=5.0, explicit=False):
    """Open the session index, creating the schema. Returns a connection, or None if FTS5 is absent
    or another process keeps the index locked for longer than `timeout` seconds. With explicit=True
    the caller opens and ends its own transactions. A file that is not a database, or a damaged
    one, raises sqlite3.DatabaseError."""
    db = _db_path(data_dir)
    os.makedirs(os.path.dirname(db), exist_ok=True)
    con = (sqlite3.connect(db, timeout=timeout, isolation_level=None) if explicit
           else sqlite3.connect(db, timeout=timeout))
    try:
        # default unicode61 tokenizer: fine for space-delimited scripts (EN/RO). It does NOT segment
        # CJK, so a search for a Chinese/Japanese word inside a space-free run silently finds nothing —
        # acceptable for this store's languages; switch to tokenize='trigram' if CJK recall is needed.
        con.execute("CREATE VIRTUAL TABLE IF NOT EXISTS msgs USING fts5(" + _COLUMNS + ")")
    except sqlite3.OperationalError as e:
        con.close()
        # FTS5 not compiled into this Python's sqlite: leave no empty file behind. Any other failure
        # must not cost the index. A writer that holds it locked for longer than this connection
        # waits ends here too, and the index keeps sessions whose transcripts are gone from disk
        if "no such module" in str(e) and os.path.exists(db) and os.path.getsize(db) == 0:
            os.remove(db)
        return None
    except sqlite3.DatabaseError:
        con.close()
        raise
    con.execute("CREATE TABLE IF NOT EXISTS indexed "
                "(session_id TEXT PRIMARY KEY, path TEXT, mtime REAL, nmsg INTEGER)")
    return con


def _on_disk(data_dir):
    """(pointer, transcript path, mtime) for every recorded session whose transcript is on disk."""
    for rec in _iter_pointers(data_dir):
        sid, path = rec.get("session_id"), rec.get("transcript_path")
        if not sid or not path or not os.path.exists(path):
            continue
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        yield rec, path, mtime


def _rows(rec, path):
    """What one transcript gives the index: a row for every message."""
    cwd = rec.get("cwd") or ""
    project = os.path.basename(cwd.rstrip("/")) or cwd
    return [(rec["session_id"], ts, cwd, project, role, txt)
            for role, txt, ts in _extract_messages(path, rec.get("captured_at") or "")]


def build_index(data_dir):
    """Bring the FTS5 session index up to date: the sessions whose transcript changed since the last
    run are read again, and only those. Returns (n_sessions, n_messages) touched this run, or None
    if the index is unavailable (no FTS5, or another process is writing to it)."""
    con = _connect(data_dir)
    if con is None:
        return None
    try:
        done = {row[0]: (row[1], row[2])
                for row in con.execute("SELECT session_id, path, mtime FROM indexed")}
        n_sessions = n_msgs = 0
        for rec, path, mtime in _on_disk(data_dir):
            sid = rec["session_id"]
            prev = done.get(sid)
            if prev and prev[0] == path and abs((prev[1] or 0) - mtime) < 1e-6:
                continue                              # unchanged since last index
            rows = _rows(rec, path)
            con.execute("DELETE FROM msgs WHERE session_id=?", (sid,))
            con.executemany(_INSERT % "msgs", rows)
            con.execute(_LISTED, (sid, path, mtime, len(rows)))
            n_sessions += 1
            n_msgs += len(rows)
        con.commit()
    except sqlite3.OperationalError:   # index locked by a concurrent builder — caller treats None as unavailable
        return None
    finally:
        con.close()
    try:
        os.chmod(_db_path(data_dir), 0o600)   # owner-only: it holds the plaintext of your conversations
    except OSError:
        pass
    return (n_sessions, n_msgs)


def _fts5():
    """Whether this Python's sqlite can build an index at all."""
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE VIRTUAL TABLE probe USING fts5(text)")
        return True
    except sqlite3.OperationalError:
        return False
    finally:
        con.close()


def _set_aside(db):
    """Move an index that cannot be read out of the way and say where it went. What SQLite keeps
    next to it goes with it: found next to a new, empty database, it would be deleted."""
    aside = db + ".damaged-" + time.strftime("%Y%m%d-%H%M%S")
    os.replace(db, aside)
    for tail in ("-journal", "-wal", "-shm"):
        if os.path.exists(db + tail):
            os.replace(db + tail, aside + tail)
    return aside


def _rebuild(data_dir, prune):
    """The rebuild itself, of an index that can be read. See rebuild_index()."""
    con = _connect(data_dir, timeout=REBUILD_WAIT, explicit=True)
    if con is None:
        return None
    db = _db_path(data_dir)
    try:
        # The new index stays in memory until the commit: a page of it written to the file before
        # that would lock every reader out of the index for the rest of the rebuild.
        con.execute("PRAGMA cache_spill=%d" % REBUILD_PAGES)
        con.execute("BEGIN IMMEDIATE")              # one transaction: all of it, or the index as it was
        con.execute("CREATE VIRTUAL TABLE msgs_next USING fts5(" + _COLUMNS + ")")
        read = {}
        for rec, path, mtime in _on_disk(data_dir):
            rows = _rows(rec, path)
            con.executemany(_INSERT % "msgs_next", rows)
            con.execute(_LISTED, (rec["session_id"], path, mtime, len(rows)))
            read[rec["session_id"]] = len(rows)
        held = dict(con.execute("SELECT session_id, COUNT(*) FROM msgs GROUP BY session_id"))
        listed = [row[0] for row in con.execute("SELECT session_id FROM indexed")]
        gone = sorted(set(held).union(listed) - set(read))    # in the index, and nowhere else
        masked = 0
        if prune:
            con.executemany("DELETE FROM indexed WHERE session_id=?", [(sid,) for sid in gone])
        else:
            con.execute("CREATE TEMP TABLE gone (session_id TEXT PRIMARY KEY)")
            con.executemany("INSERT INTO temp.gone VALUES (?)", [(sid,) for sid in gone])
            for row in con.execute("SELECT session_id, ts, cwd, project, role, text FROM msgs "
                                   "WHERE session_id IN (SELECT session_id FROM temp.gone) ORDER BY rowid"):
                if redact.enabled():                # a rule written since masks what was indexed in clear
                    text = redact.redact(row[5])[0]
                    masked += text != row[5]
                    row = row[:5] + (text,)
                con.execute(_INSERT % "msgs_next", row)
        con.execute("DROP TABLE msgs")
        con.execute("ALTER TABLE msgs_next RENAME TO msgs")
        con.execute("COMMIT")
        compacted = True
        try:
            con.execute("VACUUM")                   # the old index sits in freed pages until the file is rebuilt
        except sqlite3.OperationalError:
            compacted = False
    finally:
        con.close()
    try:
        os.chmod(db, 0o600)                         # owner-only: it holds the plaintext of your conversations
    except OSError:
        pass
    in_gone = sum(held.get(sid, 0) for sid in gone)
    return {"read_sessions": len(read), "read_messages": sum(read.values()),
            "kept_sessions": 0 if prune else len(gone), "kept_messages": 0 if prune else in_gone,
            "forgotten_sessions": len(gone) if prune else 0, "forgotten_messages": in_gone if prune else 0,
            "masked": masked, "compacted": compacted, "set_aside": None}


def rebuild_index(data_dir, prune=False):
    """Build the whole index again, inside the index file.

    A session whose transcript is still on disk is read again from it. A session whose transcript is
    gone exists nowhere else: it is carried over as the index holds it, run through the redaction
    rules of today, which can only add masks. prune=True forgets those sessions instead.

    The new index is built next to the old one in a single transaction and takes its place at the
    commit, so a run that fails or is interrupted leaves the index as it was. The file is then
    rebuilt, so that what the old index held is not left behind in freed pages.

    Returns a dict of counts, or None when the index cannot be rebuilt right now (no FTS5, or
    another process is using it): nothing was changed then. An index that cannot be read at all is
    moved aside, not deleted: the new one holds what the transcripts on disk say, and "set_aside"
    names the file that was moved.
    """
    try:
        return _rebuild(data_dir, prune)
    except sqlite3.OperationalError:          # no FTS5, or another process is using it: nothing was changed
        return None
    except sqlite3.DatabaseError as e:
        if type(e) is not sqlite3.DatabaseError:      # a statement that failed is not a damaged file
            raise
    if not _fts5():                           # no index can be built here: the file stays where it is
        return None
    aside = _set_aside(_db_path(data_dir))
    res = _rebuild(data_dir, prune)           # a new file now, which only this run knows of
    if res is not None:
        res["set_aside"] = aside
    return res


def search(query, data_dir, project=None, limit=20):
    """Search past conversation messages. Returns a list of hit dicts (newest-relevant first), [] on
    no match, or None if FTS5 is unavailable. Refreshes the index incrementally first. limit 0
    returns every match the query below reads, which is 500 at most."""
    if build_index(data_dir) is None:
        return None
    terms = re.findall(r"\w+", query or "", flags=re.UNICODE)
    if not terms:
        return []
    match = " OR ".join(f'"{t}"*' for t in terms)
    con = sqlite3.connect(_db_path(data_dir))
    try:
        rows = con.execute(
            "SELECT session_id, ts, cwd, project, role, "
            "snippet(msgs, 5, '[', ']', ' … ', 14), bm25(msgs) "
            "FROM msgs WHERE msgs MATCH ? ORDER BY bm25(msgs) LIMIT 500",
            (match,)).fetchall()
    except sqlite3.OperationalError:
        return None
    finally:
        con.close()
    out = []
    for sid, ts, cwd, proj, role, snip, _score in rows:
        if project and proj != project and os.path.basename((cwd or "").rstrip("/")) != project:
            continue
        out.append({"session_id": sid, "ts": ts or "", "cwd": cwd, "project": proj,
                    "role": role, "snippet": " ".join((snip or "").split())})
        if limit and len(out) >= limit:
            break
    return out


def list_sessions(data_dir, project=None, limit=20):
    """Recent sessions (newest last-activity first): id, project, message count, span, first user line.
    limit 0 returns them all. Returns a list, or None if FTS5 is unavailable."""
    if build_index(data_dir) is None:
        return None
    con = sqlite3.connect(_db_path(data_dir))
    try:
        sess = con.execute("SELECT session_id, project, MAX(cwd), COUNT(*), MIN(ts), MAX(ts) "
                           "FROM msgs GROUP BY session_id").fetchall()
        out = []
        for sid, proj, cwd, n, tmin, tmax in sess:
            if project and proj != project:
                continue
            first = con.execute("SELECT text FROM msgs WHERE session_id=? AND role='user' "
                                "ORDER BY rowid LIMIT 1", (sid,)).fetchone()
            out.append({"session_id": sid, "project": proj, "cwd": cwd, "nmsg": n,
                        "start": tmin or "", "end": tmax or "",
                        "first": " ".join((first[0] if first else "").split())[:120]})
    finally:
        con.close()
    out.sort(key=lambda s: s["end"], reverse=True)
    return out[:limit] if limit else out
