"""Challenge management API: listing, student vs instructor mode, progress,
progressive hints, server-side flag submission/validation, and reset.

Instructor mode is gated by a shared instructor key (config.INSTRUCTOR_KEY),
sent as the header X-Instructor-Key or ?instructor_key=. Student mode NEVER
returns the solution, hints bodies beyond what the student has unlocked, or
the flag.
"""
import time

from .. import challenges, config, db
from ..framework import HTTPError, route
from ..security import auth, current_user


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


def student_name(req):
    """Identify the student: prefer the logged-in banking user, else an explicit
    X-Student header / ?student=, else 'anonymous'. Progress is per-student."""
    u = current_user(req)
    if u and u.get("email"):
        return u["email"]
    return req.headers.get("X-Student") or req.query.get("student") or "anonymous"


def is_instructor(req):
    key = req.headers.get("X-Instructor-Key") or req.query.get("instructor_key")
    return bool(key) and key == config.INSTRUCTOR_KEY


def _progress_row(student, cid):
    return db.one("SELECT * FROM challenge_progress WHERE student=? AND challenge_id=?", (student, cid))


def _ensure_progress(student, cid):
    row = _progress_row(student, cid)
    if not row:
        db.ex("INSERT INTO challenge_progress (student,challenge_id,status,attempts,hints_used,score,started_at) "
              "VALUES (?,?,?,?,?,?,?)", (student, cid, "in_progress", 0, 0, 0, now()))
        row = _progress_row(student, cid)
    return row


def _score_for(c, hints_used):
    base = {"apprentice": 100, "practitioner": 200, "expert": 300}.get(c.get("difficulty"), 150)
    return max(10, base - 25 * int(hints_used or 0))


def mark_solved(student, cid):
    """Idempotently record a solve. Called by the auto-verify lab endpoints and
    by /submit. Returns the (possibly newly) completed progress row."""
    c = challenges.BY_ID.get(cid)
    if not c:
        raise HTTPError(404, "Unknown challenge")
    row = _ensure_progress(student, cid)
    if row["status"] == "solved":
        return row
    db.ex("UPDATE challenge_progress SET status='solved', completed_at=?, score=? WHERE student=? AND challenge_id=?",
          (now(), _score_for(c, row["hints_used"]), student, cid))
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (student, cid, "solved", "challenge completed", now()))
    return _progress_row(student, cid)


# ------------------------------------------------------------------ listing / detail
@route("GET", "/api/challenges", "List all challenges with per-student status", tag="academy")
def list_challenges(req):
    student = student_name(req)
    instructor = is_instructor(req)
    prog = {r["challenge_id"]: r for r in db.q("SELECT * FROM challenge_progress WHERE student=?", (student,))}
    items = []
    for c in challenges.CHALLENGES:
        v = challenges.public_view(c, instructor)
        p = prog.get(c["id"])
        v["status"] = p["status"] if p else "not_started"
        v["attempts"] = p["attempts"] if p else 0
        v["hints_used"] = p["hints_used"] if p else 0
        v["score"] = p["score"] if p else 0
        items.append(v)
    return {"student": student, "instructor_mode": instructor, "challenges": items,
            "categories": sorted({c["owasp"] for c in challenges.CHALLENGES})}


@route("GET", "/api/challenges/<id>", "Challenge detail (student or instructor mode)", tag="academy")
def challenge_detail(req, id):
    c = challenges.BY_ID.get(id)
    if not c:
        raise HTTPError(404, "Unknown challenge")
    student = student_name(req)
    instructor = is_instructor(req)
    v = challenges.public_view(c, instructor)
    row = _ensure_progress(student, id)
    v["status"] = row["status"]
    v["attempts"] = row["attempts"]
    v["hints_used"] = row["hints_used"]
    v["score"] = row["score"]
    # a student only sees hint bodies they have unlocked
    if not instructor:
        v["unlocked_hints"] = c.get("hints", [])[: row["hints_used"]]
    return v


# ------------------------------------------------------------------ hints (progressive)
@route("POST", "/api/challenges/<id>/hint", "Unlock the next progressive hint (costs score)", tag="academy")
def unlock_hint(req, id):
    c = challenges.BY_ID.get(id)
    if not c:
        raise HTTPError(404, "Unknown challenge")
    student = student_name(req)
    row = _ensure_progress(student, id)
    hints = c.get("hints", [])
    if row["hints_used"] >= len(hints):
        return {"no_more_hints": True, "unlocked_hints": hints}
    used = row["hints_used"] + 1
    db.ex("UPDATE challenge_progress SET hints_used=? WHERE student=? AND challenge_id=?", (used, student, id))
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (student, id, "hint", f"unlocked hint {used}", now()))
    return {"hints_used": used, "unlocked_hints": hints[:used], "remaining": len(hints) - used}


# ------------------------------------------------------------------ complete solution
@route("GET", "/api/challenges/<id>/solution", "Full step-by-step solution for a lab (student 'View Complete Solution')", tag="academy")
def challenge_solution(req, id):
    c = challenges.BY_ID.get(id)
    if not c:
        raise HTTPError(404, "Unknown challenge")
    student = student_name(req)
    # record that the solution was viewed (for instructor insight) but NEVER mark solved
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (student, id, "solution_viewed", "viewed complete solution", now()))
    return {"id": id, "title": c["title"], "owasp": c["owasp"], "solution": challenges.build_solution(c)}


# ------------------------------------------------------------------ flag submission (server-side validated)
@route("POST", "/api/challenges/<id>/submit", "Submit a flag / answer for server-side validation", tag="academy",
       body={"flag": "FLAG{...}"})
def submit_flag(req, id):
    c = challenges.BY_ID.get(id)
    if not c:
        raise HTTPError(404, "Unknown challenge")
    student = student_name(req)
    row = _ensure_progress(student, id)
    db.ex("UPDATE challenge_progress SET attempts = attempts + 1 WHERE student=? AND challenge_id=?", (student, id))
    submitted = str(req.data().get("flag", "")).strip()
    db.ex("INSERT INTO challenge_events (student,challenge_id,kind,detail,created_at) VALUES (?,?,?,?,?)",
          (student, id, "submit", f"submitted={submitted[:60]}", now()))

    expected = challenges.flag_for(id)
    ok = False
    # 'auto' challenges are solved by their lab endpoint, not by typing a flag;
    # but we still accept the canonical flag if the student recovered it.
    if submitted and submitted == expected:
        ok = True
    else:
        # some challenges embed a per-record marker the student extracts; accept those too
        ok = _validate_extracted(id, submitted)

    if ok:
        prog = mark_solved(student, id)
        return {"correct": True, "flag": expected, "score": prog["score"], "status": "solved"}
    return {"correct": False, "message": "Not solved yet. Perform the exploit and submit the flag you recover."}, 400


def _validate_extracted(cid, submitted):
    """For extraction challenges, the flag is a record the student pulls out via
    the exploit. We match the submitted value against the server-held secret so
    there is no front-end-only completion."""
    if not submitted:
        return False
    if cid == "sqli-hidden-records":
        row = db.one("SELECT secret_note FROM challenge_users WHERE challenge_id=? AND username='carlos'", (cid,))
        return bool(row) and submitted == row["secret_note"]
    if cid == "sqli-blind":
        row = db.one("SELECT secret_note, password FROM challenge_users WHERE challenge_id=? AND username='administrator'", (cid,))
        return bool(row) and submitted in (row["secret_note"], row["password"])
    if cid in ("cmd-injection", "ssti-greeting", "xxe-invoice", "idor-statement",
               "misconfig-debug", "supply-depconfusion",
               # expanded flag-verify challenges: each embeds FLAG(cid) in its lab output
               "idor-transaction", "forced-browsing", "path-traversal", "dir-listing",
               "verbose-errors", "plaintext-store", "sqli-union", "sqli-error",
               "el-injection", "stacktrace-leak"):
        return submitted == challenges.flag_for(cid)
    if cid == "ldap-injection":
        # the student widens the filter to reveal the service account's userPassword,
        # which is the lab flag seeded in simulators.DIRECTORY
        return submitted == "FLAG{ldap_injection}"
    if cid == "crypto-md5":
        # the "flag" is the cracked plaintext of the admin's unsalted MD5
        return submitted.strip().lower() == "sunshine"
    return False


# ------------------------------------------------------------------ progress + reset
@route("GET", "/api/challenges/progress/me", "My progress summary", tag="academy")
def my_progress(req):
    student = student_name(req)
    rows = db.q("SELECT * FROM challenge_progress WHERE student=?", (student,))
    solved = [r for r in rows if r["status"] == "solved"]
    return {"student": student, "solved": len(solved), "total": len(challenges.CHALLENGES),
            "score": sum(r["score"] for r in solved), "progress": rows}


@route("POST", "/api/challenges/<id>/reset", "Reset my progress and isolated state for one challenge", tag="academy")
def reset_challenge(req, id):
    if id not in challenges.BY_ID:
        raise HTTPError(404, "Unknown challenge")
    student = student_name(req)
    db.ex("DELETE FROM challenge_progress WHERE student=? AND challenge_id=?", (student, id))
    db.ex("DELETE FROM challenge_events WHERE student=? AND challenge_id=?", (student, id))
    db.ex("DELETE FROM challenge_tickets WHERE student=?", (student,))
    return {"reset": id, "student": student}


# ------------------------------------------------------------------ instructor dashboard
@route("GET", "/api/instructor/overview", "Instructor dashboard: all students' progress", tag="academy")
def instructor_overview(req):
    if not is_instructor(req):
        raise HTTPError(403, "Instructor key required (X-Instructor-Key)")
    rows = db.q("SELECT * FROM challenge_progress ORDER BY student, challenge_id")
    students = {}
    for r in rows:
        s = students.setdefault(r["student"], {"student": r["student"], "solved": 0, "score": 0, "challenges": []})
        s["challenges"].append({k: r[k] for k in ("challenge_id", "status", "attempts", "hints_used", "score", "completed_at")})
        if r["status"] == "solved":
            s["solved"] += 1
            s["score"] += r["score"]
    totals = {"students": len(students), "total_challenges": len(challenges.CHALLENGES),
              "answer_key": {c["id"]: challenges.flag_for(c["id"]) for c in challenges.CHALLENGES}}
    return {"totals": totals, "students": list(students.values())}


@route("GET", "/api/instructor/events", "Recent challenge activity (instructor)", tag="academy")
def instructor_events(req):
    if not is_instructor(req):
        raise HTTPError(403, "Instructor key required")
    return {"events": db.q("SELECT * FROM challenge_events ORDER BY id DESC LIMIT 200")}
