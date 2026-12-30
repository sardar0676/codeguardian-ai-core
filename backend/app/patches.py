"""Patch review, apply and static verification. Code is only parsed, never executed."""
import ast, json, re, sqlite3, textwrap
from collections import Counter
from .analyzer import scan
from .explain import explain

class PatchError(ValueError):
    pass

NEXT = {"accept": {"pending": "accepted"}, "reject": {"pending": "rejected", "accepted": "rejected"}}

def init(c):
    c.row_factory = sqlite3.Row
    c.execute("CREATE TABLE IF NOT EXISTS scan_sources(scan_id INTEGER, path TEXT, content TEXT, PRIMARY KEY(scan_id, path))")
    c.execute("""CREATE TABLE IF NOT EXISTS patches(id INTEGER PRIMARY KEY, scan_id INTEGER, finding_index INTEGER,
        file TEXT, line INTEGER, original TEXT, replacement TEXT, origin TEXT, status TEXT DEFAULT 'pending',
        working TEXT, verification TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP, decided TEXT, applied TEXT,
        UNIQUE(scan_id, finding_index))""")

def save_sources(c, scan_id, files):
    c.executemany("INSERT INTO scan_sources VALUES(?,?,?)", [(scan_id, p, s) for p, s in files.items()])

def _sources(c, scan_id):
    return {r["path"]: r["content"] for r in c.execute("SELECT path, content FROM scan_sources WHERE scan_id=?", (scan_id,))}

def get(c, patch_id):
    row = c.execute("SELECT * FROM patches WHERE id=?", (patch_id,)).fetchone()
    if not row: raise LookupError("Patch not found")
    out = dict(row)
    out["verification"] = json.loads(out["verification"]) if out["verification"] else None
    return out

def list_for(c, scan_id):
    return [get(c, r["id"]) for r in c.execute("SELECT id FROM patches WHERE scan_id=?", (scan_id,)).fetchall()]

def create(c, scan_id, index, finding, replacement=None):
    source = _sources(c, scan_id).get(finding["file"])
    if source is None:
        raise PatchError("Source not stored for this scan. Upload the file again to create patches.")
    line = source.split("\n")[finding["line"] - 1].rstrip("\r")
    origin = "custom" if replacement else "rule"
    if not replacement:
        rule = explain({**finding, "evidence": line.strip()})
        if rule["kind"] != "line": raise PatchError("No automatic fix for this finding.")
        replacement = rule["suggestion"]
    replacement = textwrap.dedent(replacement).strip("\n")
    if not replacement.strip() or len(replacement) > 2000 or "nosec" in replacement.lower():
        raise PatchError("Replacement is empty, too long, or suppresses scanner warnings.")
    old = c.execute("SELECT status FROM patches WHERE scan_id=? AND finding_index=?", (scan_id, index)).fetchone()
    if old and old["status"] not in ("pending", "rejected", "verification_failed"):
        raise PatchError("This finding already has an accepted or applied patch.")
    i = c.execute("INSERT OR REPLACE INTO patches(scan_id, finding_index, file, line, original, replacement, origin) VALUES(?,?,?,?,?,?,?)",
                  (scan_id, index, finding["file"], finding["line"], line, replacement, origin)).lastrowid
    return get(c, i)

def decide(c, patch_id, action):
    p = get(c, patch_id)
    status = NEXT[action].get(p["status"])
    if not status: raise PatchError(f"Cannot {action} a patch that is {p['status']}.")
    c.execute("UPDATE patches SET status=?, decided=CURRENT_TIMESTAMP WHERE id=?", (status, patch_id))
    return get(c, patch_id)

def apply(c, patch_id):
    p = get(c, patch_id)
    if p["status"] != "accepted": raise PatchError("Only an accepted patch can be applied.")
    lines = _sources(c, p["scan_id"])[p["file"]].split("\n")
    i = p["line"] - 1
    if i >= len(lines) or lines[i].rstrip("\r") != p["original"]:
        raise PatchError("Original code has changed; patch not applied.")
    indent = re.match(r"[ \t]*", p["original"]).group()
    end = "\r" if lines[i].endswith("\r") else ""
    lines[i:i + 1] = [indent + x + end for x in p["replacement"].splitlines()]
    working = "\n".join(lines)
    try:
        tree = ast.parse(working)
        used = {n.value.id for n in ast.walk(ast.parse(p["replacement"].strip()))
                if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)}
    except (SyntaxError, ValueError, RecursionError):
        raise PatchError("Result is not valid Python (the statement may span several lines); not applied.")
    imported = {(a.asname or a.name).split(".")[0] for n in ast.walk(tree)
                if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    missing = used & {"os", "json", "yaml", "hashlib", "subprocess", "shlex", "ast"} - imported
    if missing: raise PatchError(f"Missing import: {', '.join(sorted(missing))}. Not applied.")
    c.execute("UPDATE patches SET status='applied', working=?, applied=CURRENT_TIMESTAMP WHERE id=?", (working, patch_id))
    return get(c, patch_id)

def _keyed(files):
    """Findings keyed by file, rule and line text, so line shifts do not matter."""
    result = scan(files)
    keys = [((f["file"], f["rule"], files[f["file"]].split("\n")[f["line"] - 1].strip()), f) for f in result["findings"]]
    return result, keys

def _diff(a, b):
    left, out = Counter(k for k, _ in b), []
    for k, f in a:
        if left[k]: left[k] -= 1
        else: out.append(f)
    return out

def verify(c, patch_id):
    p = get(c, patch_id)
    if not p["working"]: raise PatchError("Apply the patch before verifying.")
    files = _sources(c, p["scan_id"])
    before, bk = _keyed(files)
    after, ak = _keyed({**files, p["file"]: p["working"]})
    resolved, introduced = _diff(bk, ak), _diff(ak, bk)
    target = (p["file"], p["line"])
    fixed = any((f["file"], f["line"]) == target for f in resolved)
    complete = not any("Bandit failed" in w for w in before["warnings"] + after["warnings"])
    end = p["line"] + len(p["replacement"].splitlines())
    original = [f for f in resolved if (f["file"], f["line"]) == target]
    same = [f for f in introduced if f["file"] == p["file"] and p["line"] <= f["line"] < end
            and f["cwe"] in {o["cwe"] for o in original}]
    fixed = fixed and not same
    passed = fixed and not introduced and complete
    if not complete: reason = "Bandit failed, so the comparison is incomplete."
    elif same: reason = f"The same weakness ({same[0]['cwe']}) is still reported on the patched code by {same[0]['rule']}."
    elif not fixed: reason = "The original finding is still reported."
    elif introduced: reason = "The original finding is resolved, but the patch introduced new findings."
    else: reason = "The original finding is resolved and no new findings appeared."
    count = lambda r: Counter(f["severity"] for f in r["findings"])
    report = dict(method="static", runtime="unavailable", passed=passed, original_resolved=fixed, reason=reason,
        resolved=resolved, introduced=introduced, remaining=[f for f in after["findings"] if f not in introduced],
        severity_before=count(before), severity_after=count(after),
        score_before=before["score"], score_after=after["score"], warnings=after["warnings"])
    c.execute("UPDATE patches SET status=?, verification=? WHERE id=?",
              ("verification_passed" if passed else "verification_failed", json.dumps(report), patch_id))
    return get(c, patch_id)
