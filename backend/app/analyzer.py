import ast, io, json, re, shutil, subprocess, tempfile, tokenize
from pathlib import Path

SECRET = re.compile(r"(password|passwd|secret|api_?key|token)", re.I)
PENALTY = {"critical": 10, "high": 6, "medium": 3, "low": 1}

def _name(n):
    if isinstance(n, ast.Attribute):
        return f"{_name(n.value)}.{n.attr}"
    return n.id if isinstance(n, ast.Name) else ""

def plain_fstrings(source):
    """Drop the f from f-strings with no placeholders or braces: same program,
    but Bandit B608 treats any f-string as constructed SQL."""
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, SyntaxError):
        return source
    start_type = getattr(tokenize, "FSTRING_START", None)  # Python 3.12+
    lines, edits = source.split("\n"), []
    for i, t in enumerate(toks):
        if t.type != start_type: continue
        j = i + 1
        while toks[j].type == tokenize.FSTRING_MIDDLE and not set("{}") & set(toks[j].string):
            j += 1
        if toks[j].type == tokenize.FSTRING_END:
            edits.append((t.start, t.string))
    for (row, col), prefix in reversed(edits):
        line = lines[row - 1]
        new = prefix.replace("f", "").replace("F", "")
        lines[row - 1] = line[:col] + new + line[col + len(prefix):]
    return "\n".join(lines)

def _constant(n):
    if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
        return _constant(n.left) and _constant(n.right)
    return isinstance(n, ast.Constant)

def _dynamic(n, tainted):
    if isinstance(n, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in n.values)
    if isinstance(n, ast.BinOp):
        return not _constant(n) and not all(isinstance(x, ast.Constant) for x in (n.left, n.right))
    if isinstance(n, ast.Call):
        return _name(n.func).endswith(".format")
    return isinstance(n, ast.Name) and n.id in tainted

def analyze(path, source):
    try:
        tree = ast.parse(source)
        nodes = sorted((n for n in ast.walk(tree) if hasattr(n, "lineno")),
                       key=lambda n: (n.lineno, n.col_offset))
    except (SyntaxError, ValueError, RecursionError) as e:
        return [], f"{path}: not parsed ({type(e).__name__})"
    lines, found, tainted = source.split("\n"), [], set()

    def add(node, rule, title, sev, cwe, fix):
        found.append(dict(file=path, line=node.lineno, rule=rule, title=title,
            severity=sev, cwe=cwe, source="ast", recommendation=fix,
            evidence=lines[node.lineno - 1].strip()[:200]))

    for n in nodes:
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value:
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if not isinstance(t, ast.Name): continue
                # ponytail: file-wide taint by variable name; use data flow if noisy
                (tainted.add if _dynamic(n.value, tainted) else tainted.discard)(t.id)
                v = n.value
                if SECRET.search(t.id) and isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value:
                    add(n, "CG001", "Hardcoded credential", "high", "CWE-798", "Load from environment or a secret manager.")
        if not isinstance(n, ast.Call): continue
        f, arg = _name(n.func), n.args[0] if n.args else None
        kw = {k.arg: k.value.value for k in n.keywords if isinstance(k.value, ast.Constant)}
        dyn = arg is not None and not isinstance(arg, ast.Constant)
        if f.endswith((".execute", ".executemany")) and arg is not None and _dynamic(arg, tainted):
            add(n, "CG002", "Possible SQL injection", "high", "CWE-89", "Use parameterized queries.")
        if (f in ("os.system", "os.popen") or (f.startswith("subprocess.") and kw.get("shell") is True)) and dyn:
            add(n, "CG003", "Possible command injection", "critical", "CWE-78", "Pass an argument list with shell=False and validate input.")
        if f in ("eval", "exec") and dyn:
            add(n, "CG004", "Dynamic code execution", "critical", "CWE-95", "Remove eval/exec; use ast.literal_eval for literals.")
        if f in ("pickle.load", "pickle.loads") or (f == "yaml.load" and "SafeLoader" not in ast.unparse(n)):
            add(n, "CG005", "Insecure deserialization", "high", "CWE-502", "Use JSON or yaml.safe_load for untrusted data.")
        if f in ("hashlib.md5", "hashlib.sha1") and kw.get("usedforsecurity") is not False:
            add(n, "CG006", "Weak hash algorithm", "medium", "CWE-327", "Use SHA-256; for passwords use Argon2id.")
        if f == "open" and arg is not None and "request." in ast.unparse(arg):
            add(n, "CG007", "Possible path traversal", "high", "CWE-22", "Resolve the path and check it stays inside a base directory.")
        if f == "render_template_string" and arg is not None and _dynamic(arg, tainted):
            add(n, "CG008", "Unsafe template rendering (XSS/SSTI)", "high", "CWE-79", "Use a fixed template and pass values as variables.")
        if f.endswith(".run") and kw.get("debug") is True:
            add(n, "CG009", "Debug mode enabled", "medium", "CWE-489", "Disable debug in production.")
        if kw.get("verify") is False:
            add(n, "CG010", "TLS verification disabled", "medium", "CWE-295", "Keep certificate verification on.")
    return found, None

def bandit(files):
    if not shutil.which("bandit"):
        return [], "Bandit not installed; skipped"
    with tempfile.TemporaryDirectory() as d:
        names = {}
        for i, (path, src) in enumerate(files.items()):
            p = Path(d, f"f{i}.py"); p.write_text(plain_fstrings(src), encoding="utf-8"); names[p.name] = path
        try:
            r = subprocess.run(["bandit", "-q", "-r", d, "-f", "json"], capture_output=True, text=True, timeout=120)
            results = json.loads(r.stdout)["results"]
        except (subprocess.TimeoutExpired, ValueError, KeyError):
            return [], "Bandit failed; results are AST-only"
    out = []
    for x in results:
        path = names[Path(x["filename"]).name]
        out.append(dict(file=path, line=x["line_number"], rule=x["test_id"], title=x["test_name"],
            severity=x["issue_severity"].lower(), cwe=f"CWE-{x.get('issue_cwe', {}).get('id', '?')}",
            source="bandit", recommendation=x["issue_text"],
            evidence=files[path].split("\n")[x["line_number"] - 1].strip()[:200]))
    return out, None

def scan(files):
    findings, warnings = [], []
    for path, src in files.items():
        f, w = analyze(path, src)
        findings += f
        if w: warnings.append(w)
    extra, w = bandit(files)
    if w: warnings.append(w)
    seen = {(f["file"], f["line"], f["cwe"]) for f in findings}
    findings += [f for f in extra if (f["file"], f["line"], f["cwe"]) not in seen]
    secret = {(f["file"], f["line"]) for f in findings if f["cwe"] in ("CWE-798", "CWE-259")}
    for f in findings:
        if (f["file"], f["line"]) in secret or SECRET.search(f["evidence"]):
            f["evidence"] = "[REDACTED]"
    penalty = sum(PENALTY.get(f["severity"], 0) for f in findings)
    return dict(files=len(files), score=round(10000 / (100 + penalty)),
                findings=findings, warnings=warnings)
