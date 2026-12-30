import ast, re

# rule: (meaning, danger, impact, practice, example)
K = {
 "CG001": ("A secret is written directly in the code.", "Anyone who can read the code or its history gets it.", "Account or service takeover.", "Load secrets from the environment and rotate the exposed one.", 'key = os.environ["API_KEY"]'),
 "CG002": ("Data is pasted into a SQL command.", "Input can change what the query does.", "Data theft, change or deletion.", "Use parameterized queries.", 'cur.execute("SELECT * FROM users WHERE name = ?", (name,))'),
 "CG003": ("Data is pasted into a shell command.", "Characters such as ; can start extra commands.", "Full control of the server.", "Pass an argument list without a shell and validate input.", 'subprocess.run(["ping", "-c", "1", "--", host], check=True)'),
 "CG004": ("A string is run as Python code.", "Whoever controls the string controls the program.", "Arbitrary code execution.", "Parse data instead of executing it.", "value = ast.literal_eval(text)"),
 "CG005": ("Serialized data is turned back into objects unsafely.", "Crafted data can run code while loading.", "Arbitrary code execution.", "Use data-only formats.", "obj = json.loads(data)"),
 "CG006": ("An outdated hash function is used.", "Collisions can be produced for MD5 and SHA-1.", "Forged data or cracked passwords.", "Use SHA-256, or Argon2id for passwords.", "hashlib.sha256(data).hexdigest()"),
 "CG007": ("A request value chooses the file path.", "../ sequences can leave the intended folder.", "Reading private files.", "Resolve the path and check it stays in the base folder.", "p = (BASE / name).resolve()\nif not p.is_relative_to(BASE): raise ValueError"),
 "CG008": ("Data becomes part of a template.", "Template or script syntax in it gets interpreted.", "Script injection or code execution.", "Keep templates fixed and pass values as variables.", 'render_template_string("Hi {{ name }}", name=name)'),
 "CG009": ("Debug mode is on.", "Debuggers expose internals.", "Information leaks or code execution.", "Disable debug outside development.", "app.run(debug=False)"),
 "CG010": ("Certificate checking is off.", "An attacker in the network can impersonate the server.", "Intercepted or altered traffic.", "Keep verification on.", "requests.get(url, timeout=10)"),
}
SWAPS = {"CG005": [(r"\byaml\.load\(", "yaml.safe_load("), (r"\bpickle\.load(s?)\(", r"json.load\1(")],
         "CG006": [(r"\bhashlib\.(md5|sha1)\(", "hashlib.sha256(")],
         "CG009": [(r"debug\s*=\s*True", "debug=False")],
         "CG010": [(r"verify\s*=\s*False", "verify=True")]}

def parameterize(line):
    """Rewrite execute(f"... = '{x}'"); return None unless clearly safe."""
    try:
        stmt = ast.parse(line).body[0]
        call = stmt.value
        arg, = call.args
        if not isinstance(arg, ast.JoinedStr) or call.keywords: return None
        sql, params, strip = "", [], False
        for part in arg.values:
            if isinstance(part, ast.Constant):
                text = part.value
                if strip:
                    if not text.startswith("'"): return None
                    text, strip = text[1:], False
                sql += text
            else:
                strip = sql.endswith("'")
                if strip: sql = sql[:-1]
                if strip is False and not sql.rstrip().endswith(("=", "<", ">")): return None
                if strip and not sql.rstrip().endswith(("=", "<", ">")): return None
                if part.format_spec or part.conversion != -1: return None
                sql += "?"
                params.append(part.value)
        if strip or not params: return None
        call.args = [ast.Constant(sql), ast.Tuple(params, ast.Load())]
        return ast.unparse(stmt)
    except (SyntaxError, ValueError, AttributeError, IndexError):
        return None

def explain(f):
    rule, line = f["rule"], f["evidence"]
    known = K.get(rule)
    meaning, danger, impact, practice, example = known or (
        f["title"], f["recommendation"], "Depends on how this code is reached.", f["recommendation"], "")
    fixed = None
    if line != "[REDACTED]":
        if rule == "CG002":
            fixed = parameterize(line)
        for pattern, new in SWAPS.get(rule, []):
            changed = re.sub(pattern, new, line)
            if changed != line: fixed = changed; break
    return dict(meaning=meaning, danger=danger, impact=impact, practice=practice,
                location=f"{f['file']}:{f['line']}", original=line,
                suggestion=fixed or example, kind="line" if fixed else "example", ai=None, ai_error=None)
