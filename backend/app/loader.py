import io, stat, zipfile
from pathlib import PurePosixPath

MAX_TOTAL, MAX_FILES = 20_000_000, 200
SKIP = {"venv", ".venv", "__pycache__", "node_modules", "build", "dist", ".git"}

def load(name, data):
    """Read sources in memory; nothing is extracted or executed."""
    if name.endswith(".py"):
        return {PurePosixPath(name).name: data.decode("utf-8", "replace")}
    if not name.endswith(".zip"):
        raise ValueError("Only .py or .zip files are accepted")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("Invalid ZIP")
    files, total = {}, 0
    for i in z.infolist():
        p = PurePosixPath(i.filename)
        if i.flag_bits & 1: raise ValueError("Encrypted ZIP rejected")
        if p.is_absolute() or ".." in p.parts or "\\" in i.filename: raise ValueError("Unsafe path in ZIP")
        if stat.S_ISLNK(i.external_attr >> 16): raise ValueError("Symlink in ZIP")
        if i.is_dir() or p.suffix != ".py" or SKIP & set(p.parts): continue
        total += i.file_size
        if total > MAX_TOTAL or len(files) >= MAX_FILES: raise ValueError("Archive exceeds limits")
        files[str(p)] = z.read(i).decode("utf-8", "replace")
    if not files: raise ValueError("No Python files found")
    return files
