import hashlib, os
PASSWORD = "admin123"

def find(cur, name):
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")

def ping(host):
    os.system("ping -c 1 " + host)

def digest(data):
    return hashlib.md5(data).hexdigest()
