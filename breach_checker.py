import os
import hashlib

def hash_password_sha1(password):
    return hashlib.sha1(password.encode('utf-8')).hexdigest().upper()

def load_breached_passwords(breach_dir="breach_data", filename="breached_passwords.txt"):
    breach_path = os.path.join(breach_dir, filename)
    if not os.path.exists(breach_path):
        return set()

    with open(breach_path, "r", encoding="utf-8") as f:
        breached = {line.strip().lower() for line in f if line.strip()}
    return breached

def is_breached_password(password, breached_set):
    return password.lower() in breached_set
