import logging
from datetime import datetime
import getpass
import string
import os
import hashlib
import time
import sys
import math
import random
import base64


# external libraries
try:
    import requests
except Exception:
    requests = None

try:
    from Crypto.Cipher import AES
except Exception:
    AES = None

# -----------------------
# CONFIG
# -----------------------
LOG_DIR = "password_reports"
os.makedirs(LOG_DIR, exist_ok=True)

ENCRYPTED_LOG_DIR = os.path.join(LOG_DIR, "encrypted_logs")
os.makedirs(ENCRYPTED_LOG_DIR, exist_ok=True)

logging.basicConfig(
    filename=os.path.join(LOG_DIR, "password_analyzer.log"),
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

# -----------------------
# COLORS (can be disabled if terminal not support)
# -----------------------
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"

# -----------------------
# UTIL: loading animation
# -----------------------
def loading_animation(text="Analyzing", cycles=3, delay=0.35):
    for i in range(cycles):
        sys.stdout.write(f"\r{text}{'.' * ((i % 3)+1)}  ")
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write("\r" + " " * 40 + "\r")

# -----------------------
# HASH HELPERS
# -----------------------
def hash_password_sha1(pwd: str) -> str:
    return hashlib.sha1(pwd.encode("utf-8")).hexdigest().upper()

def hash_password_sha256(pwd: str) -> str:
    return hashlib.sha256(pwd.encode("utf-8")).hexdigest().upper()

# -----------------------
# AES Encryption helpers (user-supplied password -> 256-bit key)
# -----------------------
def derive_key_from_passphrase(passphrase: str) -> bytes:
    # SHA-256 digest used as AES-256 key
    return hashlib.sha256(passphrase.encode("utf-8")).digest()

def encrypt_text_aes_eax(plaintext: str, key: bytes) -> str:
    if AES is None:
        raise RuntimeError("PyCryptoDome is required for AES encryption (install pycryptodome).")
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    blob = cipher.nonce + tag + ciphertext
    return base64.b64encode(blob).decode("utf-8")

def decrypt_text_aes_eax(b64_blob: str, key: bytes) -> str:
    if AES is None:
        raise RuntimeError("PyCryptoDome is required for AES decryption (install pycryptodome).")
    raw = base64.b64decode(b64_blob.encode("utf-8"))
    nonce = raw[:16]
    tag = raw[16:32]
    ciphertext = raw[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode("utf-8")

# -----------------------
# Encrypted logging + viewer
# -----------------------
ENCRYPTED_LOG_FILE = os.path.join(ENCRYPTED_LOG_DIR, "logs.aes")

def append_encrypted_log(hashed_sha256: str, score: int, breached: bool, suggestions: list):
    print("\n🔐 Secure logging: store an encrypted copy of this check.")
    key_input = getpass.getpass("Enter encryption passphrase for logs (will not be stored): ")
    key = derive_key_from_passphrase(key_input)
    entry = {
        "timestamp": datetime.now().isoformat(sep=" "),
        "hashed_sha256": hashed_sha256,
        "score": score,
        "breached": bool(breached),
        "suggestion_count": len(suggestions),
        "suggestions": suggestions
    }
    text = "\n".join([f"{k}: {v}" for k, v in entry.items()]) + "\n" + ("-"*40) + "\n"
    try:
        cipher_text = encrypt_text_aes_eax(text, key)
    except Exception as e:
        print("Encryption failed:", e)
        return
    with open(ENCRYPTED_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(cipher_text + "\n")
    print("✔ Encrypted log appended to", ENCRYPTED_LOG_FILE)

def view_encrypted_logs_interactive():
    if not os.path.exists(ENCRYPTED_LOG_FILE):
        print("No encrypted logs found.")
        return
    key_input = getpass.getpass("Enter encryption passphrase to view logs: ")
    key = derive_key_from_passphrase(key_input)
    with open(ENCRYPTED_LOG_FILE, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]
    print("\n=== Decrypted Log Records ===\n")
    for enc in lines:
        try:
            text = decrypt_text_aes_eax(enc, key)
            print(text)
        except Exception:
            print("❗ Failed to decrypt one or more entries (wrong passphrase or corrupted file).")
            return

# CLI arg for viewing logs
if len(sys.argv) > 1 and sys.argv[1] == "--view-logs":
    try:
        view_encrypted_logs_interactive()
    except Exception as e:
        print("Error while viewing encrypted logs:", e)
    sys.exit(0)

# -----------------------
# EXPORT REPORT (TXT)
# -----------------------
def export_password_report(pwd_hash_sha1: str, pwd_hash_sha256: str, score: int, breached_offline: bool, hibp_count: int, checks: dict, repeated, seq, num_seq, found_word, age_days):
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    filename = f"report_{timestamp}.txt"
    path = os.path.join(LOG_DIR, filename)
    with open(path, "w", encoding="utf-8") as file:
        file.write("======= PASSWORD SECURITY REPORT =======\n")
        file.write(f"Scan Time: {datetime.now().isoformat(sep=' ')}\n\n")
        file.write(f"SHA1 (for HIBP): {pwd_hash_sha1}\n")
        file.write(f"SHA256 (local log): {pwd_hash_sha256}\n")
        file.write(f"Final Score: {score}/10\n")
        file.write(f"Breached - offline DB: {breached_offline}\n")
        file.write(f"HIBP count (online): {hibp_count}\n\n")

        file.write("---- BASIC CHECKS ----\n")
        file.write(f"Length >= 8:       {checks['length']}\n")
        file.write(f"Has lowercase:     {checks['lowercase']}\n")
        file.write(f"Has uppercase:     {checks['uppercase']}\n")
        file.write(f"Has digits:        {checks['digits']}\n")
        file.write(f"Has special chars: {checks['special']}\n\n")

        file.write("---- PATTERNS ----\n")
        file.write(f"Repeated characters: {bool(repeated)}\n")
        file.write(f"Numeric sequence:     {num_seq}\n")
        file.write(f"Alphabet/keyboard sequence: {seq}\n")
        file.write(f"Dictionary word found: {found_word}\n\n")

        file.write("---- PASSWORD AGE ----\n")
        file.write(f"Last used (days): {age_days}\n\n")

        file.write("---- NOTES ----\n")
        file.write("This report contains only hashed password values (no plaintext stored).\n")
    print(f"\n📁 Report exported: {path}")

# -----------------------
# HIBP check (k-anonymity)
# -----------------------
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{}"
REQUEST_TIMEOUT = 10  # seconds

def check_hibp_count(password: str):
    if requests is None:
        return "unavailable", 0
    try:
        sha1 = hash_password_sha1(password)
        prefix = sha1[:5]
        suffix = sha1[5:]
        headers = {"User-Agent": "PasswordSecurityAnalyzer/1.0"}
        resp = requests.get(HIBP_RANGE_URL.format(prefix), headers=headers, timeout=REQUEST_TIMEOUT)
        if resp.status_code == 200:
            for line in resp.text.splitlines():
                if ":" not in line:
                    continue
                suf, cnt = line.split(":", 1)
                if suf.strip().upper() == suffix:
                    try:
                        return "found", int(cnt.strip())
                    except:
                        return "found", 1
            return "not_found", 0
        elif resp.status_code == 429:
            return "unavailable", 0
        else:
            return "unavailable", 0
    except Exception:
        return "unavailable", 0

# -----------------------
# Offline breach loading
# -----------------------
def load_breached_passwords_file(path="breach_data/breached_passwords.txt"):
    if not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return {line.strip().lower() for line in f if line.strip()}

# -----------------------
# Basic checks & pattern detectors
# -----------------------
def basic_checks(pwd: str) -> dict:
    return {
        "length": len(pwd) >= 8,
        "lowercase": any(c.islower() for c in pwd),
        "uppercase": any(c.isupper() for c in pwd),
        "digits": any(c.isdigit() for c in pwd),
        "special": any(c in string.punctuation for c in pwd),
    }

def detect_repeated_chars(pwd: str):
    return any(pwd[i] == pwd[i+1] for i in range(len(pwd)-1))

def detect_sequence(pwd: str):
    sequences = ["123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
    low = pwd.lower()
    for seq in sequences:
        for i in range(len(seq)-2):
            pat = seq[i:i+3]
            if pat in low:
                return pat
    return None

def detect_numeric_sequence(pwd: str):
    digits = "0123456789"
    for i in range(len(digits)-2):
        pat = digits[i:i+3]
        if pat in pwd:
            return pat
    return None

# -----------------------
# Dictionary checks
# -----------------------
def load_dictionary(path="dictionary_data/common_words.txt"):
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        return [w.strip().lower() for w in f if w.strip()]

def contains_dictionary_word(pwd: str, dictionary: list):
    low = pwd.lower()
    for w in dictionary:
        if w in low:
            return w
    return None

# -----------------------
# Password age
# -----------------------
def load_password_age_data(path="password_age/passwords_last_used.txt"):
    if not os.path.exists(path):
        return {}
    entries = {}
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if ":" in line:
                k, date_str = line.strip().split(":", 1)
                entries[k.lower()] = date_str
    return entries

def days_since_last_change(pwd: str, age_records: dict):
    key = pwd.lower()
    if key not in age_records:
        return None
    try:
        last = datetime.strptime(age_records[key], "%Y-%m-%d")
        return (datetime.now() - last).days
    except Exception:
        return None

# -----------------------
# Entropy & scoring
# -----------------------
def calculate_entropy(pwd: str) -> float:
    pool = 0
    if any(c.islower() for c in pwd): pool += 26
    if any(c.isupper() for c in pwd): pool += 26
    if any(c.isdigit() for c in pwd): pool += 10
    if any(c in string.punctuation for c in pwd): pool += len(string.punctuation)
    if pool == 0:
        return 0.0
    return round(len(pwd) * math.log2(pool), 2)

def calculate_score(results, repeated, seq, num_seq, word_found, breached):
    if breached:
        return 0
    s = 0
    if results["length"]: s += 1
    if results["lowercase"]: s += 1
    if results["uppercase"]: s += 1
    if results["digits"]: s += 1
    if results["special"]: s += 1
    if not repeated: s += 1
    if not seq: s += 1
    if not num_seq: s += 1
    if not word_found: s += 1
    if not breached: s += 1
    return s

# -----------------------
# Suggestion generators
# -----------------------
def generate_masked_suggestion(password: str, num_variations=3):
    suggestions = []
    leet = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"}
    for _ in range(num_variations):
        masked = ""
        for char in password:
            if char.lower() in leet:
                masked += leet[char.lower()]
            else:
                masked += char
        masked = masked.capitalize()
        masked += random.choice("!@#$%^&*")
        masked += str(random.randint(10, 9999))
        suggestions.append(masked)
    return suggestions

def generate_human_friendly_suggestion(num_variations=3):
    WORDS = ["blue", "dragon", "quantum", "shadow", "galaxy", "forest", "ocean", "matrix", "phoenix"]
    suggestions = []
    for _ in range(num_variations):
        w1 = random.choice(WORDS)
        w2 = random.choice(WORDS)
        num = random.randint(10, 999)
        symbol = random.choice("!@#$%^&*")
        suggestions.append(f"{w1}-{w2}{symbol}{num}")
    return suggestions

def generate_suggestions(password, checks, repeated, seq, num_seq, found_word, breached, age_days):
    suggestions = []
    if breached:
        suggestions.append(f"{RED}🚨 Change password IMMEDIATELY — found in breached list{RESET}")
    if not checks["length"]:
        suggestions.append(f"{YELLOW}📏 Use 12+ characters{RESET}")
    if not checks["uppercase"]:
        suggestions.append(f"{YELLOW}🔠 Add uppercase letters{RESET}")
    if not checks["lowercase"]:
        suggestions.append(f"{YELLOW}🔡 Add lowercase letters{RESET}")
    if not checks["digits"]:
        suggestions.append(f"{YELLOW}🔢 Add numbers{RESET}")
    if not checks["special"]:
        suggestions.append(f"{YELLOW}🔑 Add special characters (!@#$% etc){RESET}")
    if repeated:
        suggestions.append(f"{YELLOW}❗ Avoid repeated characters{RESET}")
    if seq:
        suggestions.append(f"{YELLOW}❗ Avoid predictable sequence: '{seq}'{RESET}")
    if num_seq:
        suggestions.append(f"{YELLOW}❗ Avoid numeric sequence: '{num_seq}'{RESET}")
    if found_word:
        suggestions.append(f"{YELLOW}❗ Avoid dictionary word: '{found_word}'{RESET}")
    if age_days and age_days > 180:
        suggestions.append(f"{YELLOW}⏳ Password is old — consider changing it{RESET}")
    if not suggestions:
        suggestions.append(f"{GREEN}✔ Good password — no major weaknesses found!{RESET}")
    return suggestions

# -----------------------
# MAIN
# -----------------------
def main():
    print(f"{YELLOW}=== Password Analyzer ==={RESET}")
    print("Choose input mode:")
    print("1 — Show password while typing")
    print("2 — Hide password while typing")

    choice = input("> ").strip()

    if choice == "1":
        password = input("\nEnter password: ")
    elif choice == "2":
        password = getpass.getpass("\nEnter password: ")
    else:
        print("\nInvalid choice — using visible mode by default.")
        password = input("\nEnter password: ")

    print("\n")
    loading_animation("Analyzing password")
    print("\n")

    # Basic checks
    checks = basic_checks(password)
    repeated = detect_repeated_chars(password)
    num_seq = detect_numeric_sequence(password)
    seq = detect_sequence(password)
    dictionary = load_dictionary()
    found_word = contains_dictionary_word(password, dictionary)

    # offline DB lookup (fast set-based)
    breached_set = load_breached_passwords_file()
    offline_breached = (password.lower() in breached_set)

    # online HIBP check (k-anonymity)
    hibp_status, hibp_count = check_hibp_count(password)
    if hibp_status == "found":
        print(f"{RED}🌍 Online Breach Check: FOUND — seen {hibp_count} times in HIBP{RESET}")
        online_breached = True
    elif hibp_status == "not_found":
        print(f"{GREEN}🌍 Online Breach Check: Not found in HIBP{RESET}")
        online_breached = False
    else:
        print(f"{YELLOW}🌍 Online Breach Check: unavailable — using offline DB fallback{RESET}")
        online_breached = False

    breached = online_breached or offline_breached

    if offline_breached and not online_breached:
        print(f"{YELLOW}🔒 Offline Breach Check: password found in local breach DB{RESET}")
    elif not offline_breached and online_breached:
        print(f"{RED}🔒 Offline Breach Check: not found in local DB, but HIBP shows exposure{RESET}")
    else:
        if not breached:
            print(f"{GREEN}🔒 Offline Breach Check: not found in local DB{RESET}")

    # Age & entropy
    age_records = load_password_age_data()
    age_days = days_since_last_change(password, age_records)
    entropy = calculate_entropy(password)

    # Score
    score = calculate_score(checks, repeated, seq, num_seq, found_word, breached)

    # Output
    print("\nBasic Strength Checks:")
    print(f"Length >= 8:       {GREEN if checks['length'] else RED}{checks['length']}{RESET}")
    print(f"Has lowercase:     {GREEN if checks['lowercase'] else RED}{checks['lowercase']}{RESET}")
    print(f"Has uppercase:     {GREEN if checks['uppercase'] else RED}{checks['uppercase']}{RESET}")
    print(f"Has digits:        {GREEN if checks['digits'] else RED}{checks['digits']}{RESET}")
    print(f"Has special chars: {GREEN if checks['special'] else RED}{checks['special']}{RESET}")

    print("\nPattern Analysis:")
    print(f"{GREEN}✔ No repeated characters detected{RESET}" if not repeated else f"{RED}⚠️ Warning: Contains repeated characters{RESET}")
    print(f"{GREEN}✔ No numeric sequences detected{RESET}" if not num_seq else f"{RED}⚠️ Numeric sequence found: '{num_seq}'{RESET}")
    print(f"{GREEN}✔ No keyboard or alphabet sequences detected{RESET}" if not seq else f"{RED}⚠️ Predictable sequence found: '{seq}'{RESET}")

    print("\nDictionary & Word Detection:")
    print(f"{GREEN}✔ No dictionary words detected{RESET}" if not found_word else f"{RED}⚠️ Contains common word: '{found_word}'{RESET}")

    print("\nPassword Age Check:")
    if age_days is None:
        print(f"{YELLOW}ℹ️ No age record found — password age unknown{RESET}")
    else:
        print(f"⏳ Password has been used for {age_days} days")
        if age_days > 365:
            print(f"{RED}⚠️ WARNING: Password is over 1 year old!{RESET}")
        elif age_days > 180:
            print(f"{YELLOW}⚠️ Consider changing password — more than 6 months old{RESET}")
        elif age_days > 90:
            print(f"{YELLOW}⚠️ Good practice is to rotate at 90 days{RESET}")
        else:
            print(f"{GREEN}✔ Password age is acceptable{RESET}")

    print("\nEntropy Evaluation:")
    print(f"🔐 Entropy: {entropy} bits")
    if entropy < 28:
        print(f"{RED}⚠️ Very Low Entropy — easily guessable{RESET}")
    elif entropy < 36:
        print(f"{YELLOW}⚠️ Low Entropy — weak{RESET}")
    elif entropy < 60:
        print(f"{YELLOW}🟡 Moderate Entropy{RESET}")
    else:
        print(f"{GREEN}🟢 High Entropy{RESET}")

    print(f"\nFINAL SCORE: {score}/10")

    # =========================================
    #  COMBINED PASSWORD SUGGESTIONS SECTION
    # =========================================
    if score < 6 or breached:
        print("\n💡 Password Suggestions:")
        all_variants = []
        all_variants += generate_masked_suggestion(password)
        all_variants += generate_human_friendly_suggestion()
        for s in all_variants:
            print("   -", s)

    # ACTIONABLE SUGGESTIONS
    print("\nSuggestions:")
    action_suggestions = generate_suggestions(password, checks, repeated, seq, num_seq, found_word, breached, age_days)
    for s in action_suggestions:
        print("-", s)

    print(f"\nMasked Password View: {generate_masked_suggestion(password)}")

    # Logging & export
    hashed_sha1 = hash_password_sha1(password)
    hashed_sha256 = hash_password_sha256(password)
    # append encrypted log entry (asks for passphrase)
    try:
        append_encrypted_log(hashed_sha256, score, breached, action_suggestions)
    except Exception as e:
        print("Warning: encrypted logging failed:", e)

    # export readable report
    try:
        export_password_report(hashed_sha1, hashed_sha256, score, offline_breached, hibp_count, checks, repeated, seq, num_seq, found_word, age_days)
    except Exception as e:
        print("Warning: exporting report failed:", e)


# Run
if __name__ == "__main__":
    main()
