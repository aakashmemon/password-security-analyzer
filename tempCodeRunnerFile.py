import logging
from datetime import datetime
import getpass
import string
import os
import hashlib
from datetime import datetime
import time
import sys
import shutil

# ===== COLORS =====
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"

LOG_DIR = "password_reports"
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    filename=os.path.join(LOG_DIR, 'password_analyzer.log'),
    level=logging.INFO,
    format='%(asctime)s - %(message)s'
)

# ===== LOADING ANIMATION =====
def loading_animation(text="Analyzing"):
    for i in range(3):
        sys.stdout.write(f"\r{text}.{'.' * i}  ")
        sys.stdout.flush()
        time.sleep(0.5)
    sys.stdout.write("\r" + " " * 20 + "\r")

def hash_password_sha1(password):
    return hashlib.sha1(password.encode('utf-8')).hexdigest().upper()

def log_password_result(pwd, score, breached):
    logging.info(
        f"Password checked | breached={breached} | final_score={score}/10 | password='{pwd}'"
    )

# ===== BASIC CHECKS =====
def basic_checks(password):
    results = {}
    results["length"] = len(password) >= 8
    results["lowercase"] = any(c.islower() for c in password)
    results["uppercase"] = any(c.isupper() for c in password)
    results["digits"] = any(c.isdigit() for c in password)
    results["special"] = any(c in string.punctuation for c in password)
    return results

# ===== PATTERN CHECKS =====
def detect_repeated_chars(password):
    return any(password[i] == password[i+1] for i in range(len(password)-1))

def detect_sequence(password):
    sequences = ["123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
    password_lower = password.lower()
    for seq in sequences:
        for i in range(len(seq)-2):
            pattern = seq[i:i+3]
            if pattern in password_lower:
                return pattern
    return None

def detect_numeric_sequence(password):
    digits = "0123456789"
    for i in range(len(digits)-2):
        pattern = digits[i:i+3]
        if pattern in password:
            return pattern
    return None

# ===== DICTIONARY CHECK =====
def load_dictionary():
    dict_path = os.path.join("dictionary_data", "common_words.txt")
    if not os.path.exists(dict_path):
        return []

    with open(dict_path, "r", encoding="utf-8") as file:
        words = [w.strip().lower() for w in file.readlines()]
        return words

def contains_dictionary_word(password, dictionary):
    p = password.lower()
    for word in dictionary:
        if word in p:
            return word
    return None

# ===== BREACH CHECK =====
def load_breached_passwords(breach_dir="breach_data", filename="breached_passwords.txt"):
    breach_path = os.path.join(breach_dir, filename)
    if not os.path.exists(breach_path):
        return set()

    with open(breach_path, "r", encoding="utf-8") as f:
        breached = {line.strip().lower() for line in f if line.strip()}
    return breached

def is_breached_password(password, breached_set):
    return password.lower() in breached_set

# ===== PASSWORD AGE (STEP 8) =====
def load_password_age_data():
    age_path = os.path.join("password_age", "passwords_last_used.txt")
    if not os.path.exists(age_path):
        return {}

    entries = {}
    with open(age_path, "r", encoding="utf-8") as file:
        for line in file:
            if ":" in line:
                pwd, date_str = line.strip().split(":", 1)
                entries[pwd.lower()] = date_str
    return entries

def days_since_last_change(password, age_records):
    pwd = password.lower()
    if pwd not in age_records:
        return None

    try:
        last_change_date = datetime.strptime(age_records[pwd], "%Y-%m-%d")
        delta = datetime.now() - last_change_date
        return delta.days
    except:
        return None

# ===== SCORE CALCULATOR =====
def calculate_score(results, repeated, seq, num_seq, word_found, breached):
    score = 0

    if results["length"]: score += 1
    if results["lowercase"]: score += 1
    if results["uppercase"]: score += 1
    if results["digits"]: score += 1
    if results["special"]: score += 1

    if not repeated: score += 1
    if not seq: score += 1
    if not num_seq: score += 1
    if not word_found: score += 1
    if not breached: score += 1

    return score

# ===== MAIN APP =====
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

    # BASIC CHECKS
    checks = basic_checks(password)
    print("Basic Strength Checks:")
    print(f"Length >= 8:       {GREEN if checks['length'] else RED}{checks['length']}{RESET}")
    print(f"Has lowercase:     {GREEN if checks['lowercase'] else RED}{checks['lowercase']}{RESET}")
    print(f"Has uppercase:     {GREEN if checks['uppercase'] else RED}{checks['uppercase']}{RESET}")
    print(f"Has digits:        {GREEN if checks['digits'] else RED}{checks['digits']}{RESET}")
    print(f"Has special chars: {GREEN if checks['special'] else RED}{checks['special']}{RESET}")

    print("\nPattern Analysis:")
    repeated = detect_repeated_chars(password)
    if repeated:
        print(f"{RED}⚠️ Warning: Contains repeated characters{RESET}")
    else:
        print(f"{GREEN}✔ No repeated characters detected{RESET}")

    num_seq = detect_numeric_sequence(password)
    if num_seq:
        print(f"{RED}⚠️ Numeric sequence found: '{num_seq}'{RESET}")
    else:
        print(f"{GREEN}✔ No numeric sequences detected{RESET}")

    seq = detect_sequence(password)
    if seq:
        print(f"{RED}⚠️ Predictable sequence found: '{seq}'{RESET}")
    else:
        print(f"{GREEN}✔ No keyboard or alphabet sequences detected{RESET}")

    print("\nDictionary & Word Detection:")
    dictionary = load_dictionary()
    found_word = contains_dictionary_word(password, dictionary)
    if found_word:
        print(f"{RED}⚠️ Contains common word: '{found_word}'{RESET}")
    else:
        print(f"{GREEN}✔ No dictionary words detected{RESET}")

    print("\nBreach Check:")
    breached_set = load_breached_passwords()
    breached = is_breached_password(password, breached_set)
    if breached:
        print(f"{RED}🚨 WARNING: This password exists in known data breaches!{RESET}")
    else:
        print(f"{GREEN}✔ Not found in known breached password list{RESET}")

    print("\nPassword Age Check:")
    age_records = load_password_age_data()
    age_days = days_since_last_change(password, age_records)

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

    # FINAL SCORE
    score = calculate_score(checks, repeated, seq, num_seq, found_word, breached)
    print(f"\nFINAL SCORE: {score}/10")

    if breached:
        print(f"{RED}❗ OVERALL RATING: EXTREMELY UNSAFE (BREACHED){RESET}")
    elif score < 4:
        print(f"{RED}❗ OVERALL RATING: Weak{RESET}")
    elif 4 <= score <= 6:
        print(f"{YELLOW}⚠️ OVERALL RATING: Moderate{RESET}")
    elif 7 <= score <= 8:
        print(f"{GREEN}🔒 OVERALL RATING: Strong{RESET}")
    else:
        print(f"{GREEN}🛡️ OVERALL RATING: Very Strong{RESET}")

    hashed = hash_password_sha1(password)
    log_password_result(hashed, score, breached)

# ===== FINAL STRENGTH CLASSIFICATION =====
print("\n==============================")
print(" 🔐 FINAL PASSWORD RATING")
print("==============================")

score = 0

if len(password) >= 12:
    score += 2
elif len(password) >= 8:
    score += 1

if any(c.islower() for c in password):
    score += 1
if any(c.isupper() for c in password):
    score += 1
if any(c.isdigit() for c in password):
    score += 1
if any(c in string.punctuation for c in password):
    score += 1

if detect_dictionary_word(password, dictionary):
    score -= 2
if detect_sequence(password):
    score -= 1
if detect_numeric_sequence(password):
    score -= 1

if score <= 2:
    print("❗ Result: Very Weak Password")
elif score <= 4:
    print("⚠️ Result: Weak Password")
elif score <= 6:
    print("🟡 Result: Moderate Password")
elif score <= 8:
    print("🟢 Result: Strong Password")
else:
    print("🔥 Result: Very Strong Password")


if __name__ == "__main__":
    main()
