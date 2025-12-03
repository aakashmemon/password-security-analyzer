# 🔐 Password Security Analyzer
Password Security Analyzer is a professional Python-based CLI tool that evaluates password strength, detects weak structures, checks against offline/online breach databases, and provides secure logging using AES encryption.

---

## 🚀 Features
- ✔ Offline breached-password detection  
- ✔ Online HaveIBeenPwned (HIBP) API exposure check  
- ✔ Dictionary word and pattern scanning  
- ✔ Sequence & repetition detection  
- ✔ Entropy-based strength evaluation  
- ✔ Masked + human-friendly password suggestions  
- ✔ AES-encrypted log storage  
- ✔ Hidden password entry mode  
- ✔ Clean color-coded terminal output  
- ✔ Exportable password report  

---

## 📂 Project Structure
password-security-analyzer/
│
├── main.py
├── decrypt_logs.py
│
├── breach_data/
│ └── breached_passwords.txt
│
├── dictionary_data/
│ └── common_words.txt
│
├── password_age/
│ └── passwords_last_used.txt
│
├── password_reports/
│ └── encrypted_report_.bin
│ └── report_.txt

---

## 🔧 Installation & Setup
Install dependencies:

pip install -r requirements.txt
Additional module required for AES encryption:

pip install pycryptodome
▶️ Usage

Run the tool:
python main.py

You will be asked:
1 — Show password while typing
2 — Hide password while typing

Enter password
Tool performs full evaluation
Displays warnings and suggestions.

🔍 Example Output
✔ No repeated characters detected
⚠️ Contains common word: 'hello'
⚠️ Numeric sequence found: '123'
🔐 Entropy: 36.1 bits
FINAL SCORE: 4/10

💡 Password Suggestions:
   - H3ll0!293
   - blue-dragon!42

🔑 Encrypted Log Storage

The tool supports secure log saving using AES-256 encryption.
Users choose their encryption passphrase — only they know it.
To decrypt the stored log:
python decrypt_logs.py
Then enter the passphrase used during encryption.

⚠️ Security Notes
Passwords are never stored in plaintext
SHA-1 hashes used only for HIBP compatibility
AES encryption ensures privacy of stored logs
Entire tool can operate fully offline
Only HIBP checking requires internet

👨‍💻 Author
Aakash Ahmed
Cyber Security Enthusiast

🏁 Project Status
✔ Functional
✔ Stable
✔ Completed

Future optional enhancements:
GUI version
Web toolkit
Hashcat-friendly auditing mode