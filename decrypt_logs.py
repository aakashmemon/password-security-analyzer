import os
import base64
import getpass
from Crypto.Cipher import AES
import hashlib

ENCRYPTED_DIR = "password_reports/encrypted_logs"
OUTPUT_DECRYPTED_PATH = "password_reports/decrypted_logs.txt" # output (you can change)

def derive_key(passphrase: str) -> bytes:
    """Derive a 32-byte AES key from passphrase using SHA-256 (same as encryptor)."""
    return hashlib.sha256(passphrase.encode("utf-8")).digest()

def decrypt_blob_b64(b64_blob: str, key: bytes) -> str:
    raw = base64.b64decode(b64_blob)
    if len(raw) < 32:
        raise ValueError("Encrypted entry too short / corrupted")
    nonce = raw[:16]
    tag = raw[16:32]
    ciphertext = raw[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode("utf-8", errors="ignore")

def main():
    if not os.path.isdir(ENCRYPTED_DIR):
        print("No encrypted_logs folder found at:", ENCRYPTED_DIR)
        return

    files = sorted([f for f in os.listdir(ENCRYPTED_DIR) if os.path.isfile(os.path.join(ENCRYPTED_DIR, f))])
    if not files:
        print("No files in encrypted_logs.")
        return

    print("Encrypted log files:")
    for i, fn in enumerate(files, 1):
        print(f"{i}) {fn}")
    choice = input("Select file number to decrypt: ").strip()
    if not choice.isdigit() or not (1 <= int(choice) <= len(files)):
        print("Invalid selection.")
        return

    filename = files[int(choice) - 1]
    path = os.path.join(ENCRYPTED_DIR, filename)

    passphrase = getpass.getpass("Enter decryption passphrase: ").strip()
    key = derive_key(passphrase)

    decrypted_entries = []
    with open(path, "r", encoding="utf-8") as f:
        lines = [ln.strip() for ln in f if ln.strip()]

    for i, b64line in enumerate(lines, 1):
        try:
            text = decrypt_blob_b64(b64line, key)
            decrypted_entries.append(text)
        except Exception as e:
            print(f"❗ Failed to decrypt entry #{i}: {e}")
            print("Possible causes: wrong passphrase, corrupted file, or mixed-format file.")
            return

    # Print to console and save to disk
    print("\n=== Decrypted Log Entries ===\n")
    out_text = "\n\n".join(decrypted_entries)
    print(out_text)

    try:
        # Save decrypted text for convenience (path shown above)
        with open(OUTPUT_DECRYPTED_PATH, "w", encoding="utf-8") as out:
            out.write(out_text)
        print(f"\n✔ Decrypted output written to: {OUTPUT_DECRYPTED_PATH}")
    except Exception as e:
        print("Could not write decrypted output file:", e)

if __name__ == "__main__":
    main()