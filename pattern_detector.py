import string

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
