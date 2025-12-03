import math
import string

def calculate_entropy(password):
    possible_chars = 0

    if any(c.islower() for c in password):
        possible_chars += 26
    if any(c.isupper() for c in password):
        possible_chars += 26
    if any(c.isdigit() for c in password):
        possible_chars += 10
    if any(c in string.punctuation for c in password):
        possible_chars += len(string.punctuation)

    if possible_chars == 0:
        return 0

    entropy_bits = len(password) * math.log2(possible_chars)
    return round(entropy_bits, 2)
