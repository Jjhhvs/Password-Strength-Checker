"""Core logic for checking password strength and calculating entropy.

Security Note:
    None of the functions in this module print, log, or save the actual
    password. Only analysis results (length, character flags, entropy,
    rating, and suggestions) are returned.
"""

import math
import os
import string


# Build the default path to data/common_passwords.txt reliably
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_COMMON_PASSWORDS_PATH = os.path.join(BASE_DIR, "data", "common_passwords.txt")

# Character pool sizes used in entropy estimation
LOWERCASE_POOL_SIZE = 26
UPPERCASE_POOL_SIZE = 26
DIGIT_POOL_SIZE = 10
SPECIAL_POOL_SIZE = len(string.punctuation)  # 32 common ASCII symbols


def load_common_passwords(file_path=DEFAULT_COMMON_PASSWORDS_PATH):
    """Load common passwords from a local text file into a lowercase set.

    A Python 'set' makes lookups very fast and ignores duplicate entries.
    """
    common_passwords = set()

    if not os.path.exists(file_path):
        return common_passwords

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            entry = line.strip()
            # Skip blank lines and comment lines starting with '#'
            if not entry or entry.startswith("#"):
                continue
            common_passwords.add(entry.lower())

    return common_passwords


def check_character_types(password):
    """Check which character categories appear in the password."""
    has_lowercase = any(char.islower() for char in password)
    has_uppercase = any(char.isupper() for char in password)
    has_digit = any(char.isdigit() for char in password)
    has_special = any(char in string.punctuation for char in password)

    return {
        "has_lowercase": has_lowercase,
        "has_uppercase": has_uppercase,
        "has_digit": has_digit,
        "has_special": has_special,
    }


def calculate_pool_size(password, char_types=None):
    """Estimate the total character pool size (R) based on character types used."""
    if not password:
        return 0

    if char_types is None:
        char_types = check_character_types(password)

    pool_size = 0
    if char_types["has_lowercase"]:
        pool_size += LOWERCASE_POOL_SIZE
    if char_types["has_uppercase"]:
        pool_size += UPPERCASE_POOL_SIZE
    if char_types["has_digit"]:
        pool_size += DIGIT_POOL_SIZE
    if char_types["has_special"]:
        pool_size += SPECIAL_POOL_SIZE

    if any(char.isspace() for char in password):
        pool_size += 1

    # Fallback if the password uses other Unicode characters not counted above
    if pool_size == 0:
        pool_size = SPECIAL_POOL_SIZE

    return pool_size


def calculate_entropy(password, char_types=None):
    """Calculate password entropy in bits using: Entropy = Length * log2(Pool Size)."""
    length = len(password)
    if length == 0:
        return 0.0

    pool_size = calculate_pool_size(password, char_types)
    if pool_size <= 0:
        return 0.0

    entropy = length * math.log2(pool_size)
    return round(entropy, 2)


def is_common_password(password, common_passwords):
    """Check if the password (case-insensitive) is in the common password set."""
    if not password:
        return False
    return password.lower() in common_passwords


def has_low_character_variety(password):
    """Detect obvious repetition such as 'aaaaaaaa' or 'abababab'."""
    if len(password) < 4:
        return False
    unique_count = len(set(password))
    return unique_count == 1 or unique_count <= max(2, len(password) // 4)


def classify_password(entropy, length, is_common, char_types, low_variety=False):
    """Classify password strength as Weak, Moderate, Strong, or Exceptional."""
    if length == 0 or is_common or low_variety:
        return "Weak"

    if length < 8 or entropy < 36:
        return "Weak"

    if entropy < 60:
        return "Moderate"

    types_count = sum(
        1
        for key in ("has_lowercase", "has_uppercase", "has_digit", "has_special")
        if char_types[key]
    )

    if entropy >= 80 and length >= 12 and types_count >= 3:
        return "Exceptional"

    return "Strong"


def generate_suggestions(length, char_types, is_common, entropy, low_variety=False):
    """Create beginner-friendly tips to improve password strength."""
    suggestions = []

    if length == 0:
        suggestions.append("Enter a non-empty password to evaluate.")
        return suggestions

    if is_common:
        suggestions.append(
            "This password appears in a common password list. Choose something unique."
        )

    if low_variety:
        suggestions.append(
            "Avoid repeating the same characters; use a more unpredictable mix."
        )

    if length < 12:
        suggestions.append(
            "Increase the length to at least 12 characters (longer is much harder to crack)."
        )

    if not char_types["has_uppercase"]:
        suggestions.append("Add uppercase letters (A-Z).")

    if not char_types["has_lowercase"]:
        suggestions.append("Add lowercase letters (a-z).")

    if not char_types["has_digit"]:
        suggestions.append("Add numbers (0-9).")

    if not char_types["has_special"]:
        suggestions.append("Add special characters (such as !, @, #, $, %).")

    if not suggestions and entropy < 80:
        suggestions.append(
            "Consider making the password slightly longer to reach Exceptional strength."
        )

    if not suggestions:
        suggestions.append(
            "Great job! Keep this password unique and never reuse it across websites."
        )

    return suggestions


def analyze_password(password, common_passwords=None):
    """Run all checks on a password and return a privacy-safe report dictionary.

    Notice that the actual password string is NOT included in the returned dictionary.
    """
    if common_passwords is None:
        common_passwords = load_common_passwords()

    length = len(password)
    char_types = check_character_types(password)
    pool_size = calculate_pool_size(password, char_types)
    entropy = calculate_entropy(password, char_types)
    is_common = is_common_password(password, common_passwords)
    low_variety = has_low_character_variety(password)
    rating = classify_password(entropy, length, is_common, char_types, low_variety)
    suggestions = generate_suggestions(
        length, char_types, is_common, entropy, low_variety
    )

    return {
        "length": length,
        "has_lowercase": char_types["has_lowercase"],
        "has_uppercase": char_types["has_uppercase"],
        "has_digit": char_types["has_digit"],
        "has_special": char_types["has_special"],
        "pool_size": pool_size,
        "entropy": entropy,
        "is_common": is_common,
        "rating": rating,
        "suggestions": suggestions,
    }
