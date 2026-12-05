"""
checker.py - Core password analysis module for Password Strength Checker.

Security & Privacy Design:
- Analyzes passwords strictly in local memory.
- Never stores, transmits, logs, or prints the actual password.
- Includes explicit error handling for invalid inputs and missing wordlists.
"""

import math
import os


DEFAULT_WORDLIST_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "common_passwords.txt",
)

MIN_PASSWORD_LENGTH = 8
RECOMMENDED_LENGTH = 12


def load_common_passwords(filepath=DEFAULT_WORDLIST_PATH):
    """
    Load common passwords from a local text file into a lowercase set.

    Returns:
        tuple: (common_set, warning_message)
               warning_message is None if the file loaded cleanly.
    """
    common_set = set()

    if not filepath or not os.path.exists(filepath):
        return common_set, (
            "Warning: common_passwords.txt was not found. "
            "Common-password checking is currently skipped."
        )

    try:
        with open(filepath, "r", encoding="utf-8") as file:
            for line in file:
                cleaned = line.strip().lower()
                if cleaned:
                    common_set.add(cleaned)
    except OSError as error:
        return common_set, f"Warning: Could not read wordlist ({error})."

    return common_set, None


def check_character_types(password):
    """Check which character categories are present in the password."""
    has_upper = any(char.isupper() for char in password)
    has_lower = any(char.islower() for char in password)
    has_digit = any(char.isdigit() for char in password)
    has_special = any(not char.isalnum() for char in password)

    variety_count = sum([has_upper, has_lower, has_digit, has_special])

    return {
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_special": has_special,
        "variety_count": variety_count,
    }


def calculate_pool_size(char_types):
    """Estimate the character pool size (R) based on character types used."""
    pool_size = 0
    if char_types["has_lower"]:
        pool_size += 26  # a-z
    if char_types["has_upper"]:
        pool_size += 26  # A-Z
    if char_types["has_digit"]:
        pool_size += 10  # 0-9
    if char_types["has_special"]:
        pool_size += 32  # Standard punctuation/symbols
    return pool_size


def calculate_entropy(length, pool_size):
    """
    Calculate estimated password entropy in bits:
        Entropy = Length * log2(Pool Size)
    """
    if length <= 0 or pool_size <= 0:
        return 0.0

    entropy = length * math.log2(pool_size)
    return round(entropy, 2)


def classify_password(length, entropy, variety_count, is_common):
    """
    Classify password strength into:
    Weak, Moderate, Strong, or Exceptional.
    """
    if length == 0 or is_common:
        return "Weak"

    if length < MIN_PASSWORD_LENGTH or entropy < 40:
        return "Weak"

    if entropy < 60 or variety_count < 3:
        return "Moderate"

    if entropy < 80 or length < RECOMMENDED_LENGTH:
        return "Strong"

    return "Exceptional"


def generate_suggestions(length, char_types, is_common):
    """Build helpful, actionable tips to improve password strength."""
    suggestions = []

    if length == 0:
        return ["Enter a password to evaluate its strength."]

    if is_common:
        suggestions.append(
            "Avoid common or leaked passwords; attackers test these first."
        )

    if length < MIN_PASSWORD_LENGTH:
        suggestions.append(
            f"Use at least {MIN_PASSWORD_LENGTH} characters "
            f"({RECOMMENDED_LENGTH}+ characters is recommended)."
        )
    elif length < RECOMMENDED_LENGTH:
        suggestions.append(
            f"Increase length to {RECOMMENDED_LENGTH}+ characters for stronger protection."
        )

    if not char_types["has_upper"]:
        suggestions.append("Add uppercase letters (A-Z).")

    if not char_types["has_lower"]:
        suggestions.append("Add lowercase letters (a-z).")

    if not char_types["has_digit"]:
        suggestions.append("Add numbers (0-9).")

    if not char_types["has_special"]:
        suggestions.append("Add special characters (e.g., !, @, #, $, %).")

    if not suggestions:
        suggestions.append(
            "Excellent! Keep this password unique for each account and store it safely in a password manager."
        )

    return suggestions


def evaluate_password(password, common_passwords=None):
    """
    Evaluate password strength without storing or returning the password.

    Args:
        password (str): The password string to analyze.
        common_passwords (set, optional): Preloaded set of common passwords.

    Returns:
        dict: Analysis results (metrics, classification, suggestions, warning).
    """
    if not isinstance(password, str):
        raise TypeError("Password must be provided as a text string.")

    warning = None
    if common_passwords is None:
        common_passwords, warning = load_common_passwords()

    length = len(password)
    has_min_length = length >= MIN_PASSWORD_LENGTH
    char_types = check_character_types(password)
    pool_size = calculate_pool_size(char_types)
    entropy = calculate_entropy(length, pool_size)
    is_common = password.strip().lower() in common_passwords if length > 0 else False

    classification = classify_password(
        length=length,
        entropy=entropy,
        variety_count=char_types["variety_count"],
        is_common=is_common,
    )
    suggestions = generate_suggestions(length, char_types, is_common)

    return {
        "length": length,
        "has_min_length": has_min_length,
        "has_upper": char_types["has_upper"],
        "has_lower": char_types["has_lower"],
        "has_digit": char_types["has_digit"],
        "has_special": char_types["has_special"],
        "variety_count": char_types["variety_count"],
        "pool_size": pool_size,
        "entropy": entropy,
        "is_common": is_common,
        "classification": classification,
        "suggestions": suggestions,
        "warning": warning,
    }
