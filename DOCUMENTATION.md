# Project Documentation — Password Strength Checker

This document explains how the **Password Strength Checker** works internally, why each security rule exists, and how the Python modules fit together. It is written for beginners in Python and Cyber Security.

---

## 1. Architecture Overview

The project separates **logic** from **user interface** (a best practice called *Separation of Concerns*):

1. **`checker.py` (Core Security Engine)**  
   Performs all password checks, entropy math, wordlist lookup, classification, and suggestion generation. It has no UI code, so it can be reused by both `gui.py` and `cli.py` and tested easily by `test_checker.py`.
2. **`gui.py` (Desktop Interface)**  
   Uses Python's built-in `tkinter` library to render a dark-themed security dashboard with a **Show/Hide** visibility toggle, live colored progress bar, checklist, and suggestions.
3. **`cli.py` (Terminal Interface)**  
   Uses Python's `getpass` module to accept hidden password input in a terminal if a GUI is unavailable or `--cli` is used.
4. **`main.py` (Application Launcher)**  
   Starts the GUI by default (`python main.py`), or launches the CLI if `--cli` is passed or Tkinter cannot start.
5. **`common_passwords.txt` (Local Wordlist)**  
   Stores common passwords locally so the tool works 100% offline without sending passwords to any external server.

---

## 2. Step-by-Step Code Walkthrough

### Step 1: Loading the Common Password List (`load_common_passwords`)
- Reads `common_passwords.txt` line by line, strips extra spaces/newlines, converts each entry to lowercase, and stores them in a Python `set`.
- **Why a `set`?** Searching a `set` takes $O(1)$ average time (instant lookup), much faster than scanning a `list`.
- **Error Handling:** If the file is missing or unreadable (`OSError`), the function returns an empty set plus a warning message instead of crashing the program.

### Step 2: Checking Character Types (`check_character_types`)
Uses Python's built-in `any()` function with character methods:
- `char.isupper()` checks for `A-Z`
- `char.islower()` checks for `a-z`
- `char.isdigit()` checks for `0-9`
- `not char.isalnum()` detects symbols/special characters (anything that is neither a letter nor a digit)

### Step 3: Calculating Password Entropy (`calculate_pool_size` & `calculate_entropy`)
Password entropy estimates how unpredictable a password is in **bits** against a brute-force search:

$$\text{Entropy} = L \times \log_2(R)$$

Where:
- $L$ = Password length (`len(password)`)
- $R$ = Character pool size:
  - Lowercase letters (`a-z`): **+26**
  - Uppercase letters (`A-Z`): **+26**
  - Numbers (`0-9`): **+10**
  - Special characters: **+32**

For example, a 14-character password using all 4 character types has $R = 26 + 26 + 10 + 32 = 94$, giving:
$$14 \times \log_2(94) \approx 91.76\text{ bits}$$

### Step 4: Classifying Password Strength (`classify_password`)
| Rating | Condition | Security Meaning |
| :--- | :--- | :--- |
| **Weak** | Empty, in `common_passwords.txt`, length `< 8`, or entropy `< 40` bits | Vulnerable to dictionary or fast brute-force attacks. |
| **Moderate** | Length `>= 8` and entropy `40`–`59.99` bits, or fewer than 3 character types | Acceptable for low-risk use, but needs more length or variety. |
| **Strong** | Entropy `60`–`79.99` bits (with `3+` character types), or length `< 12` | Good protection against casual guessing attacks. |
| **Exceptional** | Length `>= 12`, `3+` character types, and entropy `>= 80` bits | High resistance against brute-force attacks. |

### Step 5: Generating Suggestions (`generate_suggestions`)
Checks which rules failed (common password, length `< 8` or `< 12`, missing uppercase, lowercase, digits, or special characters) and creates a clear bulleted list of next steps.

### Step 6: Password Visibility Toggle (`gui.py`)
In `gui.py`, the password input box uses `show="•"` so characters are hidden on screen by default. Clicking the **Show / Hide** button calls `_toggle_visibility()`, which switches `show=""` (plain text) and `show="•"` (masked).

---

## 3. Security & Privacy Controls

1. **No Storage**: Passwords are never saved to `.txt`, `.csv`, `.json`, or any database.
2. **No Network Calls**: Everything runs offline on the local computer.
3. **No Password Logging**: `evaluate_password()` returns only metrics (`length`, `entropy`, `classification`, `suggestions`, booleans)—the password string itself is never included in the output dictionary or printed anywhere.
4. **Input Validation**: Passing a non-string value to `evaluate_password()` raises a `TypeError`.

---

## 4. Sample Test Cases (Verified Behavior Rules)

> Note: Never test with your real personal passwords. Below are synthetic test categories used in `test_checker.py`.

| Test Case ID | Input Category | Expected Min Length (8+) | Expected Common Match | Expected Classification |
| :--- | :--- | :--- | :--- | :--- |
| `TC-01` | Empty input (`""`) | No | No | **Weak** |
| `TC-02` | Common breached word (case-insensitive) | Yes | **Yes** | **Weak** |
| `TC-03` | Short alphanumeric (5 chars) | No | No | **Weak** |
| `TC-04` | 10 chars, upper + lower + digits (no symbol) | Yes | No | **Moderate** |
| `TC-05` | 10 chars, all 4 character types (`~65.5` bits) | Yes | No | **Strong** |
| `TC-06` | 14 chars, all 4 character types (`~91.8` bits) | Yes | No | **Exceptional** |
| `TC-07` | Non-string input (e.g., integer) | N/A | N/A | Raises `TypeError` |
| `TC-08` | Missing wordlist file path | N/A | Skipped | Returns warning string |
