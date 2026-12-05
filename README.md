# Password Strength Checker (Python)

A beginner-friendly Cyber Security project built using **pure Python** (no external or complicated libraries).  
It evaluates how strong a password is by checking its length, character variety, estimated **entropy**, and whether it appears in a local list of common passwords.

---

## Features

1. **Length Check**: Checks if the password is long enough (recommends at least 12 characters).
2. **Character Variety Check**: Detects lowercase (`a-z`), uppercase (`A-Z`), numbers (`0-9`), and special characters (`!@#$...`).
3. **Password Entropy Calculation**: Estimates unpredictability in **bits** using the formula:
   $$\text{Entropy} = L \times \log_2(R)$$
   where $L$ is the password length and $R$ is the character pool size.
4. **Common Password Detection**: Checks the password (case-insensitive) against a local dictionary file (`data/common_passwords.txt`).
5. **Strength Classification**: Rates the password as **Weak**, **Moderate**, **Strong**, or **Exceptional**.
6. **Actionable Suggestions**: Gives clear advice on how to make the password stronger.
7. **Privacy First**: Uses Python's built-in `getpass` module so your password is hidden while typing, and **never stores, logs, or prints actual passwords**.

---

## Project Structure

```text
password-strength-checker/
├── data/
│   └── common_passwords.txt      # Local list of common/breached passwords
├── password_checker/
│   ├── __init__.py               # Marks this folder as a Python package
│   └── checker.py                # Core logic (entropy, checks, classification)
├── tests/
│   ├── __init__.py
│   └── test_checker.py           # Automated unit tests using unittest
├── .gitignore                    # Files Git should ignore (like __pycache__)
├── main.py                       # Command-line program you run
└── README.md                     # Project documentation
```

---

## How It Works (Simple Explanation)

### 1. Character Pool & Entropy
Suppose an attacker tries to guess your password by testing every possible combination (**brute-force attack**).
- Lowercase letters (`a-z`) = **26** possibilities
- Uppercase letters (`A-Z`) = **26** possibilities
- Digits (`0-9`) = **10** possibilities
- Special symbols (`!@#...`) = **32** possibilities

If your password uses all four types, the pool size $R = 26 + 26 + 10 + 32 = 94$.  
Each extra character multiplies the number of guesses needed. **Entropy** measures this difficulty in bits:

- **Under 36 bits** (or shorter than 8 characters, or in the common list): **Weak**
- **36 to 59.9 bits**: **Moderate**
- **60 to 79.9 bits**: **Strong**
- **80+ bits** (with length >= 12 and at least 3 character types): **Exceptional**

### 2. Why Check a Common Password List?
Attackers don't only guess randomly — they also run **dictionary attacks** using lists of leaked passwords like `123456`, `password`, or `Password123`. Even if a common password has uppercase letters and numbers, it can be cracked in less than a second, so our checker immediately marks it **Weak**.

---

## How to Run the Project

### Run Interactive Mode
Open a terminal inside the `password-strength-checker` folder and run:

```bash
python main.py
```

*(Note: When you type your password, nothing will appear on the screen. That is normal — `getpass` hides your input for security!)*

### Run Sample Demo Mode
To see sample classifications without entering anything (sample passwords stay hidden):

```bash
python main.py --demo
```

### Run Automated Unit Tests
```bash
python -m unittest discover -s tests -v
```

---

## How to Upload This Project to GitHub

1. **Create a GitHub account** at [github.com](https://github.com) if you don't already have one.
2. **Create a new repository** on GitHub (for example, `password-strength-checker`). Leave "Add a README" unchecked since you already have one.
3. **Open your terminal** inside the `password-strength-checker` folder and run:

```bash
git init
git add .
git commit -m "Initial commit: Add Python Password Strength Checker"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/password-strength-checker.git
git push -u origin main
```

Replace `YOUR-USERNAME` with your actual GitHub username.
