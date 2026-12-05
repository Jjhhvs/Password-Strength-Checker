"""Command-line interface for the Password Strength Checker."""

import getpass
import sys

from password_checker.checker import analyze_password, load_common_passwords


def format_status(passed):
    """Return a clear ASCII tag for terminal output."""
    return "[PASS]" if passed else "[MISS]"


def print_report(report):
    """Display the password strength report without printing any password."""
    print("\n" + "=" * 50)
    print("           PASSWORD STRENGTH REPORT")
    print("=" * 50)
    print(f"Length               : {report['length']} characters")
    print(f"Lowercase (a-z)      : {format_status(report['has_lowercase'])}")
    print(f"Uppercase (A-Z)      : {format_status(report['has_uppercase'])}")
    print(f"Numbers (0-9)        : {format_status(report['has_digit'])}")
    print(f"Special chars (!@#)  : {format_status(report['has_special'])}")
    print(f"Character Pool Size  : {report['pool_size']}")
    print(f"Estimated Entropy    : {report['entropy']} bits")
    print(
        f"Common Password List : {'YES (Found!)' if report['is_common'] else 'No (Safe)'}"
    )
    print("-" * 50)
    print(f"Overall Strength     : {report['rating'].upper()}")
    print("-" * 50)
    print("Suggestions to Improve:")
    for index, tip in enumerate(report["suggestions"], start=1):
        print(f"  {index}. {tip}")
    print("=" * 50 + "\n")


def run_sample_demo(common_passwords):
    """Run built-in sample password checks without printing any actual passwords."""
    samples = [
        ("Sample 1 (Common dictionary word)", "password"),
        ("Sample 2 (Short lowercase only)", "hello"),
        ("Sample 3 (Medium mixed letters + numbers)", "Summer2026"),
        ("Sample 4 (11-char mixed with symbol)", "Summer2026!"),
        ("Sample 5 (Long mixed passphrase-style)", "Cyber#2026!Guard"),
    ]

    print("\nRunning sample password checks (passwords are hidden for security):")
    for label, sample_value in samples:
        report = analyze_password(sample_value, common_passwords)
        print(f"\n--- {label} ---")
        print_report(report)


def main():
    """Run the interactive Password Strength Checker."""
    common_passwords = load_common_passwords()

    if len(sys.argv) > 1 and sys.argv[1] == "--demo":
        run_sample_demo(common_passwords)
        return

    print("==================================================")
    print("          CYBER SECURITY: PASSWORD CHECKER        ")
    print("==================================================")
    print("Privacy notice: Your input is hidden and never")
    print("stored, logged, or printed to the screen.")
    print(f"Loaded {len(common_passwords)} common passwords for dictionary checks.\n")

    while True:
        try:
            password = getpass.getpass("Enter a password to check (hidden): ")
        except (KeyboardInterrupt, EOFError):
            print("\nExiting Password Strength Checker. Stay safe!")
            break

        report = analyze_password(password, common_passwords)
        # Clear the local variable immediately after analysis
        password = ""
        print_report(report)

        try:
            choice = input("Check another password? (y/n): ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting Password Strength Checker. Stay safe!")
            break

        if choice not in ("y", "yes"):
            print("Goodbye! Remember to use unique passwords for every account.")
            break


if __name__ == "__main__":
    main()
