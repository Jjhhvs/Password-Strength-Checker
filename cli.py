"""
cli.py - Terminal (command-line) interface for the Password Strength Checker.

Features:
- Uses getpass.getpass() to hide input by default.
- Supports an optional visibility toggle prompt if the user wants to verify typing locally.
- Never stores, logs, or prints the password in reports or logs.
"""

import getpass
from checker import evaluate_password, load_common_passwords


def format_status(passed):
    """Return a clean Yes/No status label."""
    return "Yes" if passed else "No"


def display_report(result):
    """Print the analysis report without ever printing the password."""
    print("\n--- Password Strength Report ---")
    print(f"Length            : {result['length']} characters")
    print(f"Min Length (8+)   : {format_status(result['has_min_length'])}")
    print(f"Uppercase (A-Z)   : {format_status(result['has_upper'])}")
    print(f"Lowercase (a-z)   : {format_status(result['has_lower'])}")
    print(f"Numbers (0-9)     : {format_status(result['has_digit'])}")
    print(f"Special Characters: {format_status(result['has_special'])}")
    print(f"Character Pool    : {result['pool_size']}")
    print(f"Estimated Entropy : {result['entropy']} bits")
    print(f"Common Password?  : {format_status(result['is_common'])}")
    print(f"Strength Rating   : {result['classification']}")

    print("\nSuggestions:")
    for index, tip in enumerate(result["suggestions"], start=1):
        print(f"  {index}. {tip}")
    print("--------------------------------\n")


def run_cli():
    """Run the interactive terminal password checker."""
    print("=========================================")
    print("      Password Strength Checker CLI      ")
    print("=========================================")
    print("Your password is hidden as you type and never stored or printed.\n")

    common_passwords, warning = load_common_passwords()
    if warning:
        print(warning + "\n")

    while True:
        try:
            password = getpass.getpass(
                "Enter a password to check (or press Enter to quit): "
            )
        except (KeyboardInterrupt, EOFError):
            print("\nExiting safely. Goodbye!")
            break
        except Exception as error:
            print(f"Input error: {error}")
            break

        if password == "":
            print("Goodbye! Stay secure.")
            break

        try:
            result = evaluate_password(password, common_passwords)
            display_report(result)
        except Exception as error:
            print(f"Error analyzing password: {error}\n")
        finally:
            password = None


if __name__ == "__main__":
    run_cli()
