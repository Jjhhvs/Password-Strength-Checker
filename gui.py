"""
gui.py - Clean, attractive Tkinter GUI for the Password Strength Checker.

Features:
- Masked password input with a Show/Hide visibility toggle button
- Real-time password strength meter and classification badge
- Security checklist (length, character variety, common-password check)
- Entropy (bits) and character pool size display
- Actionable security suggestions
- Zero storage, zero logging, and local-only evaluation
"""

import tkinter as tk
from tkinter import messagebox
import webbrowser
from checker import evaluate_password, load_common_passwords

WEBSITE_URL = "https://jjhhvs.github.io/password-strength-checker/"
GITHUB_REPO_URL = "https://github.com/Jjhhvs/password-strength-checker"


# Color palette (Cyber Security Dark Theme)
BG_MAIN = "#0f172a"
BG_CARD = "#1e293b"
BG_INPUT = "#0b1220"
BORDER_COLOR = "#334155"
TEXT_PRIMARY = "#f8fafc"
TEXT_MUTED = "#94a3b8"
ACCENT_BLUE = "#38bdf8"

STRENGTH_STYLES = {
    "Ready": {"color": "#64748b", "percent": 0.0},
    "Weak": {"color": "#ef4444", "percent": 0.25},
    "Moderate": {"color": "#f59e0b", "percent": 0.50},
    "Strong": {"color": "#3b82f6", "percent": 0.75},
    "Exceptional": {"color": "#10b981", "percent": 1.0},
}


class PasswordCheckerGUI:
    """Graphical user interface for evaluating password strength safely."""

    def __init__(self, root):
        self.root = root
        self.root.title("Password Strength Checker | Cyber Security Tool")
        self.root.geometry("640x710")
        self.root.minsize(580, 670)
        self.root.configure(bg=BG_MAIN)

        self.password_visible = False
        self.common_passwords, self.wordlist_warning = load_common_passwords()

        self._build_ui()
        self._reset_display()

    def _build_ui(self):
        """Construct all visual components inside the main window."""
        container = tk.Frame(self.root, bg=BG_MAIN, padx=24, pady=20)
        container.pack(fill="both", expand=True)

        # Header
        tk.Label(
            container,
            text="Password Strength Checker",
            font=("Segoe UI", 20, "bold"),
            fg=TEXT_PRIMARY,
            bg=BG_MAIN,
        ).pack(anchor="w")

        tk.Label(
            container,
            text="Local, privacy-first analyzer for B.Sc. Cyber Security",
            font=("Segoe UI", 10),
            fg=TEXT_MUTED,
            bg=BG_MAIN,
        ).pack(anchor="w", pady=(2, 14))

        # Optional warning banner if common_passwords.txt failed to load
        if self.wordlist_warning:
            tk.Label(
                container,
                text=self.wordlist_warning,
                font=("Segoe UI", 9),
                fg="#fde68a",
                bg="#78350f",
                padx=10,
                pady=6,
                wraplength=560,
                justify="left",
            ).pack(fill="x", pady=(0, 12))

        # Input Card
        input_card = tk.Frame(
            container,
            bg=BG_CARD,
            padx=16,
            pady=16,
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
        )
        input_card.pack(fill="x", pady=(0, 14))

        tk.Label(
            input_card,
            text="Enter Password",
            font=("Segoe UI", 10, "bold"),
            fg=TEXT_PRIMARY,
            bg=BG_CARD,
        ).pack(anchor="w", pady=(0, 6))

        entry_row = tk.Frame(input_card, bg=BG_CARD)
        entry_row.pack(fill="x")

        self.password_var = tk.StringVar()
        self.password_entry = tk.Entry(
            entry_row,
            textvariable=self.password_var,
            show="•",
            font=("Consolas", 12),
            fg=TEXT_PRIMARY,
            bg=BG_INPUT,
            insertbackground=TEXT_PRIMARY,
            relief="flat",
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
        )
        self.password_entry.pack(side="left", fill="x", expand=True, ipady=8, padx=(0, 8))
        self.password_entry.bind("<KeyRelease>", self._on_password_change)
        self.password_entry.focus_set()

        self.toggle_btn = tk.Button(
            entry_row,
            text="Show",
            command=self._toggle_visibility,
            font=("Segoe UI", 9, "bold"),
            fg=TEXT_PRIMARY,
            bg="#334155",
            activebackground="#475569",
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
        )
        self.toggle_btn.pack(side="left", padx=(0, 8))

        clear_btn = tk.Button(
            entry_row,
            text="Clear",
            command=self._clear_input,
            font=("Segoe UI", 9, "bold"),
            fg=TEXT_PRIMARY,
            bg="#475569",
            activebackground="#64748b",
            activeforeground=TEXT_PRIMARY,
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
        )
        clear_btn.pack(side="left")

        # Strength Meter & Classification Card
        meter_card = tk.Frame(
            container,
            bg=BG_CARD,
            padx=16,
            pady=14,
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
        )
        meter_card.pack(fill="x", pady=(0, 14))

        top_meter = tk.Frame(meter_card, bg=BG_CARD)
        top_meter.pack(fill="x", pady=(0, 8))

        tk.Label(
            top_meter,
            text="Strength Rating",
            font=("Segoe UI", 10, "bold"),
            fg=TEXT_PRIMARY,
            bg=BG_CARD,
        ).pack(side="left")

        self.rating_badge = tk.Label(
            top_meter,
            text="Ready",
            font=("Segoe UI", 10, "bold"),
            fg=TEXT_PRIMARY,
            bg="#64748b",
            padx=10,
            pady=2,
        )
        self.rating_badge.pack(side="right")

        # Custom Canvas Progress Bar (consistent colors across Windows themes)
        self.meter_canvas = tk.Canvas(
            meter_card,
            height=12,
            bg=BG_INPUT,
            highlightthickness=0,
        )
        self.meter_canvas.pack(fill="x", pady=(0, 10))
        self.meter_canvas.bind("<Configure>", self._redraw_bar)
        self.current_strength = "Ready"

        metrics_row = tk.Frame(meter_card, bg=BG_CARD)
        metrics_row.pack(fill="x")

        self.length_label = tk.Label(
            metrics_row,
            text="Length: 0",
            font=("Segoe UI", 9),
            fg=TEXT_MUTED,
            bg=BG_CARD,
        )
        self.length_label.pack(side="left")

        self.pool_label = tk.Label(
            metrics_row,
            text="Pool Size: 0",
            font=("Segoe UI", 9),
            fg=TEXT_MUTED,
            bg=BG_CARD,
        )
        self.pool_label.pack(side="left", padx=24)

        self.entropy_label = tk.Label(
            metrics_row,
            text="Entropy: 0.0 bits",
            font=("Segoe UI", 9, "bold"),
            fg=ACCENT_BLUE,
            bg=BG_CARD,
        )
        self.entropy_label.pack(side="right")

        # Checklist Card
        check_card = tk.Frame(
            container,
            bg=BG_CARD,
            padx=16,
            pady=14,
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
        )
        check_card.pack(fill="x", pady=(0, 14))

        tk.Label(
            check_card,
            text="Security Requirements Checklist",
            font=("Segoe UI", 10, "bold"),
            fg=TEXT_PRIMARY,
            bg=BG_CARD,
        ).pack(anchor="w", pady=(0, 8))

        grid_frame = tk.Frame(check_card, bg=BG_CARD)
        grid_frame.pack(fill="x")
        grid_frame.columnconfigure(0, weight=1)
        grid_frame.columnconfigure(1, weight=1)

        self.check_labels = {}
        checklist_items = [
            ("has_min_length", "Minimum 8 characters", 0, 0),
            ("has_upper", "Uppercase letters (A-Z)", 0, 1),
            ("has_lower", "Lowercase letters (a-z)", 1, 0),
            ("has_digit", "Numbers (0-9)", 1, 1),
            ("has_special", "Special characters (!@#...)", 2, 0),
            ("not_common", "Not a common password", 2, 1),
        ]

        for key, text, row, col in checklist_items:
            lbl = tk.Label(
                grid_frame,
                text=f"• {text}",
                font=("Segoe UI", 9),
                fg=TEXT_MUTED,
                bg=BG_CARD,
                anchor="w",
            )
            lbl.grid(row=row, column=col, sticky="w", pady=3, padx=(0, 12))
            self.check_labels[key] = (lbl, text)

        # Suggestions Card
        tips_card = tk.Frame(
            container,
            bg=BG_CARD,
            padx=16,
            pady=14,
            highlightbackground=BORDER_COLOR,
            highlightthickness=1,
        )
        tips_card.pack(fill="both", expand=True, pady=(0, 10))

        tk.Label(
            tips_card,
            text="Security Suggestions",
            font=("Segoe UI", 10, "bold"),
            fg=TEXT_PRIMARY,
            bg=BG_CARD,
        ).pack(anchor="w", pady=(0, 6))

        self.suggestions_label = tk.Label(
            tips_card,
            text="• Enter a password above to receive security feedback.",
            font=("Segoe UI", 9),
            fg=TEXT_MUTED,
            bg=BG_CARD,
            justify="left",
            anchor="nw",
            wraplength=560,
        )
        self.suggestions_label.pack(fill="both", expand=True, anchor="nw")

        # Privacy Footer & Website Links
        tk.Label(
            container,
            text="Privacy Notice: Passwords are checked locally in memory and never stored, logged, or sent over any network.",
            font=("Segoe UI", 8),
            fg=TEXT_MUTED,
            bg=BG_MAIN,
        ).pack(anchor="w")

        links_row = tk.Frame(container, bg=BG_MAIN)
        links_row.pack(anchor="w", pady=(6, 0))

        website_link = tk.Label(
            links_row,
            text="Enter My Website",
            font=("Segoe UI", 9, "underline"),
            fg=ACCENT_BLUE,
            bg=BG_MAIN,
            cursor="hand2",
        )
        website_link.pack(side="left")
        website_link.bind("<Button-1>", lambda _event: self._open_link(WEBSITE_URL))

        tk.Label(
            links_row,
            text="  |  ",
            font=("Segoe UI", 9),
            fg=TEXT_MUTED,
            bg=BG_MAIN,
        ).pack(side="left")

        github_link = tk.Label(
            links_row,
            text="GitHub Repository",
            font=("Segoe UI", 9, "underline"),
            fg=ACCENT_BLUE,
            bg=BG_MAIN,
            cursor="hand2",
        )
        github_link.pack(side="left")
        github_link.bind("<Button-1>", lambda _event: self._open_link(GITHUB_REPO_URL))

    def _open_link(self, url):
        """Open a website or repository link safely in the default browser."""
        try:
            webbrowser.open_new_tab(url)
        except Exception as error:
            messagebox.showerror("Browser Error", f"Could not open link: {error}")

    def _toggle_visibility(self):
        """Toggle password masking between hidden bullets and plain text."""
        self.password_visible = not self.password_visible
        if self.password_visible:
            self.password_entry.configure(show="")
            self.toggle_btn.configure(text="Hide")
        else:
            self.password_entry.configure(show="•")
            self.toggle_btn.configure(text="Show")

    def _clear_input(self):
        """Clear the password box and reset the report."""
        self.password_var.set("")
        self._reset_display()
        self.password_entry.focus_set()

    def _on_password_change(self, _event=None):
        """Evaluate the current password safely whenever the user types."""
        password = self.password_var.get()
        if not password:
            self._reset_display()
            return

        try:
            result = evaluate_password(password, self.common_passwords)
            self._update_display(result)
        except Exception as error:
            messagebox.showerror(
                "Analysis Error",
                f"Unable to evaluate password: {error}",
            )
        finally:
            password = None

    def _reset_display(self):
        """Reset UI metrics and checklist to idle state."""
        self.current_strength = "Ready"
        self.rating_badge.configure(text="Ready", bg=STRENGTH_STYLES["Ready"]["color"])
        self.length_label.configure(text="Length: 0")
        self.pool_label.configure(text="Pool Size: 0")
        self.entropy_label.configure(text="Entropy: 0.0 bits")

        for lbl, text in self.check_labels.values():
            lbl.configure(text=f"• {text}", fg=TEXT_MUTED)

        self.suggestions_label.configure(
            text="• Enter a password above to receive security feedback.",
            fg=TEXT_MUTED,
        )
        self._redraw_bar()

    def _update_display(self, result):
        """Populate UI widgets with evaluation metrics (never showing the password)."""
        classification = result["classification"]
        self.current_strength = classification
        style = STRENGTH_STYLES[classification]

        self.rating_badge.configure(text=classification, bg=style["color"])
        self.length_label.configure(text=f"Length: {result['length']}")
        self.pool_label.configure(text=f"Pool Size: {result['pool_size']}")
        self.entropy_label.configure(text=f"Entropy: {result['entropy']} bits")

        checks = {
            "has_min_length": result["has_min_length"],
            "has_upper": result["has_upper"],
            "has_lower": result["has_lower"],
            "has_digit": result["has_digit"],
            "has_special": result["has_special"],
            "not_common": not result["is_common"],
        }

        for key, passed in checks.items():
            lbl, text = self.check_labels[key]
            if passed:
                lbl.configure(text=f"✓ {text}", fg="#34d399")
            else:
                lbl.configure(text=f"✗ {text}", fg="#f87171")

        tips_text = "\n".join(f"• {tip}" for tip in result["suggestions"])
        self.suggestions_label.configure(text=tips_text, fg=TEXT_PRIMARY)
        self._redraw_bar()

    def _redraw_bar(self, _event=None):
        """Draw the colored strength progress bar cleanly inside the canvas."""
        self.meter_canvas.delete("all")
        width = self.meter_canvas.winfo_width()
        height = self.meter_canvas.winfo_height()
        if width <= 1:
            return

        style = STRENGTH_STYLES.get(self.current_strength, STRENGTH_STYLES["Ready"])
        fill_width = int(width * style["percent"])
        if fill_width > 0:
            self.meter_canvas.create_rectangle(
                0,
                0,
                fill_width,
                height,
                fill=style["color"],
                outline="",
            )


def run_gui():
    """Launch the Tkinter GUI application."""
    root = tk.Tk()
    PasswordCheckerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    run_gui()
