/*
 * script.js - Client-side Password Strength Checker logic.
 *
 * Security & Privacy:
 * - Runs 100% locally in the browser.
 * - Never stores passwords in cookies/localStorage, never logs them,
 *   and never sends them over the network.
 */

const MIN_PASSWORD_LENGTH = 8;
const RECOMMENDED_LENGTH = 12;

// Local set matching common_passwords.txt so it works offline via file:// and GitHub Pages
const COMMON_PASSWORDS = new Set([
  "123456", "password", "123456789", "12345678", "12345", "1234567",
  "1234567890", "qwerty", "abc123", "111111", "123123", "admin", "letmein",
  "welcome", "monkey", "dragon", "baseball", "football", "iloveyou",
  "trustno1", "sunshine", "princess", "master", "hello", "freedom",
  "whatever", "qazwsx", "passw0rd", "password1", "password123", "admin123",
  "root", "toor", "guest", "test", "changeme", "qwerty123", "qwertyuiop",
  "1q2w3e4r", "zaq12wsx", "starwars", "batman", "superman", "chocolate",
  "shadow", "michael", "jennifer", "ashley", "bailey", "charlie", "robert",
  "thomas", "daniel", "jessica", "ginger", "buster", "pepper", "cheese",
  "computer", "internet", "security", "cybersecurity", "hacker", "matrix",
  "november", "december", "january", "summer2024", "winter2024",
  "spring2025", "p@ssw0rd", "p@ssword1", "admin@123", "welcome@123"
]);

const STRENGTH_CONFIG = {
  Ready: { className: "rating-ready", width: "0%", color: "#64748b" },
  Weak: { className: "rating-weak", width: "25%", color: "#ef4444" },
  Moderate: { className: "rating-moderate", width: "50%", color: "#f59e0b" },
  Strong: { className: "rating-strong", width: "75%", color: "#3b82f6" },
  Exceptional: { className: "rating-exceptional", width: "100%", color: "#10b981" }
};

function checkCharacterTypes(password) {
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSpecial = /[^A-Za-z0-9]/.test(password);

  const varietyCount =
    Number(hasUpper) + Number(hasLower) + Number(hasDigit) + Number(hasSpecial);

  return { hasUpper, hasLower, hasDigit, hasSpecial, varietyCount };
}

function calculatePoolSize(charTypes) {
  let poolSize = 0;
  if (charTypes.hasLower) poolSize += 26;
  if (charTypes.hasUpper) poolSize += 26;
  if (charTypes.hasDigit) poolSize += 10;
  if (charTypes.hasSpecial) poolSize += 32;
  return poolSize;
}

function calculateEntropy(length, poolSize) {
  if (length <= 0 || poolSize <= 0) {
    return 0.0;
  }
  const entropy = length * Math.log2(poolSize);
  return Number(entropy.toFixed(2));
}

function classifyPassword(length, entropy, varietyCount, isCommon) {
  if (length === 0 || isCommon) return "Weak";
  if (length < MIN_PASSWORD_LENGTH || entropy < 40) return "Weak";
  if (entropy < 60 || varietyCount < 3) return "Moderate";
  if (entropy < 80 || length < RECOMMENDED_LENGTH) return "Strong";
  return "Exceptional";
}

function generateSuggestions(length, charTypes, isCommon) {
  if (length === 0) {
    return ["Enter a password above to receive security feedback."];
  }

  const tips = [];
  if (isCommon) {
    tips.push("Avoid common or leaked passwords; attackers test these first.");
  }
  if (length < MIN_PASSWORD_LENGTH) {
    tips.push(
      `Use at least ${MIN_PASSWORD_LENGTH} characters (${RECOMMENDED_LENGTH}+ characters is recommended).`
    );
  } else if (length < RECOMMENDED_LENGTH) {
    tips.push(`Increase length to ${RECOMMENDED_LENGTH}+ characters for stronger protection.`);
  }
  if (!charTypes.hasUpper) tips.push("Add uppercase letters (A-Z).");
  if (!charTypes.hasLower) tips.push("Add lowercase letters (a-z).");
  if (!charTypes.hasDigit) tips.push("Add numbers (0-9).");
  if (!charTypes.hasSpecial) tips.push("Add special characters (e.g., !, @, #, $, %).");

  if (tips.length === 0) {
    tips.push(
      "Excellent! Keep this password unique for each account and store it safely in a password manager."
    );
  }
  return tips;
}

function evaluatePassword(password) {
  const length = password.length;
  const charTypes = checkCharacterTypes(password);
  const poolSize = calculatePoolSize(charTypes);
  const entropy = calculateEntropy(length, poolSize);
  const isCommon = length > 0 && COMMON_PASSWORDS.has(password.trim().toLowerCase());
  const classification = classifyPassword(
    length,
    entropy,
    charTypes.varietyCount,
    isCommon
  );
  const suggestions = generateSuggestions(length, charTypes, isCommon);

  return {
    length,
    hasMinLength: length >= MIN_PASSWORD_LENGTH,
    ...charTypes,
    poolSize,
    entropy,
    isCommon,
    classification,
    suggestions
  };
}

// DOM Elements
const passwordInput = document.getElementById("password-input");
const toggleBtn = document.getElementById("toggle-visibility");
const clearBtn = document.getElementById("clear-btn");
const ratingBadge = document.getElementById("rating-badge");
const progressFill = document.getElementById("progress-fill");
const lengthMetric = document.getElementById("length-metric");
const poolMetric = document.getElementById("pool-metric");
const entropyMetric = document.getElementById("entropy-metric");
const suggestionsList = document.getElementById("suggestions-list");
const enterSiteBtn = document.getElementById("enter-site-btn");

const checklistElements = [
  { el: document.getElementById("chk-length"), label: "Minimum 8 characters", key: "hasMinLength" },
  { el: document.getElementById("chk-upper"), label: "Uppercase letters (A-Z)", key: "hasUpper" },
  { el: document.getElementById("chk-lower"), label: "Lowercase letters (a-z)", key: "hasLower" },
  { el: document.getElementById("chk-digit"), label: "Numbers (0-9)", key: "hasDigit" },
  { el: document.getElementById("chk-special"), label: "Special characters (!@#...)", key: "hasSpecial" },
  { el: document.getElementById("chk-common"), label: "Not a common password", key: "notCommon" }
];

function updateBadgeAndBar(status) {
  const config = STRENGTH_CONFIG[status] || STRENGTH_CONFIG.Ready;
  ratingBadge.textContent = status;
  ratingBadge.className = `rating-badge ${config.className}`;
  progressFill.style.width = config.width;
  progressFill.style.backgroundColor = config.color;
}

function resetUI() {
  updateBadgeAndBar("Ready");
  lengthMetric.textContent = "Length: 0";
  poolMetric.textContent = "Pool Size: 0";
  entropyMetric.textContent = "Entropy: 0.0 bits";

  checklistElements.forEach(({ el, label }) => {
    el.textContent = `• ${label}`;
    el.className = "check-item";
  });

  suggestionsList.innerHTML = "";
  const li = document.createElement("li");
  li.textContent = "Enter a password above to receive security feedback.";
  suggestionsList.appendChild(li);
  suggestionsList.style.color = "#94a3b8";
}

function renderResult(result) {
  updateBadgeAndBar(result.classification);
  lengthMetric.textContent = `Length: ${result.length}`;
  poolMetric.textContent = `Pool Size: ${result.poolSize}`;
  entropyMetric.textContent = `Entropy: ${result.entropy} bits`;

  const statusMap = {
    hasMinLength: result.hasMinLength,
    hasUpper: result.hasUpper,
    hasLower: result.hasLower,
    hasDigit: result.hasDigit,
    hasSpecial: result.hasSpecial,
    notCommon: !result.isCommon
  };

  checklistElements.forEach(({ el, label, key }) => {
    const passed = statusMap[key];
    el.textContent = `${passed ? "✓" : "✗"} ${label}`;
    el.className = `check-item ${passed ? "check-pass" : "check-fail"}`;
  });

  suggestionsList.innerHTML = "";
  result.suggestions.forEach((tip) => {
    const li = document.createElement("li");
    li.textContent = tip;
    suggestionsList.appendChild(li);
  });
  suggestionsList.style.color = "#f8fafc";
}

// Event Listeners
passwordInput.addEventListener("input", () => {
  const value = passwordInput.value;
  if (!value) {
    resetUI();
    return;
  }
  const result = evaluatePassword(value);
  renderResult(result);
});

toggleBtn.addEventListener("click", () => {
  const isHidden = passwordInput.type === "password";
  passwordInput.type = isHidden ? "text" : "password";
  toggleBtn.textContent = isHidden ? "Hide" : "Show";
});

clearBtn.addEventListener("click", () => {
  passwordInput.value = "";
  resetUI();
  passwordInput.focus();
});

if (enterSiteBtn) {
  enterSiteBtn.addEventListener("click", () => {
    setTimeout(() => passwordInput.focus(), 200);
  });
}

// Initialize clean state
resetUI();
