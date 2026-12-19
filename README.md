<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Password Strength Analyzer & Generator</title>
  <link rel="stylesheet" href="css/style.css" />
</head>
<body>
  <main class="container">
    <header>
      <h1>Password Strength Analyzer</h1>
      <p>Check password security in real time or generate a strong one.</p>
    </header>

    <section class="card">
      <label for="passwordInput">Test a Password</label>
      <div class="input-group">
        <input type="password" id="passwordInput" placeholder="Enter password..." autocomplete="off" />
        <button id="toggleVisibility" type="button">Show</button>
        <button id="copyBtn" type="button">Copy</button>
      </div>

      <div class="meter-wrapper">
        <div id="strengthBar" class="strength-bar"></div>
      </div>

      <div class="stats">
        <span id="strengthText">Strength: —</span>
        <span id="crackTime">Crack Time: —</span>
      </div>

      <ul id="feedbackList" class="feedback-list">
        <li id="ruleLength">At least 12 characters</li>
        <li id="ruleUpper">Contains uppercase letter (A-Z)</li>
        <li id="ruleLower">Contains lowercase letter (a-z)</li>
        <li id="ruleNumber">Contains a number (0-9)</li>
        <li id="ruleSymbol">Contains a symbol (!@#$...)</li>
      </ul>
    </section>

    <section class="card">
      <h2>Generate Secure Password</h2>
      <div class="generator-controls">
        <div class="length-control">
          <label for="lengthSlider">Length: <strong id="lengthValue">16</strong></label>
          <input type="range" id="lengthSlider" min="8" max="32" value="16" />
        </div>
        <button id="generateBtn" type="button" class="primary-btn">Generate Password</button>
      </div>
    </section>
  </main>

  <script src="js/strength.js"></script>
  <script src="js/generator.js"></script>
  <script src="js/app.js"></script>
</body>
</html>

* {
  box-sizing: border-box;
  margin: 0;
  padding: 0;
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}

body {
  background-color: #0f172a;
  color: #f8fafc;
  min-height: 100vh;
  display: flex;
  justify-content: center;
  align-items: center;
  padding: 20px;
}

.container {
  width: 100%;
  max-width: 480px;
}

header {
  text-align: center;
  margin-bottom: 24px;
}

header h1 {
  font-size: 1.75rem;
  color: #38bdf8;
  margin-bottom: 6px;
}

header p {
  font-size: 0.95rem;
  color: #94a3b8;
}

.card {
  background-color: #1e293b;
  border: 1px solid #334155;
  border-radius: 12px;
  padding: 20px;
  margin-bottom: 16px;
  box-shadow: 0 10px 25px rgba(0, 0, 0, 0.3);
}

label {
  display: block;
  font-size: 0.9rem;
  color: #cbd5e1;
  margin-bottom: 8px;
}

.input-group {
  display: flex;
  gap: 8px;
  margin-bottom: 14px;
}

input[type="text"],
input[type="password"] {
  flex: 1;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid #475569;
  background-color: #0f172a;
  color: #f8fafc;
  font-size: 1rem;
  outline: none;
}

input[type="text"]:focus,
input[type="password"]:focus {
  border-color: #38bdf8;
}

button {
  padding: 10px 12px;
  border: none;
  border-radius: 8px;
  background-color: #334155;
  color: #f8fafc;
  font-weight: 600;
  cursor: pointer;
  transition: background-color 0.2s ease;
}

button:hover {
  background-color: #475569;
}

.primary-btn {
  width: 100%;
  background-color: #0284c7;
  margin-top: 12px;
  padding: 12px;
}

.primary-btn:hover {
  background-color: #0369a1;
}

.meter-wrapper {
  width: 100%;
  height: 8px;
  background-color: #0f172a;
  border-radius: 999px;
  overflow: hidden;
  margin-bottom: 12px;
}

.strength-bar {
  height: 100%;
  width: 0%;
  background-color: #ef4444;
  transition: width 0.3s ease, background-color 0.3s ease;
}

.stats {
  display: flex;
  justify-content: space-between;
  font-size: 0.85rem;
  color: #cbd5e1;
  margin-bottom: 14px;
}

.feedback-list {
  list-style: none;
  font-size: 0.85rem;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.feedback-list li {
  color: #94a3b8;
  padding-left: 18px;
  position: relative;
}

.feedback-list li::before {
  content: "•";
  position: absolute;
  left: 4px;
  color: #ef4444;
}

.feedback-list li.valid {
  color: #4ade80;
}

.feedback-list li.valid::before {
  content: "✓";
  color: #4ade80;
}

h2 {
  font-size: 1.1rem;
  margin-bottom: 12px;
  color: #e2e8f0;
}

input[type="range"] {
  width: 100%;
  accent-color: #38bdf8;
}

function analyzePassword(password) {
  const rules = {
    length: password.length >= 12,
    upper: /[A-Z]/.test(password),
    lower: /[a-z]/.test(password),
    number: /[0-9]/.test(password),
    symbol: /[^A-Za-z0-9]/.test(password),
  };

  let score = 0;
  Object.values(rules).forEach((passed) => {
    if (passed) score += 1;
  });

  // Estimate entropy
  let poolSize = 0;
  if (rules.lower) poolSize += 26;
  if (rules.upper) poolSize += 26;
  if (rules.number) poolSize += 10;
  if (rules.symbol) poolSize += 32;

  const entropy = password.length > 0 && poolSize > 0
    ? password.length * Math.log2(poolSize)
    : 0;

  // Rough crack time estimate assuming 10 billion guesses/sec
  const guessesPerSec = 1e10;
  const seconds = Math.pow(2, entropy) / guessesPerSec;
  const crackTime = formatCrackTime(seconds, password.length);

  let label = "Weak";
  let color = "#ef4444";
  let width = "25%";

  if (password.length === 0) {
    label = "—";
    width = "0%";
  } else if (score === 5 && entropy >= 75) {
    label = "Very Strong";
    color = "#22c55e";
    width = "100%";
  } else if (score >= 4 && entropy >= 55) {
    label = "Strong";
    color = "#84cc16";
    width = "75%";
  } else if (score >= 3) {
    label = "Moderate";
    color = "#f59e0b";
    width = "50%";
  }

  return { rules, label, color, width, crackTime };
}

function formatCrackTime(seconds, length) {
  if (length === 0) return "—";
  if (seconds < 1) return "Instant";
  if (seconds < 60) return `${Math.round(seconds)} sec`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hrs`;
  if (seconds < 31536000) return `${Math.round(seconds / 86400)} days`;
  const years = seconds / 31536000;
  if (years > 1e6) return "Millions of yrs";
  return `${Math.round(years).toLocaleString()} yrs`;
}

function generatePassword(length = 16) {
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const lower = "abcdefghijklmnopqrstuvwxyz";
  const numbers = "0123456789";
  const symbols = "!@#$%^&*()_+~`|}{[]:;?><,./-=";
  const allChars = upper + lower + numbers + symbols;

  let password = [
    upper[Math.floor(Math.random() * upper.length)],
    lower[Math.floor(Math.random() * lower.length)],
    numbers[Math.floor(Math.random() * numbers.length)],
    symbols[Math.floor(Math.random() * symbols.length)],
  ];

  for (let i = password.length; i < length; i++) {
    password.push(allChars[Math.floor(Math.random() * allChars.length)]);
  }

  // Shuffle characters
  for (let i = password.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [password[i], password[j]] = [password[j], password[i]];
  }

  return password.join("");
}

const passwordInput = document.getElementById("passwordInput");
const toggleVisibility = document.getElementById("toggleVisibility");
const copyBtn = document.getElementById("copyBtn");
const strengthBar = document.getElementById("strengthBar");
const strengthText = document.getElementById("strengthText");
const crackTimeEl = document.getElementById("crackTime");
const lengthSlider = document.getElementById("lengthSlider");
const lengthValue = document.getElementById("lengthValue");
const generateBtn = document.getElementById("generateBtn");

const ruleElements = {
  length: document.getElementById("ruleLength"),
  upper: document.getElementById("ruleUpper"),
  lower: document.getElementById("ruleLower"),
  number: document.getElementById("ruleNumber"),
  symbol: document.getElementById("ruleSymbol"),
};

function updateUI() {
  const result = analyzePassword(passwordInput.value);

  strengthBar.style.width = result.width;
  strengthBar.style.backgroundColor = result.color;
  strengthText.textContent = `Strength: ${result.label}`;
  crackTimeEl.textContent = `Crack Time: ${result.crackTime}`;

  Object.keys(ruleElements).forEach((key) => {
    ruleElements[key].classList.toggle("valid", result.rules[key]);
  });
}

passwordInput.addEventListener("input", updateUI);

toggleVisibility.addEventListener("click", () => {
  const isPassword = passwordInput.type === "password";
  passwordInput.type = isPassword ? "text" : "password";
  toggleVisibility.textContent = isPassword ? "Hide" : "Show";
});

copyBtn.addEventListener("click", () => {
  if (!passwordInput.value) return;
  navigator.clipboard.writeText(passwordInput.value);
  copyBtn.textContent = "Copied!";
  setTimeout(() => {
    copyBtn.textContent = "Copy";
  }, 1500);
});

lengthSlider.addEventListener("input", () => {
  lengthValue.textContent = lengthSlider.value;
});

generateBtn.addEventListener("click", () => {
  const length = parseInt(lengthSlider.value, 10);
  passwordInput.value = generatePassword(length);
  passwordInput.type = "text";
  toggleVisibility.textContent = "Hide";
  updateUI();
});
# Password Strength Analyzer & Generator

A clean, dark-mode web utility that checks password strength in real time, estimates crack time based on entropy, and generates strong random passwords.

## Features
- Real-time password scoring and animated strength meter
- Estimated crack-time calculation
- Live checklist (length, uppercase, lowercase, numbers, symbols)
- Built-in random password generator with adjustable length (8–32 characters)
- One-click copy to clipboard

## Tech Stack
- HTML5
- CSS3
- Vanilla JavaScript

## How to Run
Open `index.html` in any browser or deploy via **GitHub Pages** (`Settings → Pages → Deploy from branch → main`).

