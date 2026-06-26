/* ===================================================================
   Password Strength Analyzer — core logic
   - Length / complexity checks
   - Shannon-style entropy estimate
   - Common/breached password list lookup (common-passwords.txt)
   - Sequence/repeat pattern detection
   - Stronger password suggestions (CSPRNG)
   - Local "don't reuse" list (in-memory only, cleared on refresh)
   =================================================================== */

const pwInput      = document.getElementById('pw');
const toggleVisBtn  = document.getElementById('toggleVis');
const meterFill     = document.getElementById('meterFill');
const verdictEl     = document.getElementById('verdict');
const entropyEl     = document.getElementById('entropyLabel');
const checklistEl   = document.getElementById('checklist');
const genBtn        = document.getElementById('genBtn');
const suggestionsEl = document.getElementById('suggestions');
const saveField     = document.getElementById('saveField');
const saveBtn       = document.getElementById('saveBtn');
const clearBtn      = document.getElementById('clearBtn');
const savedCountEl  = document.getElementById('savedCount');

// In-memory only — never persisted to disk/localStorage, never sent over the network.
let reusedPasswords = new Set();
let commonPasswords  = new Set();

// Load the common/breached password sample list shipped alongside this tool.
fetch('common-passwords.txt')
  .then(r => r.ok ? r.text() : '')
  .then(text => {
    text.split('\n')
      .map(l => l.trim().toLowerCase())
      .filter(Boolean)
      .forEach(l => commonPasswords.add(l));
  })
  .catch(() => { /* file missing — uniqueness-vs-common-list check is skipped silently */ });

/* ---------- Core checks ---------- */

function hasLower(s)  { return /[a-z]/.test(s); }
function hasUpper(s)  { return /[A-Z]/.test(s); }
function hasDigit(s)  { return /[0-9]/.test(s); }
function hasSymbol(s) { return /[^A-Za-z0-9]/.test(s); }

// Flags obvious sequences ("1234", "abcd") and long repeated runs ("aaaa").
function hasWeakPattern(s) {
  if (/(.)\1\1/.test(s)) return true; // 3+ identical chars in a row
  const seqs = ['0123456789', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm'];
  const lower = s.toLowerCase();
  for (const seq of seqs) {
    for (let i = 0; i <= seq.length - 4; i++) {
      const chunk = seq.slice(i, i + 4);
      if (lower.includes(chunk) || lower.includes(chunk.split('').reverse().join(''))) {
        return true;
      }
    }
  }
  return false;
}

// Rough entropy estimate: log2(charsetSize ^ length) = length * log2(charsetSize)
function estimateEntropy(s) {
  if (!s) return 0;
  let charset = 0;
  if (hasLower(s)) charset += 26;
  if (hasUpper(s)) charset += 26;
  if (hasDigit(s)) charset += 10;
  if (hasSymbol(s)) charset += 32;
  if (charset === 0) charset = 1;
  return s.length * Math.log2(charset);
}

function classify(entropyBits, checksPassed, totalChecks, isCommon, isReused) {
  if (isCommon || isReused) return { label: 'compromised', pct: 12, color: 'var(--red)' };
  if (entropyBits < 28)  return { label: 'very weak', pct: 15, color: 'var(--red)' };
  if (entropyBits < 36)  return { label: 'weak',       pct: 35, color: 'var(--red)' };
  if (entropyBits < 60)  return { label: 'fair',        pct: 55, color: 'var(--amber)' };
  if (entropyBits < 80)  return { label: 'strong',      pct: 80, color: 'var(--green)' };
  return                       { label: 'very strong', pct: 100, color: 'var(--green)' };
}

function analyze(pw) {
  const checks = {
    length:    pw.length >= 12,
    lower:     hasLower(pw),
    upper:     hasUpper(pw),
    digit:     hasDigit(pw),
    symbol:    hasSymbol(pw),
    nocommon:  pw.length > 0 && !commonPasswords.has(pw.toLowerCase()),
    nopattern: pw.length > 0 && !hasWeakPattern(pw),
    reuse:     pw.length > 0 && !reusedPasswords.has(pw.toLowerCase()),
  };

  const passed = Object.values(checks).filter(Boolean).length;
  const entropy = estimateEntropy(pw);
  const isCommon = pw.length > 0 && commonPasswords.has(pw.toLowerCase());
  const isReused = pw.length > 0 && reusedPasswords.has(pw.toLowerCase());

  return { checks, entropy, passed, isCommon, isReused };
}

/* ---------- Rendering ---------- */

function render(pw) {
  const { checks, entropy, isCommon, isReused } = analyze(pw);

  // checklist
  Object.entries(checks).forEach(([key, ok]) => {
    const li = checklistEl.querySelector(`li[data-key="${key}"]`);
    li.classList.toggle('pass', ok && pw.length > 0);
    li.classList.toggle('fail', !ok && pw.length > 0);
    li.querySelector('.mark').textContent = pw.length === 0 ? '·' : (ok ? '✓' : '✕');
  });

  if (pw.length === 0) {
    meterFill.style.width = '0%';
    meterFill.style.background = 'var(--border)';
    verdictEl.textContent = '— waiting for input —';
    entropyEl.textContent = '0.0 bits';
    return;
  }

  const result = classify(entropy, checks);
  meterFill.style.width = result.pct + '%';
  meterFill.style.background = result.color;

  let verdictText = result.label;
  if (isCommon) verdictText = 'found in common/breached list';
  else if (isReused) verdictText = 'reused from your saved list';

  verdictEl.textContent = verdictText;
  entropyEl.textContent = entropy.toFixed(1) + ' bits';
}

/* ---------- Suggestions (CSPRNG-based) ---------- */

function secureRandomInt(max) {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return arr[0] % max;
}

function generateStrongPassword(targetLength = 16) {
  const lowers  = 'abcdefghijkmnpqrstuvwxyz';      // no l/o to avoid visual confusion
  const uppers  = 'ABCDEFGHJKMNPQRSTUVWXYZ';
  const digits  = '23456789';
  const symbols = '!@#$%^&*-_=+?';
  const all = lowers + uppers + digits + symbols;

  // Guarantee at least one of each category, then fill randomly.
  let pwChars = [
    lowers[secureRandomInt(lowers.length)],
    uppers[secureRandomInt(uppers.length)],
    digits[secureRandomInt(digits.length)],
    symbols[secureRandomInt(symbols.length)],
  ];
  while (pwChars.length < targetLength) {
    pwChars.push(all[secureRandomInt(all.length)]);
  }
  // shuffle (Fisher–Yates) using CSPRNG
  for (let i = pwChars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    [pwChars[i], pwChars[j]] = [pwChars[j], pwChars[i]];
  }
  return pwChars.join('');
}

function renderSuggestions() {
  const currentLen = Math.max(pwInput.value.length, 12);
  const targetLen = Math.min(Math.max(currentLen, 14), 20);
  const suggestions = Array.from({ length: 3 }, () => generateStrongPassword(targetLen));

  suggestionsEl.innerHTML = '';
  suggestions.forEach(pw => {
    const row = document.createElement('div');
    row.className = 'sugg-row';
    const span = document.createElement('span');
    span.textContent = pw;
    const btn = document.createElement('button');
    btn.textContent = 'copy';
    btn.addEventListener('click', () => {
      navigator.clipboard.writeText(pw);
      btn.textContent = 'copied';
      setTimeout(() => (btn.textContent = 'copy'), 1200);
    });
    row.appendChild(span);
    row.appendChild(btn);
    suggestionsEl.appendChild(row);
  });
}

/* ---------- "Don't reuse old passwords" panel ---------- */

function refreshSavedCount() {
  savedCountEl.textContent = `${reusedPasswords.size} password(s) stored in this session`;
}

saveBtn.addEventListener('click', () => {
  const val = saveField.value.trim();
  if (!val) return;
  reusedPasswords.add(val.toLowerCase());
  saveField.value = '';
  refreshSavedCount();
  render(pwInput.value); // re-check current password against updated list
});

clearBtn.addEventListener('click', () => {
  reusedPasswords.clear();
  refreshSavedCount();
  render(pwInput.value);
});

/* ---------- Wiring ---------- */

pwInput.addEventListener('input', () => render(pwInput.value));

toggleVisBtn.addEventListener('click', () => {
  const isVisible = pwInput.classList.toggle('visible');
  toggleVisBtn.textContent = isVisible ? 'hide' : 'show';
});

genBtn.addEventListener('click', renderSuggestions);

refreshSavedCount();
render('');
