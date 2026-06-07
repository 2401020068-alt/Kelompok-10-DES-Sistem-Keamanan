/**
 * script.js — JavaScript Utama Aplikasi DES Cipher
 *
 * Perbaikan dari versi sebelumnya:
 *   - hideLoading() dipindah ke blok finally (selalu dijalankan)
 *   - CSS [hidden] override ditambah di style.css
 *   - Escape hatch: Escape key menutup overlay jika stuck
 */

'use strict';

// =============================================================================
// SHIFT SCHEDULE (untuk kolom tabel subkey di UI)
// =============================================================================
const SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

// =============================================================================
// REFERENSI ELEMEN DOM
// =============================================================================
const elPlaintext        = document.getElementById('input-plaintext');
const elKey              = document.getElementById('input-key');
const elKeyIndicator     = document.getElementById('key-indicator');
const elPtMeta           = document.getElementById('pt-meta');
const elKeyLenText       = document.getElementById('key-length-text');
const elKeyStatus        = document.getElementById('key-status');
const elCiphertextSection = document.getElementById('section-ciphertext');
const elDecryptedSection  = document.getElementById('section-decrypted');
const elCiphertextOutput  = document.getElementById('output-ciphertext');
const elDecryptedOutput   = document.getElementById('output-decrypted');
const elStatsBar         = document.getElementById('stats-bar');
const elStatBlocks       = document.getElementById('stat-blocks');
const elStatBits         = document.getElementById('stat-bits');
const elStatOp           = document.getElementById('stat-op');
const elErrorBanner      = document.getElementById('error-banner');
const elErrorText        = document.getElementById('error-text');
const elPlaceholderSubkeys = document.getElementById('placeholder-subkeys');
const elContentSubkeys   = document.getElementById('content-subkeys');
const elTbodySubkeys     = document.getElementById('tbody-subkeys');
const elPlaceholderRounds = document.getElementById('placeholder-rounds');
const elContentRounds    = document.getElementById('content-rounds');
const elTbodyRounds      = document.getElementById('tbody-rounds');
const elLoadingOverlay   = document.getElementById('loading-overlay');
const elLoadingText      = document.getElementById('loading-text');

// =============================================================================
// HELPER: show / hide
// Menggunakan setAttribute/removeAttribute agar kompatibel dengan CSS [hidden]
// =============================================================================
function show(el) { if (el) el.removeAttribute('hidden'); }
function hide(el) { if (el) el.setAttribute('hidden', ''); }

// =============================================================================
// INISIALISASI — 8 kotak indikator key
// =============================================================================
function initKeyIndicator() {
  elKeyIndicator.innerHTML = '';
  for (let i = 0; i < 8; i++) {
    const dot = document.createElement('div');
    dot.className = 'key-dot';
    dot.id = `key-dot-${i}`;
    elKeyIndicator.appendChild(dot);
  }
}
initKeyIndicator();

// Escape key sebagai emergency: tutup overlay jika stuck
document.addEventListener('keydown', function (e) {
  if (e.key === 'Escape') hideLoading();
});

// =============================================================================
// EVENT LISTENERS — real-time counter
// =============================================================================
elPlaintext.addEventListener('input', function () {
  const len    = this.value.length;
  const blocks = len === 0 ? 0 : Math.ceil(len / 8);
  const spans  = elPtMeta.querySelectorAll('span');
  spans[0].textContent = `${len} karakter`;
  spans[1].textContent = `${blocks} blok × 64-bit`;
  hideError();
});

elKey.addEventListener('input', function () {
  const len = this.value.length;
  for (let i = 0; i < 8; i++) {
    const dot = document.getElementById(`key-dot-${i}`);
    dot.classList.remove('filled', 'complete');
    if (i < len) dot.classList.add(len === 8 ? 'complete' : 'filled');
  }
  elKeyLenText.textContent = `${len} / 8 karakter`;
  if (len === 0) {
    elKeyStatus.textContent = 'Belum diisi';
    elKeyStatus.className   = 'key-status';
  } else if (len < 8) {
    elKeyStatus.textContent = `Kurang ${8 - len} karakter`;
    elKeyStatus.className   = 'key-status';
  } else {
    elKeyStatus.textContent = 'Key siap ✓';
    elKeyStatus.className   = 'key-status ready';
  }
  hideError();
});

elKey.addEventListener('keydown', e => { if (e.key === 'Enter') handleEncrypt(); });
elPlaintext.addEventListener('keydown', e => { if (e.ctrlKey && e.key === 'Enter') handleEncrypt(); });

// =============================================================================
// VALIDASI INPUT
// =============================================================================
function validateKey() {
  const len = elKey.value.length;
  if (len !== 8) {
    showError(len === 0
      ? 'Key belum diisi. Masukkan tepat 8 karakter.'
      : len < 8
        ? `Key terlalu pendek (${len} karakter). Harus tepat 8 karakter.`
        : `Key terlalu panjang (${len} karakter). Harus tepat 8 karakter.`
    );
    elKey.focus();
    return false;
  }
  return true;
}

// =============================================================================
// ENKRIPSI
// =============================================================================
async function handleEncrypt() {
  const plaintext = elPlaintext.value;

  if (!validateKey()) return;
  if (!plaintext.trim()) {
    showError('Plaintext belum diisi.');
    elPlaintext.focus();
    return;
  }

  hideError();
  showLoading('Mengenkripsi dengan DES...');

  try {
    const response = await fetch('/encrypt', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ plaintext, key: elKey.value })
    });

    const data = await response.json();

    if (!data.success) {
      showError(data.error || 'Enkripsi gagal.');
      return;
    }

    elCiphertextOutput.textContent = data.ciphertext;
    show(elCiphertextSection);
    hide(elDecryptedSection);

    elStatBlocks.textContent = data.block_count;
    elStatBits.textContent   = data.block_count * 64;
    elStatOp.textContent     = 'Enkripsi';
    show(elStatsBar);

    renderSubkeys(data.subkeys);
    renderRounds(data.round_details, 'encrypt');

  } catch (err) {
    showError('Gagal terhubung ke server. Pastikan Flask berjalan di port 5000.');
    console.error('Fetch /encrypt error:', err);
  } finally {
    // SELALU dijalankan — overlay pasti hilang
    hideLoading();
  }
}

// =============================================================================
// DEKRIPSI
// =============================================================================
async function handleDecrypt() {
  // Ambil ciphertext dari output box, atau fallback ke textarea
  let ciphertext = elCiphertextOutput.textContent.trim();
  if (!ciphertext) {
    ciphertext = elPlaintext.value.trim();
  }

  if (!validateKey()) return;

  if (!ciphertext) {
    showError('Tidak ada ciphertext. Enkripsi dulu atau paste hex ke kolom Plaintext.');
    return;
  }
  if (!/^[0-9A-Fa-f]+$/.test(ciphertext)) {
    showError('Ciphertext bukan hex valid (hanya karakter 0-9 dan A-F).');
    return;
  }
  if (ciphertext.length % 16 !== 0) {
    showError(`Panjang ciphertext tidak valid (${ciphertext.length} char). Harus kelipatan 16.`);
    return;
  }

  hideError();
  showLoading('Mendekripsi ciphertext...');

  try {
    const response = await fetch('/decrypt', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ ciphertext, key: elKey.value })
    });

    const data = await response.json();

    if (!data.success) {
      showError(data.error || 'Dekripsi gagal.');
      return;
    }

    elDecryptedOutput.textContent = data.plaintext;
    show(elDecryptedSection);

    elStatBlocks.textContent = data.block_count;
    elStatBits.textContent   = data.block_count * 64;
    elStatOp.textContent     = 'Dekripsi';
    show(elStatsBar);

    renderSubkeys(data.subkeys);
    renderRounds(data.round_details, 'decrypt');

  } catch (err) {
    showError('Gagal terhubung ke server. Pastikan Flask berjalan di port 5000.');
    console.error('Fetch /decrypt error:', err);
  } finally {
    hideLoading();
  }
}

// =============================================================================
// RENDER TABEL SUBKEY
// =============================================================================
function renderSubkeys(subkeys) {
  if (!subkeys || subkeys.length === 0) return;
  elTbodySubkeys.innerHTML = '';
  subkeys.forEach((keyHex, i) => {
    const tr = document.createElement('tr');
    if (i === 15) tr.classList.add('last-round');
    tr.innerHTML = `
      <td>${i + 1}</td>
      <td class="hex-val">${keyHex}</td>
      <td class="shift-col">${SHIFT_SCHEDULE[i]}</td>
      <td>${keyHex.length * 4} bit</td>
    `;
    elTbodySubkeys.appendChild(tr);
  });
  hide(elPlaceholderSubkeys);
  show(elContentSubkeys);
}

// =============================================================================
// RENDER TABEL RONDE FEISTEL
// =============================================================================
function renderRounds(rounds, mode) {
  if (!rounds || rounds.length === 0) return;
  elTbodyRounds.innerHTML = '';
  rounds.forEach(rd => {
    const tr = document.createElement('tr');
    if (rd.round === 16) tr.classList.add('last-round');
    tr.innerHTML = `
      <td>${rd.round}</td>
      <td class="hex-val">${rd.L}</td>
      <td class="hex-val">${rd.R}</td>
      <td class="hex-val">${rd.key}</td>
    `;
    elTbodyRounds.appendChild(tr);
  });
  const desc = document.querySelector('#tab-rounds .tab-desc');
  if (desc) {
    const modeNote = mode === 'decrypt'
      ? 'Dekripsi: subkey digunakan <strong>terbalik (K₁₆→K₁)</strong>.'
      : 'Enkripsi: subkey digunakan <strong>berurutan (K₁→K₁₆)</strong>.';
    desc.innerHTML = `Rumus: <code>Lᵢ = Rᵢ₋₁</code>, <code>Rᵢ = Lᵢ₋₁ ⊕ f(Rᵢ₋₁, Kᵢ)</code>. ${modeNote} (blok pertama)`;
  }
  hide(elPlaceholderRounds);
  show(elContentRounds);
}

// =============================================================================
// TAB SWITCHING
// =============================================================================
function switchTab(event, tabId) {
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.classList.remove('active');
    btn.setAttribute('aria-selected', 'false');
  });
  document.querySelectorAll('.tab-panel').forEach(p => hide(p));
  event.currentTarget.classList.add('active');
  event.currentTarget.setAttribute('aria-selected', 'true');
  const panel = document.getElementById(tabId);
  if (panel) show(panel);
}

// =============================================================================
// RESET
// =============================================================================
function handleReset() {
  elPlaintext.value = '';
  elKey.value       = '';
  for (let i = 0; i < 8; i++) {
    const dot = document.getElementById(`key-dot-${i}`);
    if (dot) dot.classList.remove('filled', 'complete');
  }
  const ptSpans = elPtMeta.querySelectorAll('span');
  ptSpans[0].textContent  = '0 karakter';
  ptSpans[1].textContent  = '0 blok × 64-bit';
  elKeyLenText.textContent = '0 / 8 karakter';
  elKeyStatus.textContent  = 'Belum diisi';
  elKeyStatus.className    = 'key-status';
  hide(elCiphertextSection);
  hide(elDecryptedSection);
  hide(elStatsBar);
  show(elPlaceholderSubkeys);
  hide(elContentSubkeys);
  show(elPlaceholderRounds);
  hide(elContentRounds);
  hideError();
  elPlaintext.focus();
}

// =============================================================================
// COPY TO CLIPBOARD
// =============================================================================
function copyText(elementId) {
  const el   = document.getElementById(elementId);
  const text = el ? el.textContent.trim() : '';
  if (!text) return;
  navigator.clipboard.writeText(text)
    .then(() => showToast('Tersalin ✓'))
    .catch(() => showToast('Salin manual: Ctrl+C'));
}

// =============================================================================
// ERROR / LOADING / TOAST
// =============================================================================
function showError(msg) {
  elErrorText.textContent = msg;
  show(elErrorBanner);
  elErrorBanner.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function hideError() { hide(elErrorBanner); }

function showLoading(msg = 'Memproses...') {
  elLoadingText.textContent = msg;
  show(elLoadingOverlay);
  document.getElementById('btn-encrypt').disabled = true;
  document.getElementById('btn-decrypt').disabled = true;
}

function hideLoading() {
  hide(elLoadingOverlay);
  document.getElementById('btn-encrypt').disabled = false;
  document.getElementById('btn-decrypt').disabled = false;
}

function showToast(msg) {
  const old = document.querySelector('.toast');
  if (old) old.remove();
  const t = document.createElement('div');
  t.className   = 'toast';
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 1800);
}

// =============================================================================
// INIT
// =============================================================================
elPlaintext.focus();
