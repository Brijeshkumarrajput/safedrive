import {
  deriveKey,
  exportKeyRaw,
  importKeyRaw,
  encryptBytes,
  decryptBytes,
  generatePassword,
  isBiometricSupported,
  registerBiometricCredential,
  verifyAnyBiometricCredential
} from './crypto.js';
import {
  pickUsbDrive,
  getSafeDriveFolder,
  getFilesFolder,
  writeTextFile,
  readTextFile,
  fileExists,
  deleteFile,
  verifyDriveAccessible
} from './fs.js';
import {
  saveUsbHandle,
  loadUsbHandle,
  clearUsbHandle,
  loadBioRecords,
  saveBioRecords,
  clearAllBioRecords
} from './db.js';

let rootHandle = null;
let safeDriveHandle = null;
let cryptoKey = null;
let currentManifest = null;
let vaultData = { entries: [], files: [], notes: [] };
let toastTimer = null;
let editingEntryId = null;

// Screens

const BIO_FILE = 'biometrics.json';

async function loadUsbBioRecords() {
  if (!safeDriveHandle) return await loadBioRecords();
  try {
    const exists = await fileExists(safeDriveHandle, BIO_FILE);
    if (!exists) return await loadBioRecords();
    const raw = await readTextFile(safeDriveHandle, BIO_FILE);
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return await loadBioRecords();
  }
}

async function saveUsbBioRecords(records) {
  await saveBioRecords(records); // keep local mirror
  if (!safeDriveHandle) return;
  try {
    await writeTextFile(safeDriveHandle, BIO_FILE, JSON.stringify(records, null, 2));
  } catch {
    // ignore if drive disconnected
  }
}

async function clearUsbBioRecords() {
  await clearAllBioRecords();
  if (!safeDriveHandle) return;
  try {
    await deleteFile(safeDriveHandle, BIO_FILE);
  } catch {
    // ignore
  }
}

const screenConnect = document.getElementById('screen-connect');
const screenSetup = document.getElementById('screen-setup');
const screenUnlock = document.getElementById('screen-unlock');
const screenDashboard = document.getElementById('screen-dashboard');

function showScreen(name) {
  screenConnect.classList.toggle('hidden', name !== 'connect');
  screenSetup.classList.toggle('hidden', name !== 'setup');
  screenUnlock.classList.toggle('hidden', name !== 'unlock');
  screenDashboard.classList.toggle('hidden', name !== 'dashboard');

  const isUnlocked = name === 'dashboard';
  document.title = isUnlocked ? 'SafeDrive (Unlocked)' : 'SafeDrive Offline Vault';
}

function syncBackgroundVault() {
  // No-op in standalone web app (no background service worker / content scripts)
}

function showBanner(id, msg, type = '') {
  const el = document.getElementById(id);
  el.textContent = msg;
  el.className = `status-banner ${type}`;
  el.classList.remove('hidden');
}

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 2800);
}

// Init
(async function init() {
  try {
    const saved = await loadUsbHandle();
    if (saved) {
      rootHandle = saved;
      const perm = await rootHandle.queryPermission({ mode: 'readwrite' });
      if (perm === 'granted') {
        safeDriveHandle = await getSafeDriveFolder(rootHandle, true);
        await routeAfterUsbReady();
      } else {
        document.getElementById('btn-reconnect-usb').classList.remove('hidden');
        showBanner('connect-status', 'Saved USB drive found. Click Reconnect to continue.');
      }
    }
  } catch {
    // fresh state
  }
})();

async function routeAfterUsbReady() {
  const exists = await fileExists(safeDriveHandle, 'manifest.json');
  if (!exists) {
    showScreen('setup');
    return;
  }

  // Load manifest to show public note BEFORE unlock
  try {
    currentManifest = JSON.parse(await readTextFile(safeDriveHandle, 'manifest.json'));
  } catch {
    currentManifest = null;
  }

  const noteBox = document.getElementById('public-note-display');
  const noteText = document.getElementById('public-note-text');
  const publicNote = (currentManifest && currentManifest.publicNote) ? currentManifest.publicNote.trim() : '';
  if (publicNote) {
    noteText.textContent = publicNote;
    noteBox.classList.remove('hidden');
  } else {
    noteBox.classList.add('hidden');
  }

  // Check if any fingerprints are registered on this laptop
  const bioList = await loadUsbBioRecords();
  const bioBox = document.getElementById('bio-unlock-box');
  if (bioList.length > 0) {
    bioBox.classList.remove('hidden');
  } else {
    bioBox.classList.add('hidden');
  }
  showScreen('unlock');
}

// Pick USB
document.getElementById('btn-pick-usb').addEventListener('click', async () => {
  try {
    rootHandle = await pickUsbDrive();
    safeDriveHandle = await getSafeDriveFolder(rootHandle, true);
    await saveUsbHandle(rootHandle);
    await routeAfterUsbReady();
  } catch {
    showBanner('connect-status', 'USB selection canceled or permission denied.', 'error');
  }
});

// Reconnect Saved USB
document.getElementById('btn-reconnect-usb').addEventListener('click', async () => {
  try {
    const perm = await rootHandle.requestPermission({ mode: 'readwrite' });
    if (perm === 'granted') {
      safeDriveHandle = await getSafeDriveFolder(rootHandle, true);
      await routeAfterUsbReady();
    } else {
      showBanner('connect-status', 'Permission denied.', 'error');
    }
  } catch {
    await clearUsbHandle();
    document.getElementById('btn-reconnect-usb').classList.add('hidden');
    showBanner('connect-status', 'Saved USB not found. Plug it in and select it again.', 'error');
  }
});

document.getElementById('btn-setup-change-usb').addEventListener('click', () => showScreen('connect'));
document.getElementById('btn-unlock-change-usb').addEventListener('click', () => showScreen('connect'));

// --- FIRST-TIME SETUP ---
document.getElementById('btn-create-vault').addEventListener('click', async () => {
  const pw = document.getElementById('setup-pw').value;
  const confirmPw = document.getElementById('setup-pw-confirm').value;

  if (pw.length < 8) {
    showBanner('setup-status', 'Master Password must be at least 8 characters.', 'error');
    return;
  }
  if (pw !== confirmPw) {
    showBanner('setup-status', 'Passwords do not match.', 'error');
    return;
  }

  try {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    currentManifest = {
      version: 3,
      createdAt: new Date().toISOString(),
      salt: Array.from(salt),
      publicNote: ''
    };
    await writeTextFile(safeDriveHandle, 'manifest.json', JSON.stringify(currentManifest, null, 2));
    await getFilesFolder(safeDriveHandle, true);

    cryptoKey = await deriveKey(pw, salt);
    vaultData = { entries: [], files: [], notes: [] };
    await saveVault();

    document.getElementById('setup-pw').value = '';
    document.getElementById('setup-pw-confirm').value = '';
    openDashboard();
    showToast('New SafeDrive vault created on USB!');
  } catch {
    showBanner('setup-status', 'Failed to write to USB drive. Check permissions.', 'error');
  }
});

// --- UNLOCK WITH PASSWORD ---
document.getElementById('btn-unlock-pw').addEventListener('click', async () => {
  const pw = document.getElementById('unlock-pw').value;
  if (!pw) {
    showBanner('unlock-status', 'Please enter your Master Password.', 'error');
    return;
  }

  try {
    currentManifest = JSON.parse(await readTextFile(safeDriveHandle, 'manifest.json'));
    const saltBytes = new Uint8Array(currentManifest.salt);
    cryptoKey = await deriveKey(pw, saltBytes);

    await loadVaultIntoMemory();
    document.getElementById('unlock-pw').value = '';
    openDashboard();
  } catch {
    cryptoKey = null;
    showBanner('unlock-status', 'Incorrect Master Password or unreadable vault.', 'error');
  }
});

document.getElementById('unlock-pw').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('btn-unlock-pw').click();
});

// --- UNLOCK WITH ANY REGISTERED FINGERPRINT ---
document.getElementById('btn-unlock-bio').addEventListener('click', async () => {
  try {
    const bioList = await loadUsbBioRecords();
    if (bioList.length === 0) return;

    const credIds = bioList.map((b) => b.credentialId);
    const matchedCredId = await verifyAnyBiometricCredential(credIds);
    if (!matchedCredId) {
      showBanner('unlock-status', 'Fingerprint verification failed.', 'error');
      return;
    }

    const matchedRecord = bioList.find((b) => b.credentialId === matchedCredId) || bioList[0];
    cryptoKey = await importKeyRaw(matchedRecord.wrappedKey);
    await loadVaultIntoMemory();
    openDashboard();
    showToast(`Unlocked with "${matchedRecord.label}".`);
  } catch {
    showBanner('unlock-status', 'Biometric unlock canceled or unavailable.', 'error');
  }
});

async function loadVaultIntoMemory() {
  const encRaw = await readTextFile(safeDriveHandle, 'vault.enc');
  const encObj = JSON.parse(encRaw);
  const decBytes = await decryptBytes(cryptoKey, encObj.iv, encObj.data);
  const parsed = JSON.parse(new TextDecoder().decode(decBytes));
  vaultData = {
    entries: parsed.entries || [],
    files: parsed.files || [],
    notes: parsed.notes || []
  };
}

async function saveVault() {
  const ok = await verifyDriveAccessible(safeDriveHandle);
  if (!ok) {
    lockVault();
    showToast('USB disconnected! Vault locked.');
    throw new Error('USB disconnected');
  }
  const encoded = new TextEncoder().encode(JSON.stringify(vaultData));
  const encrypted = await encryptBytes(cryptoKey, encoded);
  await writeTextFile(safeDriveHandle, 'vault.enc', JSON.stringify(encrypted));
  updateCounts();
  syncBackgroundVault();
}

function openDashboard() {
  showScreen('dashboard');
  updateCounts();
  syncBackgroundVault();
  renderPasswords();
  renderFiles();
  renderNotes();
  document.getElementById('public-note-input').value = (currentManifest && currentManifest.publicNote) || '';
  refreshBiometricSettingsUI();
}

function updateCounts() {
  const p = vaultData.entries.length;
  const f = vaultData.files.length;
  const n = vaultData.notes.length;
  document.getElementById('count-passwords').textContent = p;
  document.getElementById('count-files').textContent = f;
  document.getElementById('count-notes').textContent = n;
  document.getElementById('stat-passwords').textContent = p;
  document.getElementById('stat-files').textContent = f;
  document.getElementById('stat-notes').textContent = n;
}

// Sidebar Navigation
document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const view = btn.dataset.view;
    ['passwords', 'files', 'notes', 'security'].forEach((v) => {
      document.getElementById(`view-${v}`).classList.toggle('hidden', v !== view);
    });
    if (view === 'security') refreshBiometricSettingsUI();
  });
});

// --- PASSWORDS ---
document.getElementById('btn-gen-pw').addEventListener('click', () => {
  const input = document.getElementById('pw-pass');
  input.value = generatePassword(20);
  input.type = 'text';
  showToast('Strong 20-character password generated.');
});

function resetPasswordForm() {
  editingEntryId = null;
  document.getElementById('pw-form-title').textContent = 'Add New Website Login';
  document.getElementById('btn-save-pw').textContent = 'Save to USB Vault';
  document.getElementById('btn-cancel-edit-pw').classList.add('hidden');
  document.getElementById('pw-site').value = '';
  document.getElementById('pw-user').value = '';
  document.getElementById('pw-pass').value = '';
  document.getElementById('pw-details').value = '';
  document.getElementById('pw-pass').type = 'password';
}

document.getElementById('btn-cancel-edit-pw').addEventListener('click', () => {
  resetPasswordForm();
  showToast('Edit canceled.');
});

document.getElementById('btn-save-pw').addEventListener('click', async () => {
  const site = document.getElementById('pw-site').value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const username = document.getElementById('pw-user').value.trim();
  const password = document.getElementById('pw-pass').value;
  const details = document.getElementById('pw-details').value.trim();

  if (!site || !username || !password) {
    showToast('Please fill in website, username, and password.');
    return;
  }

  if (editingEntryId) {
    const idx = vaultData.entries.findIndex((e) => e.id === editingEntryId);
    if (idx !== -1) {
      vaultData.entries[idx] = {
        ...vaultData.entries[idx],
        site,
        username,
        password,
        details,
        updatedAt: new Date().toISOString()
      };
    }
    await saveVault();
    resetPasswordForm();
    renderPasswords();
    showToast(`Updated login for ${site}.`);
  } else {
    vaultData.entries.unshift({
      id: crypto.randomUUID(),
      site,
      username,
      password,
      details,
      updatedAt: new Date().toISOString()
    });
    await saveVault();
    resetPasswordForm();
    renderPasswords();
    showToast(`Saved login for ${site}.`);
  }
});

document.getElementById('search-passwords').addEventListener('input', renderPasswords);

function renderPasswords() {
  const grid = document.getElementById('passwords-grid');
  const q = document.getElementById('search-passwords').value.trim().toLowerCase();
  grid.innerHTML = '';

  const filtered = vaultData.entries.filter(
    (e) =>
      !q ||
      e.site.includes(q) ||
      e.username.toLowerCase().includes(q) ||
      (e.details && e.details.toLowerCase().includes(q))
  );

  if (filtered.length === 0) {
    grid.innerHTML = '<div class="empty-state" style="grid-column:1/-1;">No passwords saved yet. Add your first website above.</div>';
    return;
  }

  for (const item of filtered) {
    const color = pickColor(item.site);
    const letter = (item.site[0] || '?').toUpperCase();
    const card = document.createElement('div');
    card.className = 'item-card';
    card.innerHTML = `
      <div class="item-header">
        <div class="site-avatar" style="background:${color};">${escapeHtml(letter)}</div>
        <div class="item-meta">
          <div class="item-title">${escapeHtml(item.site)}</div>
          <div class="item-sub">${escapeHtml(item.username)}</div>
        </div>
        <button class="btn danger sm btn-del" title="Delete">✕</button>
      </div>
      <div class="pw-masked">••••••••••••••</div>
      ${item.details ? `<div class="item-details">${escapeHtml(item.details)}</div>` : ''}
      <div class="item-actions">
        <button class="btn secondary sm btn-copy-u">Copy User</button>
        <button class="btn sm btn-copy-p">Copy Pass</button>
        <button class="btn secondary sm btn-toggle">Show</button>
        <button class="btn secondary sm btn-edit">Edit</button>
      </div>
    `;

    const pwBox = card.querySelector('.pw-masked');
    const toggleBtn = card.querySelector('.btn-toggle');
    let shown = false;
    toggleBtn.onclick = () => {
      shown = !shown;
      pwBox.textContent = shown ? item.password : '••••••••••••••';
      toggleBtn.textContent = shown ? 'Hide' : 'Show';
    };

    card.querySelector('.btn-copy-u').onclick = () => {
      navigator.clipboard.writeText(item.username);
      showToast('Username copied.');
    };
    card.querySelector('.btn-copy-p').onclick = () => {
      navigator.clipboard.writeText(item.password);
      showToast('Password copied to clipboard.');
    };
    card.querySelector('.btn-edit').onclick = () => {
      editingEntryId = item.id;
      document.getElementById('pw-form-title').textContent = `Edit Login: ${item.site}`;
      document.getElementById('btn-save-pw').textContent = 'Update Password';
      document.getElementById('btn-cancel-edit-pw').classList.remove('hidden');
      document.getElementById('pw-site').value = item.site;
      document.getElementById('pw-user').value = item.username;
      document.getElementById('pw-pass').value = item.password;
      document.getElementById('pw-details').value = item.details || '';
      document.getElementById('pw-pass').type = 'password';
      document.getElementById('pw-form-title').scrollIntoView({ behavior: 'smooth', block: 'center' });
    };
    card.querySelector('.btn-del').onclick = async () => {
      if (!confirm(`Delete login for ${item.site}?`)) return;
      if (editingEntryId === item.id) resetPasswordForm();
      vaultData.entries = vaultData.entries.filter((x) => x.id !== item.id);
      await saveVault();
      renderPasswords();
      showToast('Login deleted.');
    };

    grid.appendChild(card);
  }
}

// --- PROTECTED FILES ---
document.getElementById('btn-upload-file').addEventListener('click', async () => {
  const input = document.getElementById('file-input');
  const file = input.files[0];
  if (!file) {
    showToast('Select a file first.');
    return;
  }

  try {
    showToast(`Encrypting ${file.name}...`);
    const buf = await file.arrayBuffer();
    const encObj = await encryptBytes(cryptoKey, new Uint8Array(buf));
    const uuid = crypto.randomUUID();
    const encFilename = `${uuid}.enc`;

    const filesDir = await getFilesFolder(safeDriveHandle, true);
    await writeTextFile(filesDir, encFilename, JSON.stringify(encObj));

    vaultData.files.unshift({
      id: uuid,
      name: file.name,
      type: file.type || 'application/octet-stream',
      size: file.size,
      encFilename,
      addedAt: new Date().toISOString()
    });
    await saveVault();
    input.value = '';
    renderFiles();
    showToast(`Encrypted & stored "${file.name}" on USB.`);
  } catch {
    showToast('Failed to encrypt file.');
  }
});

function renderFiles() {
  const grid = document.getElementById('files-grid');
  grid.innerHTML = '';

  if (vaultData.files.length === 0) {
    grid.innerHTML = '<div class="empty-state" style="grid-column:1/-1;">No protected files stored on USB yet.</div>';
    return;
  }

  for (const f of vaultData.files) {
    const card = document.createElement('div');
    card.className = 'item-card';
    card.innerHTML = `
      <div class="item-header">
        <div class="site-avatar" style="background:#0f766e;">📄</div>
        <div class="item-meta">
          <div class="item-title">${escapeHtml(f.name)}</div>
          <div class="item-sub">${formatSize(f.size)} · Encrypted (.enc)</div>
        </div>
        <button class="btn danger sm btn-del" title="Delete">✕</button>
      </div>
      <div class="item-actions">
        <button class="btn sm btn-dl">Decrypt &amp; Download</button>
      </div>
    `;
    card.querySelector('.btn-dl').onclick = async () => {
      try {
        const filesDir = await getFilesFolder(safeDriveHandle, false);
        const encObj = JSON.parse(await readTextFile(filesDir, f.encFilename));
        const decBytes = await decryptBytes(cryptoKey, encObj.iv, encObj.data);
        const blob = new Blob([decBytes], { type: f.type });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = f.name;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast(`Decrypted "${f.name}".`);
      } catch {
        showToast('Could not decrypt file.');
      }
    };
    card.querySelector('.btn-del').onclick = async () => {
      if (!confirm(`Delete encrypted file "${f.name}"?`)) return;
      const filesDir = await getFilesFolder(safeDriveHandle, false);
      await deleteFile(filesDir, f.encFilename);
      vaultData.files = vaultData.files.filter((x) => x.id !== f.id);
      await saveVault();
      renderFiles();
      showToast('File deleted.');
    };
    grid.appendChild(card);
  }
}

// --- NOTES ---
document.getElementById('btn-save-note').addEventListener('click', async () => {
  const title = document.getElementById('note-title').value.trim();
  const body = document.getElementById('note-body').value;
  if (!title || !body) {
    showToast('Enter both title and note content.');
    return;
  }

  vaultData.notes.unshift({
    id: crypto.randomUUID(),
    title,
    body,
    updatedAt: new Date().toISOString()
  });
  await saveVault();
  document.getElementById('note-title').value = '';
  document.getElementById('note-body').value = '';
  renderNotes();
  showToast('Encrypted note saved.');
});

function renderNotes() {
  const grid = document.getElementById('notes-grid');
  grid.innerHTML = '';

  if (vaultData.notes.length === 0) {
    grid.innerHTML = '<div class="empty-state" style="grid-column:1/-1;">No private notes saved yet.</div>';
    return;
  }

  for (const n of vaultData.notes) {
    const card = document.createElement('div');
    card.className = 'item-card';
    card.innerHTML = `
      <div class="item-header">
        <div class="site-avatar" style="background:#7c3aed;">📝</div>
        <div class="item-meta">
          <div class="item-title">${escapeHtml(n.title)}</div>
          <div class="item-sub">Encrypted note</div>
        </div>
        <button class="btn danger sm btn-del" title="Delete">✕</button>
      </div>
      <div class="item-actions">
        <button class="btn sm btn-copy">Copy Content</button>
      </div>
    `;
    card.querySelector('.btn-copy').onclick = () => {
      navigator.clipboard.writeText(n.body);
      showToast('Note copied to clipboard.');
    };
    card.querySelector('.btn-del').onclick = async () => {
      if (!confirm(`Delete note "${n.title}"?`)) return;
      vaultData.notes = vaultData.notes.filter((x) => x.id !== n.id);
      await saveVault();
      renderNotes();
      showToast('Note deleted.');
    };
    grid.appendChild(card);
  }
}

// --- PUBLIC OWNER NOTE ---
document.getElementById('btn-save-public-note').addEventListener('click', async () => {
  try {
    const ok = await verifyDriveAccessible(safeDriveHandle);
    if (!ok) {
      lockVault();
      showToast('USB disconnected! Vault locked.');
      return;
    }
    const text = document.getElementById('public-note-input').value.trim();
    currentManifest = JSON.parse(await readTextFile(safeDriveHandle, 'manifest.json'));
    currentManifest.publicNote = text;
    await writeTextFile(safeDriveHandle, 'manifest.json', JSON.stringify(currentManifest, null, 2));
    showToast('Public owner note saved to USB.');
  } catch {
    showToast('Failed to save public note.');
  }
});

// --- MULTIPLE FINGERPRINTS ---
async function refreshBiometricSettingsUI() {
  const supported = await isBiometricSupported();
  const list = await loadUsbBioRecords();
  const btnAdd = document.getElementById('btn-add-bio');
  const btnClear = document.getElementById('btn-clear-bio');
  const container = document.getElementById('bio-list');
  container.innerHTML = '';

  if (!supported) {
    showBanner('bio-status', 'No platform fingerprint/biometric sensor detected on this device/browser.', 'error');
    btnAdd.classList.add('hidden');
    btnClear.classList.add('hidden');
    return;
  }

  btnAdd.classList.remove('hidden');
  if (list.length > 0) {
    showBanner('bio-status', `${list.length} fingerprint(s) registered on this device.`, 'success');
    btnClear.classList.remove('hidden');
  } else {
    showBanner('bio-status', 'No fingerprints registered yet. Add one below for quick unlock.');
    btnClear.classList.add('hidden');
  }

  for (const rec of list) {
    const row = document.createElement('div');
    row.className = 'bio-row';
    row.innerHTML = `
      <div>
        <strong>👆 ${escapeHtml(rec.label)}</strong>
        <div style="font-size:11.5px; color:var(--text-muted);">Added ${new Date(rec.createdAt).toLocaleDateString()}</div>
      </div>
      <button class="btn danger sm btn-rm">Remove</button>
    `;
    row.querySelector('.btn-rm').onclick = async () => {
      const updated = (await loadUsbBioRecords()).filter((x) => x.id !== rec.id);
      await saveUsbBioRecords(updated);
      await refreshBiometricSettingsUI();
      showToast(`Removed "${rec.label}".`);
    };
    container.appendChild(row);
  }
}

document.getElementById('btn-add-bio').addEventListener('click', async () => {
  try {
    const labelInput = document.getElementById('bio-label-input');
    const currentList = await loadUsbBioRecords();
    const label = labelInput.value.trim() || `Fingerprint ${currentList.length + 1}`;
    const credentialId = await registerBiometricCredential(label);
    const wrappedKey = await exportKeyRaw(cryptoKey);

    currentList.push({
      id: crypto.randomUUID(),
      label,
      credentialId,
      wrappedKey,
      createdAt: new Date().toISOString()
    });
    await saveUsbBioRecords(currentList);
    labelInput.value = '';
    await refreshBiometricSettingsUI();
    showToast(`Added "${label}"!`);
  } catch {
    showToast('Fingerprint registration canceled or failed.');
  }
});

document.getElementById('btn-clear-bio').addEventListener('click', async () => {
  if (!confirm('Remove all registered fingerprints on this device?')) return;
  await clearUsbBioRecords();
  await refreshBiometricSettingsUI();
  showToast('All fingerprints removed.');
});

// --- LOCK & DISCONNECT ---
function lockVault() {
  cryptoKey = null;
  vaultData = { entries: [], files: [], notes: [] };
  syncBackgroundVault();
  if (safeDriveHandle) {
    routeAfterUsbReady();
  } else {
    showScreen('connect');
  }
}

document.getElementById('btn-lock').addEventListener('click', () => {
  lockVault();
  showToast('Vault locked.');
});

document.getElementById('btn-disconnect').addEventListener('click', async () => {
  cryptoKey = null;
  vaultData = { entries: [], files: [], notes: [] };
  rootHandle = null;
  safeDriveHandle = null;
  syncBackgroundVault();
  await clearUsbHandle();
  document.getElementById('btn-reconnect-usb').classList.add('hidden');
  showScreen('connect');
  showToast('USB disconnected.');
});

// Helpers
function pickColor(str) {
  const palette = ['#2563eb', '#0891b2', '#059669', '#d97706', '#dc2626', '#7c3aed', '#4f46e5', '#db2777'];
  let hash = 0;
  for (let i = 0; i < str.length; i++) hash = str.charCodeAt(i) + ((hash << 5) - hash);
  return palette[Math.abs(hash) % palette.length];
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (m) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[m]);
}

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}


// Auto-check USB presence every 3 seconds while unlocked
setInterval(async () => {
  if (!cryptoKey || !safeDriveHandle) return;
  const ok = await verifyDriveAccessible(safeDriveHandle);
  if (!ok) {
    lockVault();
    showToast('USB removed! Vault locked.');
  }
}, 3000);


if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  });
}
