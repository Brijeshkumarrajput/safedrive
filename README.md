# SafeDrive Web App (GitHub Pages Ready)

A client-side, zero-server web app for your USB-backed `.safedrive/` encrypted vault. Everything runs locally in your browser using the Web Crypto API and File System Access API.

## Files Included
- `index.html` — Main full-page dashboard
- `app.js` — Vault logic (USB, passwords + edit, files, notes, public owner note, multi-fingerprint)
- `crypto.js` — AES-256-GCM + PBKDF2-SHA256 + WebAuthn
- `fs.js` — File System Access API helpers for `.safedrive/`
- `db.js` — IndexedDB handle/biometric storage
- `styles.css` — Clean light-mode UI
- `sw.js` & `site.webmanifest` — Offline PWA support

## How to Host on GitHub Pages
1. Create a new public repository on GitHub (e.g., `safedrive`).
2. Upload all files from this folder directly to the root of the repository (make sure `index.html` is at the top level).
3. Go to **Settings** → **Pages** in your repository.
4. Under **Build and deployment** → **Source**, select **Deploy from a branch**.
5. Choose branch **`main`** and folder **`/ (root)`**, then click **Save**.
6. Wait 1–2 minutes and open `https://<your-username>.github.io/safedrive/`.
