# File Protection Utility

A command-line Python file encryption and decryption utility built with `cryptography` (`PBKDF2HMAC` with SHA-256 and `Fernet`).

> **Note:** No passwords or cryptographic keys are hardcoded in the source code, and no private personal files are included in this repository.

---

## How It Works

1. **Key Derivation (`PBKDF2HMAC`):** When encrypting a file, the utility generates a random **16-byte salt** (`os.urandom(16)`) and derives a 32-byte key from the user's password using **PBKDF2-HMAC-SHA256** with **600,000 iterations**, encoded as URL-safe base64 for Fernet.
2. **Authenticated Encryption (`Fernet`):** The derived key encrypts the file bytes using Fernet (AES-128-CBC with HMAC-SHA256 authentication).
3. **Salt Storage:** The 16-byte salt is prepended directly to the encrypted payload (`salt + ciphertext`) so it can be read back during decryption without storing secrets in code.
4. **Wrong Password Protection:** During decryption, `Fernet.decrypt()` catches `InvalidToken` if the password is wrong or data is tampered with, prints a clear error message, and exits **without creating an output file**.

---

## How to Run

1. Install dependencies:
   ```bash
   pip install cryptography