# SecureVault: Hybrid File Encryption System Using AES-256 and RSA-2048

Subject: Cryptography & Network Security
Team Lead: Tanmay Sehgal
Team Members: Krishna Kumar, Sohali Prakash Pathak, Animesh Jha, Divyanshu Raj
Batch 13, B.Tech CSE (Cybersecurity)

## What it does
Encrypts any file with a random AES-256-GCM key, then locks that key with the
receiver's RSA-2048 public key (OAEP). Output is one `.svault` package.
Only the matching private key can decrypt it. Includes a full-screen dashboard
and an Attack Lab (wrong key, tampering, entropy, SHA-256 integrity tests).

## Requirements
- Python 3.9+
- `pip install -r requirements.txt`   (installs the `cryptography` library)
- Tkinter (included with Python on Windows/macOS; Linux: `sudo apt install python3-tk`)

## Run
    python securevault.py

## How to use
1. Generate Keys  -> choose a folder; saves securevault_public.pem and securevault_private.pem
2. Encrypt        -> pick a file (try secret_message.txt) + public key -> creates a .svault file
3. Decrypt        -> pick the .svault file + private key -> restores the original file
4. Attack Lab     -> click "Run Security Tests" (expected result: 6/6 passed)

## Files
- securevault.py      : complete source code (crypto core, GUI, Attack Lab)
- requirements.txt    : Python dependency
- secret_message.txt  : sample file for testing

Keep the private key (.pem) secret. F11 = full screen, Esc = exit full screen.
