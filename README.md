# PyPassword Generator

A secure, offline, terminal-based password generator and lightweight encrypted password manager written in Python.
Generates cryptographically strong passwords, displays real-time entropy calculation, colorful output, and optional local encrypted storage protected by a master password.
Ideal for users who want a fast, transparent, and fun tool without installing a full password manager.

## Features

- Cryptographically secure password generation (`secrets` module)
- Customizable length and minimum character types (letters, numbers, symbols)
- Password entropy calculation with strength rating
- Color-coded password display
- Animated progress bars (can be disabled)
- Optional clipboard copy with automatic clear after 30 seconds
- Local encrypted password storage using Fernet (AES-128) + PBKDF2-HMAC-SHA256 (600,000 iterations)
- Multiple profiles with individual master passwords
- Fully offline – no network activity
- Non-interactive mode via CLI arguments

## Requirements

```bash
pip install prompt-toolkit pyperclip cryptography
