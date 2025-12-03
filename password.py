#!/usr/bin/env python3
"""
PyPassword Generator – Secure, Beautiful, Responsible
"""
import json
import os
import random
import secrets
import string
import sys
import time
import threading
import math
from pathlib import Path
from prompt_toolkit import PromptSession
from prompt_toolkit.validation import Validator, ValidationError
from prompt_toolkit.styles import Style

try:
    import pyperclip
    HAS_CLIPBOARD = True
except ImportError:
    HAS_CLIPBOARD = False

try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    import base64
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

# =============================================================================
# Configuration & Styling
# =============================================================================
USE_ANIMATION = True  # Default to showing the animation
PBKDF2_ITERATIONS = 600000  # OWASP recommendation for PBKDF2-HMAC-SHA256 (as of late 2023)
CLIPBOARD_CLEAR_DELAY = 30  # Seconds
secure_random = random.SystemRandom()
COLORS = {
    "header": "\033[1;36m",
    "letters": "\033[1;34m",
    "symbols": "\033[1;31m",
    "numbers": "\033[1;32m",
    "success": "\033[1;92m",
    "warning": "\033[1;91m",
    "reset": "\033[0m",
}

style = Style.from_dict({
    'prompt': 'bold cyan',
    'header': 'fg:#00ffff bold',
    'letters': 'fg:#0000ff bold',
    'symbols': 'fg:#ff0000 bold',
    'numbers': 'fg:#00ff00 bold',
    'warning': 'fg:#ff4444 bold',
})

integer_session = PromptSession()
text_session = PromptSession()

def typewrite(text: str = "", delay: float = 0.03, end: str = "\n"):
    for char in text:
        sys.stdout.write(char)
        sys.stdout.flush()
        time.sleep(delay)
    sys.stdout.write(end)
    sys.stdout.flush()


# =============================================================================
# TRIPLE ANIMATED PROGRESS BARS (Red → Yellow → Green, different speeds)
# =============================================================================
def triple_progress_bars(duration: float = 1.9):
    stop_event = threading.Event()
    width = 40

    bars = [
        {"name": "Entropy Collection ", "color": "\033[1;94m", "speed": 1.4},  # Fast - Bright Blue
        {"name": "Quantum Mixing     ", "color": "\033[1;92m", "speed": 1.0},  # Medium - Bright Green
        {"name": "Final Hardening    ", "color": "\033[1;91m", "speed": 0.65}, # Slow - Bright Red
    ]

    def animate(bar_info, line):
        pos = 0.0
        while not stop_event.is_set() and pos <= 100:
            filled = int(width * (pos / 100))
            bar = "█" * filled + "░" * (width - filled)
            percentage = int(pos)
            text = f"  {bar_info['color']}{bar_info['name']}: {bar}{COLORS['reset']} {percentage:3}%"
            sys.stdout.write(f"\033[{line};1H{text}\033[K")
            sys.stdout.flush()
            time.sleep(0.02)
            pos += bar_info["speed"]

        # Final 100% state
        final = "█" * width
        sys.stdout.write(f"\033[{line};1H  {bar_info['color']}{bar_info['name']}: {final}{COLORS['reset']} 100%\033[K\n")
        sys.stdout.flush()

    print(f"\n{COLORS['header']}Generating cryptographically secure password...{COLORS['reset']}\n")

    threads = []
    for i, bar in enumerate(bars, start=3):  # Start printing from line 3
        t = threading.Thread(target=animate, args=(bar, i), daemon=True)
        t.start()
        threads.append(t)

    time.sleep(duration)
    stop_event.set()
    time.sleep(0.15)  # Let threads finish drawing 100%
    print()  # Clean separation


# =============================================================================
# Validators
# =============================================================================
class IntegerValidator(Validator):
    def __init__(self, min_value: int = 0):
        self.min_value = min_value
    def validate(self, document):
        text = document.text.strip()
        if not text:
            return
        if not text.isdigit():
            raise ValidationError(message="Must be a whole number")
        if int(text) < self.min_value:
            raise ValidationError(message=f"Must be ≥ {self.min_value}")

class SafeTextValidator(Validator):
    DANGEROUS = ('=', '+', '-', '@', '|')
    def validate(self, document):
        text = document.text
        if text and text[0] in self.DANGEROUS:
            raise ValidationError(message="Cannot start with = + - @ | (blocks Excel formulas)")
        if any(ord(c) < 32 for c in text):
            raise ValidationError(message="No control characters allowed")

def sanitize(text: str) -> str:
    if not text:
        return ""
    text = ''.join(c for c in text if ord(c) >= 32)
    return ' '.join(text.split())

# =============================================================================
# Core Password Generator
# =============================================================================
class PasswordGenerator:
    def __init__(self):
        self.letters = string.ascii_letters
        self.symbols = string.punctuation
        self.numbers = string.digits
        self.all_chars = self.letters + self.symbols + self.numbers

    def generate(self, length: int, min_letters: int, min_symbols: int, min_numbers: int) -> str:
        if length < 1:
            raise ValueError("Length must be ≥ 1")
        required = min_letters + min_symbols + min_numbers
        if required > length:
            raise ValueError(f"Required chars ({required}) > length ({length})")

        password = (
            [secrets.choice(self.letters) for _ in range(min_letters)] +
            [secrets.choice(self.symbols) for _ in range(min_symbols)] +
            [secrets.choice(self.numbers) for _ in range(min_numbers)]
        )
        password.extend(secrets.choice(self.all_chars) for _ in range(length - len(password)))
        secure_random.shuffle(password)
        return ''.join(password)

    @staticmethod
    def composition(password: str) -> dict:
        return {
            "letters": sum(c in string.ascii_letters for c in password),
            "symbols": sum(c in string.punctuation for c in password),
            "numbers": sum(c in string.digits for c in password),
        }

    @staticmethod
    def colored(password: str) -> str:
        parts = []
        last_color = None
        for c in password:
            if c.isalpha():
                color = COLORS["letters"]
            elif c in string.punctuation:
                color = COLORS["symbols"]
            elif c.isdigit():
                color = COLORS["numbers"]
            else:
                color = COLORS["reset"]

            if color != last_color:
                parts.append(color)
            last_color = color
            parts.append(c)

        if parts:
            parts.append(COLORS["reset"])
        return ''.join(parts)

    @staticmethod
    def get_strength(password: str) -> dict:
        """Calculates password entropy and returns a strength rating."""
        length = len(password)
        if length == 0:
            return {"entropy": 0, "label": "N/A", "color": COLORS["warning"]}

        # Calculate the size of the character pool
        pool_size = 0
        if any(c in string.ascii_lowercase for c in password):
            pool_size += 26
        if any(c in string.ascii_uppercase for c in password):
            pool_size += 26
        if any(c in string.digits for c in password):
            pool_size += 10
        if any(c in string.punctuation for c in password):
            pool_size += 32
        
        if pool_size == 0:
            pool_size = 94 # Fallback for unknown characters

        entropy = length * math.log2(pool_size)

        if entropy < 40:
            label, color = "Very Weak", COLORS["warning"]
        elif entropy < 60:
            label, color = "Weak", COLORS["warning"]
        elif entropy < 80:
            label, color = "Moderate", COLORS["symbols"] # Red-ish
        elif entropy < 120:
            label, color = "Strong", COLORS["success"]
        else:
            label, color = "Very Strong", COLORS["success"]

        return {"entropy": round(entropy, 1), "label": label, "color": color}


generator = PasswordGenerator()

# =============================================================================
# Input Helpers
# =============================================================================
def _prompt_parts(text: str, default: str | None = None) -> list:
    parts = [('class:header', text)]
    parts.append(('', ': '))
    return parts

def get_int(prompt: str, min_value: int = 0, default: int | None = None) -> int:
    validator = IntegerValidator(min_value)
    while True:
        result = integer_session.prompt(
            _prompt_parts(prompt, str(default) if default is not None else None),
            validator=validator,
            style=style,
        )
        if result == "" and default is not None:
            return default
        try:
            val = int(result)
            if val >= min_value:
                return val
        except ValueError:
            pass
        typewrite(f"{COLORS['warning']}Invalid number. Try again.{COLORS['reset']}")

def get_text(prompt: str, default: str | None = None, required: bool = True, is_password=False) -> str:
    validator = SafeTextValidator()
    while True:
        raw = text_session.prompt(
            _prompt_parts(prompt, default),
            validator=validator,
            style=style,
            is_password=is_password
        ).strip()
        if not raw and default is not None:
            return default
        cleaned = sanitize(raw)
        if required and not cleaned:
            typewrite(f"{COLORS['warning']}This field is required.{COLORS['reset']}")
            continue
        return cleaned

def ask_yes_no(prompt: str, default_yes: bool = True) -> bool:
    default = "y" if default_yes else "n"
    while True:
        ans = text_session.prompt(
            _prompt_parts(prompt, default),
            style=style,
        ).strip().lower()
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False
        if ans == "" and default_yes:
            return True
        if ans == "" and not default_yes:
            return False
        typewrite(f"{COLORS['warning']}Please answer y or n.{COLORS['reset']}")

def copy_to_clipboard(text: str, clear_delay: int):
    pyperclip.copy(text)
    typewrite(f"\n{COLORS['success']}Copied to clipboard! It will be cleared in {clear_delay} seconds.{COLORS['reset']}")
    
    def clear_clipboard():
        time.sleep(clear_delay)
        pyperclip.copy("")
        typewrite(f"\n{COLORS['warning']}Clipboard cleared.{COLORS['reset']}")

    clear_thread = threading.Thread(target=clear_clipboard, daemon=True)
    clear_thread.start()

# =============================================================================
# Profile Management & Storage
# =============================================================================
PROFILES_FILE = Path("profiles.json")


def load_profiles() -> dict:
    if not PROFILES_FILE.exists():
        return {"profiles": {}}
    try:
        with PROFILES_FILE.open("r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, FileNotFoundError):
        return {"profiles": {}}

def save_profiles(data: dict):
    with PROFILES_FILE.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def get_master_password(prompt: str) -> str:
    # WARNING: For demonstration purposes, password input is visible.
    # In a production environment, 'is_password=True' should be used for security.
    return text_session.prompt(
        _prompt_parts(prompt),
        is_password=True, # Mask password input for security
        style=style,
    )

def create_profile():
    typewrite(f"\n{COLORS['header']}Create New Profile{COLORS['reset']}")
    profiles = load_profiles()
    
    while True:
        profile_name = get_text("Enter a profile name", required=True)
        if profile_name in profiles["profiles"]:
            typewrite(f"{COLORS['warning']}Profile '{profile_name}' already exists. Please choose another name.{COLORS['reset']}")
        else:
            break

    while True:
        master_password = get_master_password("Enter a master password")
        reentered_password = get_master_password("Re-enter master password")
        if master_password == reentered_password:
            break
        else:
            typewrite(f"{COLORS['warning']}Passwords do not match. Please try again.{COLORS['reset']}")

    salt = os.urandom(16)
    
    # Hash the master password for verification using the cryptography backend
    kdf_hasher = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    password_hash = kdf_hasher.derive(master_password.encode('utf-8'))

    # New model: Generate a dedicated key for the profile's contents.
    # This profile_key is then encrypted with a key derived from the master password.
    profile_key = Fernet.generate_key()
    master_key = derive_key(master_password, salt)
    encrypted_profile_key = Fernet(master_key).encrypt(profile_key)

    profiles["profiles"][profile_name] = {
        "salt": salt.hex(),
        "master_password_hash": password_hash.hex(),
        "encrypted_profile_key": encrypted_profile_key.decode('utf-8'),
        "passwords": {}
    }
    save_profiles(profiles)

    # --- CRITICAL WARNING ---
    typewrite(f"\n{COLORS['warning']}{'='*60}")
    typewrite(f"{COLORS['warning']}IMPORTANT: Your new profile has been created.")
    typewrite(f"{COLORS['warning']}The encryption key is protected by your master password.")
    typewrite(f"{COLORS['warning']}If you forget or change your master password, all passwords")
    typewrite(f"{COLORS['warning']}stored in this profile will be PERMANENTLY UNRECOVERABLE.")
    typewrite(f"{COLORS['warning']}{'='*60}{COLORS['reset']}\n")
    
    typewrite(f"{COLORS['success']}Profile '{profile_name}' created successfully!{COLORS['reset']}\n")
    return profile_name

def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

def login() -> tuple[str, "Fernet"] | None:
    typewrite(f"\n{COLORS['header']}Login to Profile{COLORS['reset']}")
    profiles = load_profiles()
    if not profiles["profiles"]:
        typewrite(f"{COLORS['warning']}No profiles found. Please create a profile first.{COLORS['reset']}")
        return None

    profile_name = get_text("Enter your profile name", required=True)
    if profile_name not in profiles["profiles"]:
        typewrite(f"{COLORS['warning']}Profile '{profile_name}' not found.{COLORS['reset']}")
        return None

    profile = profiles["profiles"][profile_name]
    salt = bytes.fromhex(profile["salt"])
    stored_hash = profile["master_password_hash"]

    for attempt in range(3):
        master_password = get_master_password("Enter your master password")
        
        # Hash the entered password for verification using the cryptography backend
        kdf_hasher = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
        )
        password_hash = kdf_hasher.derive(master_password.encode('utf-8')).hex()
        if secrets.compare_digest(password_hash, stored_hash):
            typewrite(f"{COLORS['success']}Login successful! Welcome, {profile_name}.{COLORS['reset']}\n")

            # Handle profiles made with the old vs. new key system
            if "encrypted_profile_key" not in profile:
                typewrite(f"{COLORS['warning']}This profile uses an outdated and insecure format.")
                typewrite(f"{COLORS['warning']}Please create a new profile to use the updated security features.")
                return None

            # New model: Decrypt the stored profile_key to use for this session.
            try:
                master_key = derive_key(master_password, salt)
                encrypted_profile_key = profile["encrypted_profile_key"].encode('utf-8')
                profile_key = Fernet(master_key).decrypt(encrypted_profile_key)
                return profile_name, Fernet(profile_key)
            except Exception:
                # This can happen if the master password is correct but the key is corrupt
                # or if the salt/derivation has changed, which is a possibility.
                typewrite(f"{COLORS['warning']}Could not decrypt profile key. Profile may be corrupt.{COLORS['reset']}")
                return None
        else:
            typewrite(f"{COLORS['warning']}Incorrect password. Please try again. ({2 - attempt} attempts remaining){COLORS['reset']}")
    
    typewrite(f"{COLORS['warning']}Login failed. Too many incorrect attempts.{COLORS['reset']}")
    return None

def password_generator_loop(profile_name: str, fernet: Fernet):
    while True:
        # Inner loop to handle password regeneration if strength is low
        while True:
            print(f"{COLORS['header']}Password Settings{COLORS['reset']}")
            length = get_int("Total length", min_value=4, default=20)
            print(f"\n{COLORS['header']}Minimum Requirements{COLORS['reset']} (0 = no minimum)")
            min_letters = get_int(" Letters (A-Za-z)", min_value=0, default=4)
            min_symbols = get_int(" Symbols (!@#$ etc.)", min_value=0, default=3)
            min_numbers = get_int(" Numbers (0-9)", min_value=0, default=3)

            if min_letters + min_symbols + min_numbers > length:
                typewrite(f"{COLORS['warning']}Too many required characters! Please adjust settings.{COLORS['reset']}\n")
                continue

            os.system('cls' if os.name == 'nt' else 'clear')

            if USE_ANIMATION:
                triple_progress_bars(duration=1.9)
            else:
                print(f"\n{COLORS['header']}Generating cryptographically secure password...{COLORS['reset']}\n")
                time.sleep(0.5)
            
            password = generator.generate(length, min_letters, min_symbols, min_numbers)
            strength = generator.get_strength(password)

            print(f"{COLORS['header']}Your Secure Password{COLORS['reset']}")
            print("─" * 60)
            print(f" {generator.colored(password)}")
            print("─" * 60)

            comp = generator.composition(password)
            strength_text = f"{strength['color']}Strength: {strength['label']} ({strength['entropy']} bits){COLORS['reset']}"
            print(f"Length: {len(password)} │ Composition: {comp['letters']}L, {comp['numbers']}N, {comp['symbols']}S │ {strength_text}")

            if strength['entropy'] < 80: # Threshold for 'Strong'
                typewrite(f"\n{COLORS['warning']}This password is only {strength['label']}. For better security, aim for 'Strong' or higher.")
                typewrite("Suggestions: Increase the total length to 16+ characters or increase the minimums for each character type.")
                if ask_yes_no("\nWould you like to generate a new, stronger password?", default_yes=True):
                    print("\n" + "—" * 60 + "\n")
                    continue # Restart the inner loop to re-enter settings
            
            break # Exit inner loop if password is strong enough or user accepts it

        if HAS_CLIPBOARD:
            copy_to_clipboard(password, CLIPBOARD_CLEAR_DELAY)

        if ask_yes_no("\nSave this password? [y/n]", default_yes=True):
            site = get_text("Site/App name (e.g. gmail.com, Netflix)", required=True)
            username = get_text("Username or Email", required=True)
            
            profiles = load_profiles()
            encrypted_password = fernet.encrypt(password.encode('utf-8')).decode('utf-8')
            profiles["profiles"][profile_name]["passwords"][site] = {
                "username": username,
                "password": encrypted_password
            }
            save_profiles(profiles)
            typewrite(f"{COLORS['success']}Password for {site} saved to profile '{profile_name}'.{COLORS['reset']}")

        if not ask_yes_no("\nGenerate another password? [y/n]", default_yes=True):
            break
        else:
            print("\n" + "—" * 60 + "\n")

def view_passwords(profile_name: str, fernet: Fernet):
    typewrite(f"\n{COLORS['header']}Saved Passwords for {profile_name}{COLORS['reset']}")
    profiles = load_profiles()
    passwords = profiles["profiles"][profile_name]["passwords"]

    if not passwords:
        typewrite(f"{COLORS['warning']}No passwords saved for this profile.{COLORS['reset']}")
        return

    sites = list(passwords.keys())
    for i, site in enumerate(sites):
        typewrite(f"{i+1}. {site}")

    while True:
        choice = get_int("Enter the number of the site to view (or 0 to go back)", min_value=0, default=0)
        if choice == 0:
            break
        
        try:
            site = sites[choice - 1]
            data = passwords[site]
            decrypted_password = fernet.decrypt(data['password'].encode('utf-8')).decode('utf-8')
            print(f"\nSite: {site}")
            print(f"  Username: {data['username']}")
            print(f"  Password: {generator.colored(decrypted_password)}")
            if HAS_CLIPBOARD:
                if ask_yes_no("\nCopy password to clipboard?", default_yes=True):
                    copy_to_clipboard(decrypted_password, CLIPBOARD_CLEAR_DELAY)
        except IndexError:
            typewrite(f"{COLORS['warning']}Invalid number. Please try again.{COLORS['reset']}")
        except Exception as e:
            print(f"\nSite: {site}")
            print(f"  Username: {data['username']}")
            print(f"  Password: {COLORS['warning']}Could not decrypt password. Maybe master password has changed?{COLORS['reset']}")

def handle_logged_out_menu():
    """Displays and handles the menu for a logged-out user."""
    typewrite(f"\n{COLORS['header']}Main Menu{COLORS['reset']}")
    typewrite("1. Login    2 Create profile    3. Quit")
    choice = get_text("Please enter your choice (1-3)", default="1").lower()

    if choice == '1' or choice == 'l':
        return login()  # Returns tuple or None
    elif choice == '2' or choice == 'c':
        profile_name = create_profile()
        if profile_name:
            typewrite("Please login to your new profile.")
        return None  # No login result, so loop continues
    elif choice == '3' or choice == 'q':
        return 'quit'  # Signal to quit
    else:
        typewrite(f"{COLORS['warning']}Invalid choice. Please try again.{COLORS['reset']}")
        return None  # No login result, so loop continues


def handle_logged_in_menu(profile_name: str, fernet: "Fernet"):
    """Displays and handles the menu for a logged-in user."""
    while True:
        typewrite(f"\n{COLORS['header']}Logged in as: {profile_name}{COLORS['reset']}")
        typewrite("1. Generate a new password")
        typewrite("2. View saved passwords")
        typewrite("3. Logout")
        choice = get_text("Please enter your choice (1-3)", default="1").lower()

        if choice == '1' or choice == 'g':
            password_generator_loop(profile_name, fernet)
        elif choice == '2' or choice == 'v':
            view_passwords(profile_name, fernet)
        elif choice == '3' or choice == 'l':
            typewrite(f"\n{COLORS['success']}Logged out successfully.{COLORS['reset']}")
            break  # Exit the loop to logout
        else:
            typewrite(f"{COLORS['warning']}Invalid choice. Please try again.{COLORS['reset']}")


def main_menu():
    typewrite(f"{COLORS['header']}{'='*56}")
    typewrite(" Welcome to PyPassword Generator! ")
    typewrite(" Secure • Beautiful • Responsible ")
    typewrite(f"{COLORS['header']}{'='*56}{COLORS['reset']}\n")

    if not HAS_CRYPTO:
        typewrite(f"{COLORS['warning']}Cryptography library not found.{COLORS['reset']}")
        typewrite("Please install it with: pip install cryptography")
        return

    active_profile = None
    fernet_key = None
    while True:
        if not active_profile:
            result = handle_logged_out_menu()
            if result == 'quit':
                break
            elif result:  # This will be the (profile, key) tuple
                active_profile, fernet_key = result
            continue
        
        if active_profile and fernet_key:
            handle_logged_in_menu(active_profile, fernet_key)
            # After returning from handle_logged_in_menu, the user is logged out.
            active_profile = None
            fernet_key = None


    print(f"\n{COLORS['header']}Stay safe out there! Never reuse passwords.{COLORS['reset']}\n")
    print(f"{COLORS['header']}This is a personal tool. Consider using a real password manager like Bitwarden or 1Password.{COLORS['reset']}")


# =============================================================================
# Main Loop
# =============================================================================
def main():
    import argparse
    parser = argparse.ArgumentParser(description="PyPassword Generator")
    parser.add_argument('--no-animation', action='store_true', help='Disable animations')
    parser.add_argument('--length', type=int, default=20, help='Length of the password')
    parser.add_argument('--min-letters', type=int, default=4, help='Minimum number of letters')
    parser.add_argument('--min-symbols', type=int, default=3, help='Minimum number of symbols')
    parser.add_argument('--min-numbers', type=int, default=3, help='Minimum number of numbers')
    parser.add_argument('--generate', action='store_true', help='Generate a password non-interactively')
    args = parser.parse_args()

    global USE_ANIMATION
    if args.no_animation:
        USE_ANIMATION = False
    
    if args.generate:
        password = generator.generate(args.length, args.min_letters, args.min_symbols, args.min_numbers)
        print(f"Generated Password: {password}")
        if HAS_CLIPBOARD:
            copy_to_clipboard(password, CLIPBOARD_CLEAR_DELAY)
    else:
        main_menu()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        typewrite(f"\n\n{COLORS['warning']}Goodbye!{COLORS['reset']}\n")
    except Exception as e:
        typewrite(f"\n{COLORS['warning']}Error: {e}{COLORS['reset']}\n")