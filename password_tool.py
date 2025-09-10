#!/usr/bin/env python3
"""
Password Strength + Local Password Vault (init / verify / change)
Author: Rajib Das (Raj)

Modes now supported:
- analyze               -> check strength of any password
- hash                  -> generate SHA-256 or PBKDF2 hash
- init                  -> create/set a saved password in a local vault file
- verify                -> check a typed password against the saved one
- change                -> change the saved password (old -> new, with strength check)
"""

import argparse, getpass, json, math, os, re, secrets, string, sys
from dataclasses import dataclass, asdict
from hashlib import sha256, pbkdf2_hmac
from typing import Tuple

VAULT_FILE = "vault.json"   # stored in the current folder

COMMON_PASSWORDS = {
    "123456","password","123456789","12345","qwerty","abc123","football","letmein",
    "111111","dragon","baseball","admin","welcome","login","princess","qwerty123"
}

@dataclass
class Analysis:
    score_0_to_100: int
    rating: str
    entropy_bits: float
    length: int
    issues: list
    suggestions: list

def analyze_password(pw: str) -> Analysis:
    issues, suggestions = [], []
    length = len(pw)
    charset = 0
    if any(c.islower() for c in pw): charset += 26
    if any(c.isupper() for c in pw): charset += 26
    if any(c.isdigit() for c in pw): charset += 10
    if any(c in "!@#$%^&*()-_=+[]{};:'\",.<>/?\\|`~" for c in pw): charset += 30
    entropy = length * (0 if charset==0 else math.log2(charset))
    score = max(0, min(int(entropy/1.6), 100))

    if length < 8:
        score -= 30; issues.append("Too short."); suggestions.append("Use at least 12–16 chars.")
    elif length < 12:
        score -= 10; suggestions.append("Increase length to 12–16 chars.")

    if pw.lower() in COMMON_PASSWORDS:
        score -= 40; issues.append("Common password."); suggestions.append("Avoid common passwords.")

    if re.search(r"(.)\1\1", pw):
        score -= 10; issues.append("Triple repeats."); suggestions.append("Avoid aaa/111/etc.")

    rating = "Strong" if score>=85 else "Good" if score>=60 else "Weak" if score>=35 else "Very Weak"
    return Analysis(score, rating, round(entropy,2), length, issues, list(dict.fromkeys(suggestions)))

def pbkdf2_hash(pw: str, iterations: int = 200_000, salt: bytes | None = None) -> Tuple[str, str, int]:
    salt = salt or secrets.token_bytes(16)
    dk = pbkdf2_hmac("sha256", pw.encode("utf-8"), salt, iterations)
    return salt.hex(), dk.hex(), iterations

def verify_pbkdf2(pw: str, salt_hex: str, hash_hex: str, iterations: int) -> bool:
    salt = bytes.fromhex(salt_hex)
    _, candidate_hex, _ = pbkdf2_hash(pw, iterations, salt)
    return secrets.compare_digest(candidate_hex, hash_hex)

def load_vault() -> dict | None:
    if not os.path.exists(VAULT_FILE): return None
    with open(VAULT_FILE, "r", encoding="utf-8") as f:
        return json.load(f)

def save_vault(salt_hex: str, hash_hex: str, iterations: int):
    with open(VAULT_FILE, "w", encoding="utf-8") as f:
        json.dump({"salt": salt_hex, "hash": hash_hex, "iterations": iterations}, f, indent=2)

def cmd_analyze(pw: str | None, as_json: bool):
    pw = pw or getpass.getpass("Enter password: ")
    res = analyze_password(pw)
    print(json.dumps(asdict(res), indent=2) if as_json else
          f"Score: {res.score_0_to_100}/100 | Rating: {res.rating} | Entropy: {res.entropy_bits} bits\n"
          f"Issues: {', '.join(res.issues) if res.issues else 'None'}\n"
          f"Suggestions: {', '.join(res.suggestions) if res.suggestions else 'None'}")

def cmd_hash(pw: str | None, mode: str, iterations: int):
    pw = pw or getpass.getpass("Enter password: ")
    if mode == "sha256":
        print("SHA-256:", sha256(pw.encode()).hexdigest())
    else:
        salt_hex, hash_hex, it = pbkdf2_hash(pw, iterations)
        print(f"Mode: PBKDF2-HMAC-SHA256\nIterations: {it}\nSalt (hex): {salt_hex}\nHash (hex): {hash_hex}")

def cmd_init():
    if os.path.exists(VAULT_FILE):
        print("Vault already exists. Use 'change' to update the password."); return
    pw = getpass.getpass("Create new password: ")
    res = analyze_password(pw)
    if res.score_0_to_100 < 60:
        print("Password too weak. Suggestions:", ", ".join(res.suggestions) or "Make it longer/complex.")
        return
    salt_hex, hash_hex, it = pbkdf2_hash(pw)
    save_vault(salt_hex, hash_hex, it)
    print("Vault initialized. Password saved securely.")

def cmd_verify():
    vault = load_vault()
    if not vault:
        print("No vault found. Run 'init' first."); return
    pw = getpass.getpass("Enter password to verify: ")
    ok = verify_pbkdf2(pw, vault["salt"], vault["hash"], vault["iterations"])
    print("Correct ✅" if ok else "Incorrect ❌")

def cmd_change():
    vault = load_vault()
    if not vault:
        print("No vault found. Run 'init' first."); return
    old = getpass.getpass("Enter current password: ")
    if not verify_pbkdf2(old, vault["salt"], vault["hash"], vault["iterations"]):
        print("Current password is incorrect ❌"); return
    new = getpass.getpass("Enter new password: ")
    res = analyze_password(new)
    if res.score_0_to_100 < 60:
        print("New password too weak ❌. Suggestions:", ", ".join(res.suggestions) or "Use 12–16+ chars incl. symbols.")
        return
    salt_hex, hash_hex, it = pbkdf2_hash(new)
    save_vault(salt_hex, hash_hex, it)
    print("Password changed successfully ✅")

def main():
    p = argparse.ArgumentParser(description="Password tool + local vault")
    sub = p.add_subparsers(dest="cmd")

    pa = sub.add_parser("analyze"); pa.add_argument("-p","--password"); pa.add_argument("--json", action="store_true")
    ph = sub.add_parser("hash"); ph.add_argument("-p","--password"); ph.add_argument("-m","--mode",choices=["sha256","pbkdf2"],default="pbkdf2"); ph.add_argument("-i","--iterations",type=int,default=200_000)
    sub.add_parser("init")
    sub.add_parser("verify")
    sub.add_parser("change")

    args = p.parse_args()
    if args.cmd == "analyze":   cmd_analyze(args.password, args.json)
    elif args.cmd == "hash":    cmd_hash(args.password, args.mode, args.iterations)
    elif args.cmd == "init":    cmd_init()
    elif args.cmd == "verify":  cmd_verify()
    elif args.cmd == "change":  cmd_change()
    else:
        print("Examples:\n  py password_tool.py init\n  py password_tool.py verify\n  py password_tool.py change\n  py password_tool.py analyze -p \"S3cur3!Pass\"")
if __name__ == "__main__":
    main()
