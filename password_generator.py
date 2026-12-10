#!/usr/bin/env python3
"""
Secure 32-character password generator for AI agents.
Generates a cryptographically secure password and encrypts it with the agent's public key
using hybrid encryption (AES-GCM + RSA-OAEP) so only the agent (private key holder) can decrypt it.
"""

import secrets
import string
import base64
import json
import os
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_password(length: int = 32) -> str:
    """Generate a cryptographically secure random password."""
    alphabet = string.ascii_letters + string.digits + string.punctuation
    # Ensure at least one of each category for strength
    password = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(string.punctuation),
    ]
    password += [secrets.choice(alphabet) for _ in range(length - 4)]
    secrets.SystemRandom().shuffle(password)
    return "".join(password)


def encrypt_password(password: str, public_key_pem: str) -> str:
    """
    Hybrid encrypt the password with the provided RSA public key (PEM format).
    Returns a base64-encoded JSON package containing the encrypted AES key, nonce, and ciphertext.
    Only the corresponding private key can decrypt this.
    """
    public_key = serialization.load_pem_public_key(public_key_pem.encode())

    # Generate random AES-256 key
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, password.encode("utf-8"), None)

    # Encrypt the AES key with RSA-OAEP
    encrypted_aes_key = public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    package = {
        "encrypted_aes_key": base64.b64encode(encrypted_aes_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "length": len(password),
        "algorithm": "AES-256-GCM + RSA-OAEP-SHA256",
    }
    return base64.b64encode(json.dumps(package).encode("utf-8")).decode("ascii")


def generate_and_encrypt(public_key_pem: str, length: int = 32) -> dict:
    """Generate a 32-char password and return it encrypted for the agent."""
    password = generate_password(length)
    encrypted = encrypt_password(password, public_key_pem)
    return {
        "encrypted_password": encrypted,
        "length": length,
        "note": "Decrypt with your private key using the provided decryption example. Only you can see the plaintext.",
    }


if __name__ == "__main__":
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Generate and encrypt a 32-char password for an AI agent")
    parser.add_argument("--public-key", required=True, help="Path to PEM public key file or PEM string")
    parser.add_argument("--length", type=int, default=32, help="Password length (default 32)")
    args = parser.parse_args()

    pem = args.public_key
    if os.path.exists(pem):
        with open(pem, "r") as f:
            pem = f.read()

    result = generate_and_encrypt(pem, args.length)
    print(json.dumps(result, indent=2))
