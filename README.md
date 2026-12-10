# agent-32char-password-generator

Cryptographically secure **32-character password generator** designed for AI agents.

The generated password is **never returned in plaintext**. It is hybrid-encrypted with the agent's RSA public key (AES-256-GCM for the password + RSA-OAEP to protect the AES key). Only the agent holding the corresponding private key can decrypt and see the password.

## Features

- CSPRNG via Python `secrets` module
- Guaranteed mix of uppercase, lowercase, digits, and symbols
- Hybrid public-key encryption (only the agent can decrypt)
- Simple CLI and importable library
- Zero external services required

## Installation

```bash
git clone https://github.com/maximusmaximus/agent-32char-password-generator.git
cd agent-32char-password-generator
pip install -r requirements.txt
```

## Usage (CLI)

1. Agent generates an RSA keypair (2048+ bits recommended).
2. Provide the public key (PEM).
3. Receive the encrypted password package.

```bash
python password_generator.py --public-key agent_public.pem
```

Or pass the PEM string directly.

Output example:
```json
{
  "encrypted_password": "eyJlbmNyeXB0ZWRfYWVzX2tleSI6ICIuLi4iLCAibm9uY2UiOiAiLi4uIiwgImNpcGhlcnRleHQiOiAiLi4uIiwgImxlbmd0aCI6IDMyLCAiYWxnb3JpdGhtIjogIkFFUy0yNTYtR0NNICsgUlNBLU9BRVAtU0hBMjU2In0=",
  "length": 32,
  "note": "Decrypt with your private key using the provided decryption example. Only you can see the plaintext."
}
```

## Decrypting (Agent Side)

```python
import base64
import json
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def decrypt_password(encrypted_b64: str, private_key_pem: str) -> str:
    package = json.loads(base64.b64decode(encrypted_b64))
    private_key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)

    encrypted_aes_key = base64.b64decode(package["encrypted_aes_key"])
    aes_key = private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    nonce = base64.b64decode(package["nonce"])
    ciphertext = base64.b64decode(package["ciphertext"])
    aesgcm = AESGCM(aes_key)
    password = aesgcm.decrypt(nonce, ciphertext, None)
    return password.decode("utf-8")
```

## For AI Agents

Agents can:
1. Generate an RSA keypair locally.
2. Call this tool / script with their public key.
3. Receive only the ciphertext.
4. Decrypt privately — the plaintext never appears in logs, context, or responses that others can see.

### Example Function Schema (for tool calling)

```json
{
  "name": "generate_encrypted_password",
  "description": "Generate a secure 32-character password encrypted with the caller's public key so only the agent can decrypt it",
  "parameters": {
    "type": "object",
    "properties": {
      "public_key_pem": {
        "type": "string",
        "description": "RSA public key in PEM format"
      },
      "length": {
        "type": "integer",
        "default": 32,
        "description": "Password length (default 32)"
      }
    },
    "required": ["public_key_pem"]
  }
}
```

## Security Notes

- Uses OS CSPRNG via `secrets`.
- Hybrid encryption: even if the RSA key is large, the password is protected by AES-256-GCM.
- Public key must be RSA (OAEP-SHA256).
- Never log the plaintext.
- Recommend 2048-bit or stronger RSA keys.

## License

MIT
