#!/usr/bin/env python3
"""
Simple demonstration of working encryption/decryption
This shows how messages should actually be encrypted and decrypted
"""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
import base64

def generate_keypair():
    """Generate RSA keypair"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=4096,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key

def encrypt_message(message: str, recipient_public_key):
    """Encrypt message for recipient"""
    encrypted = recipient_public_key.encrypt(
        message.encode('utf-8'),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return base64.b64encode(encrypted).decode()

def decrypt_message(encrypted_b64: str, private_key):
    """Decrypt message with private key"""
    encrypted = base64.b64decode(encrypted_b64)
    decrypted = private_key.decrypt(
        encrypted,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return decrypted.decode('utf-8')

# Demo
print("=== SOCP Encryption Demo ===\n")

# Alice generates her keys
alice_private, alice_public = generate_keypair()
print("✓ Alice generated her keypair")

# Bob generates his keys  
bob_private, bob_public = generate_keypair()
print("✓ Bob generated his keypair")

# Alice wants to send a message to Bob
message = "Hello Bob! This is a secret message."
print(f"\nAlice's message: '{message}'")

# Alice encrypts with BOB's public key
encrypted = encrypt_message(message, bob_public)
print(f"\nEncrypted (base64): {encrypted[:50]}...")

# Bob receives and decrypts with HIS private key
decrypted = decrypt_message(encrypted, bob_private)
print(f"\nBob decrypts: '{decrypted}'")

# Verify it works
assert message == decrypted
print("\n✓ Encryption/Decryption successful!")

# Show what happens if wrong key is used
print("\n=== What happens with wrong keys ===")
try:
    # Try to decrypt with Alice's key instead of Bob's
    wrong = decrypt_message(encrypted, alice_private)
except Exception as e:
    print(f"✗ Cannot decrypt with wrong key: {e}")

print("\n=== Key Exchange Required ===")
print("For this to work in the chat system:")
print("1. Users must exchange public keys when they connect")
print("2. Store mapping of user_id -> public_key")  
print("3. When sending: encrypt with RECIPIENT's public key")
print("4. When receiving: decrypt with YOUR OWN private key")