#!/usr/bin/env python3
"""
Key Exchange System for SOCP
Implements proper public key distribution and storage
"""

import json
import base64
from typing import Dict, Optional
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend

class KeyManager:
    """Manages RSA keys and encryption/decryption operations"""
    
    def __init__(self):
        self.private_key = None
        self.public_key = None
        self.user_keys: Dict[str, str] = {}  # user_id -> public_key_b64
        
    def generate_keypair(self):
        """Generate RSA-4096 keypair"""
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
        
    def get_public_key_b64(self) -> str:
        """Export public key as base64 string"""
        if not self.public_key:
            return ""
        
        public_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return base64.b64encode(public_pem).decode()
    
    def store_user_key(self, user_id: str, public_key_b64: str):
        """Store another user's public key"""
        self.user_keys[user_id] = public_key_b64
        
    def load_public_key(self, public_key_b64: str):
        """Load public key from base64 string"""
        public_pem = base64.b64decode(public_key_b64)
        return serialization.load_pem_public_key(
            public_pem,
            backend=default_backend()
        )
    
    def encrypt_for_user(self, message: str, recipient_user_id: str) -> Optional[str]:
        """Encrypt message for specific user"""
        if recipient_user_id not in self.user_keys:
            print(f"Error: No public key for user {recipient_user_id}")
            return None
        
        try:
            recipient_pub = self.load_public_key(self.user_keys[recipient_user_id])
            
            encrypted = recipient_pub.encrypt(
                message.encode('utf-8'),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return base64.b64encode(encrypted).decode()
        except Exception as e:
            print(f"Encryption error: {e}")
            return None
    
    def decrypt_message(self, encrypted_b64: str) -> Optional[str]:
        """Decrypt message with our private key"""
        if not self.private_key:
            print("Error: No private key available")
            return None
        
        try:
            encrypted = base64.b64decode(encrypted_b64)
            
            decrypted = self.private_key.decrypt(
                encrypted,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return decrypted.decode('utf-8')
        except Exception as e:
            print(f"Decryption error: {e}")
            return None
    
    def sign_message(self, message: str) -> str:
        """Sign message with our private key"""
        if not self.private_key:
            return ""
        
        signature = self.private_key.sign(
            message.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return base64.b64encode(signature).decode()
    
    def verify_signature(self, message: str, signature_b64: str, user_id: str) -> bool:
        """Verify signature from another user"""
        if user_id not in self.user_keys:
            return False
        
        try:
            user_pub = self.load_public_key(self.user_keys[user_id])
            signature = base64.b64decode(signature_b64)
            
            user_pub.verify(
                signature,
                message.encode('utf-8'),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except:
            return False


# Protocol message types for key exchange
class KeyExchangeProtocol:
    """Implements SOCP key exchange protocol"""
    
    @staticmethod
    def create_key_announce(user_id: str, public_key_b64: str) -> dict:
        """Create KEY_ANNOUNCE message to share public key"""
        return {
            "type": "KEY_ANNOUNCE",
            "from": user_id,
            "to": "*",  # Broadcast to all
            "ts": int(time.time() * 1000),
            "payload": {
                "user_id": user_id,
                "public_key": public_key_b64
            },
            "sig": ""  # Would be signed
        }
    
    @staticmethod
    def create_key_request(from_user: str, target_user: str) -> dict:
        """Create KEY_REQUEST to ask for specific user's key"""
        return {
            "type": "KEY_REQUEST",
            "from": from_user,
            "to": "*",
            "ts": int(time.time() * 1000),
            "payload": {
                "requested_user": target_user
            },
            "sig": ""
        }
    
    @staticmethod
    def create_key_response(from_user: str, to_user: str, 
                           requested_user: str, public_key: str) -> dict:
        """Create KEY_RESPONSE with requested public key"""
        return {
            "type": "KEY_RESPONSE",
            "from": from_user,
            "to": to_user,
            "ts": int(time.time() * 1000),
            "payload": {
                "user_id": requested_user,
                "public_key": public_key
            },
            "sig": ""
        }


# Example usage
if __name__ == "__main__":
    import time
    
    print("=== SOCP Key Exchange Demo ===\n")
    
    # Alice setup
    alice_km = KeyManager()
    alice_km.generate_keypair()
    alice_pub_b64 = alice_km.get_public_key_b64()
    print(f"✓ Alice generated keypair")
    print(f"  Public key: {alice_pub_b64[:50]}...")
    
    # Bob setup
    bob_km = KeyManager()
    bob_km.generate_keypair()
    bob_pub_b64 = bob_km.get_public_key_b64()
    print(f"\n✓ Bob generated keypair")
    print(f"  Public key: {bob_pub_b64[:50]}...")
    
    # Key exchange simulation
    print("\n=== Key Exchange ===")
    
    # Alice announces her key
    alice_announce = KeyExchangeProtocol.create_key_announce("alice", alice_pub_b64)
    print(f"\n1. Alice broadcasts KEY_ANNOUNCE")
    
    # Bob receives and stores Alice's key
    bob_km.store_user_key("alice", alice_pub_b64)
    print(f"2. Bob stores Alice's public key")
    
    # Bob announces his key
    bob_announce = KeyExchangeProtocol.create_key_announce("bob", bob_pub_b64)
    print(f"3. Bob broadcasts KEY_ANNOUNCE")
    
    # Alice receives and stores Bob's key
    alice_km.store_user_key("bob", bob_pub_b64)
    print(f"4. Alice stores Bob's public key")
    
    print("\n=== Secure Messaging ===")
    
    # Alice sends encrypted message to Bob
    message = "Hello Bob! This is a secret message."
    print(f"\nAlice's message: '{message}'")
    
    # Alice encrypts with BOB's public key
    encrypted = alice_km.encrypt_for_user(message, "bob")
    print(f"Encrypted: {encrypted[:50]}...")
    
    # Alice signs the message
    signature = alice_km.sign_message(encrypted)
    print(f"Signature: {signature[:50]}...")
    
    # Bob receives the message
    print(f"\n--- Bob receives message ---")
    
    # Bob verifies signature
    sig_valid = bob_km.verify_signature(encrypted, signature, "alice")
    print(f"Signature valid: {sig_valid}")
    
    # Bob decrypts with HIS private key
    decrypted = bob_km.decrypt_message(encrypted)
    print(f"Decrypted: '{decrypted}'")
    
    # Verify it worked
    assert message == decrypted
    print("\n✓ Secure communication successful!")
    
    print("\n=== Failed Decryption Demo ===")
    
    # Charlie tries to decrypt (doesn't have key)
    charlie_km = KeyManager()
    charlie_km.generate_keypair()
    
    charlie_decrypt = charlie_km.decrypt_message(encrypted)
    if charlie_decrypt is None:
        print("✓ Charlie cannot decrypt (as expected)")
    
    print("\n=== Implementation Notes ===")
    print("1. Users exchange public keys when they connect")
    print("2. Keys are stored in memory (could persist to DB)")
    print("3. Messages are encrypted with recipient's public key")
    print("4. Messages are signed with sender's private key")
    print("5. Only the intended recipient can decrypt")