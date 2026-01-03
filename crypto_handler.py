def get_public_key(self) -> str:
        """Get public key as base64url string"""
        if not self.public_key:
            return ""
        
        public_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return base64.urlsafe_b64encode(public_pem).decode().rstrip('=')
"""
RSA Cryptography Handler for SOCP
Handles all RSA-4096 operations including key generation, encryption, signing
"""

import base64
import hashlib
import json
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.backends import default_backend
from typing import Tuple, Optional

class CryptoHandler:
    def __init__(self):
        self.backend = default_backend()
        self.private_key = None
        self.public_key = None
        
    def generate_keypair(self) -> Tuple[str, str]:
        """Generate RSA-4096 keypair and return base64url encoded strings"""
        # Generate private key
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=self.backend
        )
        self.public_key = self.private_key.public_key()
        
        # Serialize keys
        private_pem = self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        # Convert to base64url (no padding)
        private_b64 = base64.urlsafe_b64encode(private_pem).decode().rstrip('=')
        public_b64 = base64.urlsafe_b64encode(public_pem).decode().rstrip('=')
        
        return private_b64, public_b64
    
    def load_private_key(self, private_key_b64: str):
        """Load private key from base64url string"""
        # Add padding if needed
        padding_needed = 4 - (len(private_key_b64) % 4)
        if padding_needed != 4:
            private_key_b64 += '=' * padding_needed
            
        private_pem = base64.urlsafe_b64decode(private_key_b64)
        self.private_key = serialization.load_pem_private_key(
            private_pem, 
            password=None, 
            backend=self.backend
        )
        self.public_key = self.private_key.public_key()
    
    def load_public_key(self, public_key_b64: str):
        """Load public key from base64url string"""
        # Add padding if needed
        padding_needed = 4 - (len(public_key_b64) % 4)
        if padding_needed != 4:
            public_key_b64 += '=' * padding_needed
            
        public_pem = base64.urlsafe_b64decode(public_key_b64)
        return serialization.load_pem_public_key(
            public_pem, 
            backend=self.backend
        )
    
    def encrypt(self, plaintext: str, recipient_public_key_b64: str) -> str:
        """Encrypt plaintext with RSA-OAEP (SHA-256)"""
        recipient_public_key = self.load_public_key(recipient_public_key_b64)
        
        ciphertext = recipient_public_key.encrypt(
            plaintext.encode('utf-8'),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        return base64.urlsafe_b64encode(ciphertext).decode().rstrip('=')
    
    def decrypt(self, ciphertext_b64: str) -> str:
        """Decrypt ciphertext with RSA-OAEP (SHA-256)"""
        if not self.private_key:
            raise ValueError("Private key not loaded")
        
        # Add padding if needed
        padding_needed = 4 - (len(ciphertext_b64) % 4)
        if padding_needed != 4:
            ciphertext_b64 += '=' * padding_needed
            
        ciphertext = base64.urlsafe_b64decode(ciphertext_b64)
        
        plaintext = self.private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        return plaintext.decode('utf-8')
    
    def sign(self, data: str) -> str:
        """Sign data with RSASSA-PSS (SHA-256)"""
        if not self.private_key:
            raise ValueError("Private key not loaded")
        
        signature = self.private_key.sign(
            data.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return base64.urlsafe_b64encode(signature).decode().rstrip('=')
    
    def verify(self, data: str, signature_b64: str, public_key_b64: str) -> bool:
        """Verify signature with RSASSA-PSS (SHA-256)"""
        try:
            public_key = self.load_public_key(public_key_b64)
            
            # Add padding if needed
            padding_needed = 4 - (len(signature_b64) % 4)
            if padding_needed != 4:
                signature_b64 += '=' * padding_needed
                
            signature = base64.urlsafe_b64decode(signature_b64)
            
            public_key.verify(
                signature,
                data.encode('utf-8'),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False
    
    def sign_payload(self, payload: dict) -> str:
        """Sign a JSON payload (canonicalized)"""
        # Canonicalize JSON (sorted keys, no whitespace)
        canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'))
        return self.sign(canonical)
    
    def verify_payload(self, payload: dict, signature: str, public_key: str) -> bool:
        """Verify a JSON payload signature"""
        canonical = json.dumps(payload, sort_keys=True, separators=(',', ':'))
        return self.verify(canonical, signature, public_key)
    
    def compute_content_sig(self, ciphertext: str, from_id: str, to_id: str, ts: int) -> str:
        """Compute content signature for direct messages"""
        # SHA256(ciphertext || from || to || ts)
        data = f"{ciphertext}{from_id}{to_id}{ts}"
        return self.sign(data)
    
    def verify_content_sig(self, ciphertext: str, from_id: str, to_id: str, 
                          ts: int, signature: str, public_key: str) -> bool:
        """Verify content signature for direct messages"""
        data = f"{ciphertext}{from_id}{to_id}{ts}"
        return self.verify(data, signature, public_key)