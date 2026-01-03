"""
Client-side cryptography handler
"""

from server.crypto_handler import CryptoHandler

class ClientCrypto(CryptoHandler):
    """
    Client crypto handler - extends server crypto with client-specific functions
    """
    
    def __init__(self):
        super().__init__()
        
    def generate_keys(self):
        """Generate client keypair"""
        self.generate_keypair()
        
    def get_public_key(self) -> str:
        """Get client's public key"""
        if not self.public_key:
            return ""
        
        # Return base64url encoded public key
        from cryptography.hazmat.primitives import serialization
        import base64
        
        public_pem = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        return base64.urlsafe_b64encode(public_pem).decode().rstrip('=')
    
    def encrypt_message(self, plaintext: str, recipient_pubkey: str) -> str:
        """Encrypt message for recipient"""
        return self.encrypt(plaintext, recipient_pubkey)
    
    def decrypt_message(self, ciphertext: str) -> str:
        """Decrypt received message"""
        return self.decrypt(ciphertext)
    
    def sign_content(self, ciphertext: str, from_id: str, to_id: str, timestamp: int) -> str:
        """Sign message content"""
        return self.compute_content_sig(ciphertext, from_id, to_id, timestamp)