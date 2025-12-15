from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature
import os
from dataclasses import dataclass

@dataclass
class Ciphertext:
    sender_signpubkey: str
    sender_pubkey: str
    data: str
    salt: str      # key derivation use
    nonce: str     # encryption use
    signature: str

class E2EEClient:
    def __init__(self):
        self.privkey_ecdh = x25519.X25519PrivateKey.generate() # for ECDH 
        self.privkey_sign = ed25519.Ed25519PrivateKey.generate() # for signature
        self.pubkey_ecdh = self.privkey_ecdh.public_key()
        self.pubkey_sign = self.privkey_sign.public_key()
        self.length_key = 32
        self.length_salt = 16
        self.length_nonce = 12

    def get_pubkey_hex(self) -> str:
        return self.pubkey_ecdh.public_bytes_raw().hex()
    def get_signpubkey_hex(self) -> str:
        return self.pubkey_sign.public_bytes_raw().hex()
    
    def encrypt_usertext(self, recipient_pubkey_hex: str, plaintext: str) -> Ciphertext:
        recipient_pubkey_bytes = x25519.X25519PublicKey.from_public_bytes(
            bytes.fromhex(recipient_pubkey_hex)
        ) # load pubkey obj

        shared_key_bytes = self.privkey_ecdh.exchange(recipient_pubkey_bytes) # NOTE derived locally
        salt_bytes = os.urandom(self.length_salt)
        hkdf = HKDF(hashes.SHA256(), self.length_key, salt_bytes) # HMAC Key derivation function
        symmetric_key_bytes = hkdf.derive(shared_key_bytes) 
        del shared_key_bytes

        aesgcm = AESGCM(symmetric_key_bytes)
        nonce_bytes = os.urandom(self.length_nonce)
        plaintext_bytes = bytes(plaintext, 'utf-8')
        ciphertext_bytes = aesgcm.encrypt(nonce_bytes, plaintext_bytes)

        # sign ciphertext using Ed25519
        signature_bytes = self.privkey_sign.sign(ciphertext_bytes)

        ciphertext = ciphertext_bytes.hex()
        salt = salt_bytes.hex()
        nonce = nonce_bytes.hex()
        signature = signature_bytes.hex()

        return Ciphertext(
            self.get_signpubkey_hex(),
            self.get_pubkey_hex(), 
            ciphertext, 
            salt, 
            nonce,
            signature
        )
    
    def decrypt_usertext(self, ciphertext:Ciphertext) -> str:
        try:
            sender_signpubkey_bytes = ed25519.Ed25519PublicKey.from_public_bytes(
                bytes.fromhex(ciphertext.sender_signpubkey)
            )
            sender_signpubkey_bytes.verify(
                bytes.fromhex(ciphertext.signature), 
                bytes.fromhex(ciphertext.data)
            )
        except InvalidSignature:
            raise ValueError("Invalid signature! Unknown sender authenticity.")

        sender_pubkey_bytes = x25519.X25519PublicKey.from_public_bytes(
            bytes.fromhex(ciphertext.sender_pubkey)
        )
        
        shared_key_bytes = self.privkey_ecdh.exchange(sender_pubkey_bytes) # NOTE derived locally
        salt_bytes = bytes.fromhex(ciphertext.salt)
        hkdf = HKDF(hashes.SHA256, self.length_key, salt_bytes)
        symmetric_key_bytes = hkdf.derive(shared_key_bytes)
        del shared_key_bytes

        aesgcm = AESGCM(symmetric_key_bytes)
        nonce_bytes = bytes.fromhex(ciphertext.nonce)
        ciphertext_bytes = bytes.fromhex(ciphertext)
        plaintext_bytes = aesgcm.decrypt(nonce_bytes, ciphertext_bytes)

        plaintext = plaintext_bytes.decode('utf-8')

        return plaintext

