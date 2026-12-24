"""A04:2025 Cryptographic Failures.

Weak hashing/ECB/hardcoded keys already underpin login & sessions (security.py).
This module gives testers direct, discoverable endpoints to observe them.
"""
import hashlib
import os
import time

from .. import config, db
from ..aes_lab import ecb_decrypt, ecb_encrypt
from ..framework import HTTPError, jr, route, text
from ..security import auth, md5


@route("GET", "/api/crypto/info", "Cryptographic configuration (lab)", tag="crypto")
def info(req):
    # VULN[A04-04]/[A04-06] hardcoded key and secret exposed for inspection
    return {"password_hash_algo": "MD5, unsalted", "jwt_alg": "HS256 with a short hardcoded shared secret",
            "jwt_secret": config.JWT_SECRET, "aes_mode": "AES-128-ECB", "aes_key_hex": config.AES_KEY.hex(),
            "tls": "not terminated by the app; lab reverse proxy uses a self-signed cert with verification disabled",
            "cert_validation": "disabled in internal service-to-service calls (simulated)"}


@route("POST", "/api/crypto/hash-demo", "Hash a value with the app's password algorithm", tag="crypto", body={"value": "alice123"})
def hash_demo(req):
    v = str(req.data().get("value", ""))
    return {"md5": md5(v), "sha1": hashlib.sha1(v.encode()).hexdigest(),  # VULN[A04-02]
            "note": "VulnBank stores user passwords as unsalted MD5 (see users.password)"}


@route("POST", "/api/crypto/ecb-encrypt", "Encrypt dummy data with AES-128-ECB", tag="crypto",
       body={"plaintext": "user=alice;role=user;acct=VB1000002"})
def ecb_enc(req):
    pt = str(req.data().get("plaintext", "")).encode()
    ct = ecb_encrypt(pt, config.AES_KEY)
    # VULN[A04-07] ECB leaks structure: identical plaintext blocks -> identical ciphertext blocks
    blocks = [ct[i:i + 16].hex() for i in range(0, len(ct), 16)]
    return {"ciphertext_hex": ct.hex(), "blocks": blocks, "repeated_blocks_detected": len(blocks) != len(set(blocks))}


@route("POST", "/api/crypto/ecb-decrypt", "Decrypt AES-128-ECB ciphertext with the app's hardcoded key", tag="crypto",
       body={"ciphertext_hex": "<hex from ecb-encrypt>"})
def ecb_dec(req):
    try:
        ct = bytes.fromhex(str(req.data().get("ciphertext_hex", "")))
        return {"plaintext": ecb_decrypt(ct, config.AES_KEY).decode("utf-8", "replace")}
    except Exception as e:
        raise HTTPError(400, "Decryption failed", detail=str(e))


@route("GET", "/api/crypto/sensitive-export", "Export all plaintext sensitive data (support tool)", tag="crypto")
def export(req):
    auth(req, "support", "manager", "admin")
    # VULN[A04-03] full SSN/card/CVV export in cleartext, over plain HTTP in the default lab config
    return {"records": db.q("SELECT u.email, s.* FROM user_sensitive s JOIN users u ON u.id=s.user_id")}


@route("GET", "/api/crypto/tls-config", "Simulated TLS configuration for internal calls", tag="crypto")
def tls_config(req):
    # VULN[A04-08] simulated: internal HTTPS calls skip hostname + certificate validation
    return {"internal_service_tls": {"verify_cert": False, "check_hostname": False, "min_version": "TLSv1.0 allowed"},
            "reverse_proxy_tls": {"cert": "self-signed-lab-cert", "protocols": ["TLSv1", "TLSv1.1", "TLSv1.2"]}}


@route("POST", "/api/crypto/token-demo", "Issue a 'security token' using a weak RNG", tag="crypto",
       body={"purpose": "password-reset"})
def weak_random(req):
    import random
    purpose = str(req.data().get("purpose", "token"))
    # VULN[A04-09] insecure randomness: tokens come from the non-cryptographic
    # Mersenne-Twister PRNG seeded from the clock, so they are predictable /
    # reproducible by an attacker who can approximate the seed.
    seed = int(time.time())
    random.seed(seed)
    token = "".join(random.choice("0123456789abcdef") for _ in range(16))
    otp = random.randint(100000, 999999)
    return {"purpose": purpose, "token": token, "otp": otp, "seed_basis": "int(time.time())",
            "note": "Generated with random.* (Mersenne Twister), not secrets/os.urandom"}


@route("GET", "/api/crypto/stored-cards", "List stored payment cards (no encryption at rest)", tag="crypto")
def missing_encryption(req):
    auth(req)
    # VULN[A04-10] missing encryption: full PAN/CVV are returned exactly as stored
    # (in plaintext columns), with no encryption at rest and, by default, no TLS.
    row = db.one("SELECT user_id, card_number, card_cvv FROM user_sensitive WHERE user_id=?", (req.query.get("user_id") or auth(req)["id"],))
    return {"stored_as": "plaintext columns in user_sensitive", "encrypted_at_rest": False,
            "card": row or {}}
