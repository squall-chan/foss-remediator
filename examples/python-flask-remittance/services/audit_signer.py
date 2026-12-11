import hashlib
from ecdsa import NIST256p, SigningKey

# Deterministic process-local key for audit receipt signing demo (uses ecdsa 0.19.0)
_SEED = hashlib.sha256(b"hkbank-remittance-audit-seed-v1").digest()
_SIGNING_KEY = SigningKey.from_string(_SEED, curve=NIST256p)


def sign_audit_record(record):
    if not isinstance(record, str) or not record.strip():
        raise ValueError("record must be a non-empty string")
    payload = record.strip().encode("utf-8")
    sig_hex = _SIGNING_KEY.sign(payload, hashfunc=hashlib.sha256).hex()
    pub_hex = _SIGNING_KEY.get_verifying_key().to_string().hex()
    return {
        "algorithm": "ECDSA-P256-SHA256",
        "signatureHex": sig_hex,
        "publicKeyHex": pub_hex,
    }
