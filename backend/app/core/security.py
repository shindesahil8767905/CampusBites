import secrets
import hmac
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Dict
import jwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import settings

password_hash = PasswordHash((Argon2Hasher(),))

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return password_hash.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return password_hash.hash(password)

def create_access_token(subject: str, expires_delta: Optional[timedelta] = None) -> str:
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode = {
        "sub": str(subject),
        "type": "access",
        "exp": expire,
        "iat": datetime.now(timezone.utc),
    }
    encoded_jwt = jwt.encode(to_encode, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)
    return encoded_jwt

def create_refresh_token() -> str:
    return secrets.token_urlsafe(32)

def hash_refresh_token(token: str) -> str:
    # We can use a simple fast hash like SHA256 since refresh tokens are high-entropy cryptographically random strings
    return hashlib.sha256(token.encode("utf-8")).hexdigest()

def generate_csrf_token() -> str:
    """Generate a cryptographically random CSRF token."""
    return secrets.token_urlsafe(32)

def sign_csrf_token(token: str) -> str:
    """Create a HMAC signature for the CSRF token using the server secret."""
    signature = hmac.new(
        settings.CSRF_SECRET.encode("utf-8"),
        token.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()
    return f"{token}.{signature}"

def verify_csrf_token(signed_token: str) -> bool:
    """Verify the signature and integrity of the signed CSRF token."""
    if not signed_token or "." not in signed_token:
        return False
        
    try:
        token, signature = signed_token.split(".", 1)
        expected_signature = hmac.new(
            settings.CSRF_SECRET.encode("utf-8"),
            token.encode("utf-8"),
            hashlib.sha256
        ).hexdigest()
        
        return hmac.compare_digest(signature, expected_signature)
    except Exception:
        return False

def validate_password_strength(password: str) -> bool:
    """Basic rules: at least 8 chars. Can be extended."""
    if len(password) < 8:
        return False
    return True
