import pytest
import jwt
from datetime import timedelta
import time
from uuid import uuid4

from app.core.security import (
    get_password_hash,
    verify_password,
    validate_password_strength,
    create_access_token,
    create_refresh_token,
    hash_refresh_token,
    generate_csrf_token,
    sign_csrf_token,
    verify_csrf_token,
)
from app.core.config import settings

def test_password_hashing():
    password = "secure_password_123"
    hashed = get_password_hash(password)
    
    assert password != hashed
    assert verify_password(password, hashed) is True
    assert verify_password("wrong_password", hashed) is False

def test_password_strength():
    assert validate_password_strength("short") is False
    assert validate_password_strength("long_secure_password") is True

def test_jwt_creation_and_decoding():
    subject = str(uuid4())
    token = create_access_token(subject)
    
    payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    assert payload["sub"] == subject
    assert payload["type"] == "access"
    assert "exp" in payload
    assert "iat" in payload

def test_jwt_expiration():
    subject = str(uuid4())
    # Create token expiring in 1 second
    token = create_access_token(subject, expires_delta=timedelta(seconds=1))
    
    # Wait for expiration
    time.sleep(1.5)
    
    with pytest.raises(jwt.ExpiredSignatureError):
        jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])

def test_refresh_token_hashing():
    token = create_refresh_token()
    hashed = hash_refresh_token(token)
    
    assert token != hashed
    # Hashing should be deterministic
    assert hash_refresh_token(token) == hashed

def test_csrf_token_validation():
    # 1. Generate token
    token = generate_csrf_token()
    
    # 2. Sign token
    signed_token = sign_csrf_token(token)
    
    assert "." in signed_token
    
    # 3. Verify token
    assert verify_csrf_token(signed_token) is True
    
    # 4. Verify invalid token
    assert verify_csrf_token(signed_token + "tampered") is False
    assert verify_csrf_token("invalid_token") is False
