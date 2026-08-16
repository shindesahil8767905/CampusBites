from pydantic import BaseModel, EmailStr, field_validator, ConfigDict, Field
from typing import Optional
import re
from datetime import datetime
from uuid import UUID
from app.core.security import validate_password_strength

class UserCreate(BaseModel):
    email: EmailStr
    password: str
    phone: Optional[str] = None
    
    @field_validator('email')
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()

    @field_validator('password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if not validate_password_strength(v):
            raise ValueError("Password must be at least 8 characters long")
        return v
        
    @field_validator('phone')
    @classmethod
    def validate_phone(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        # Basic validation for digits only and length between 10 to 15
        clean_phone = re.sub(r'\D', '', v)
        if not (10 <= len(clean_phone) <= 15):
            raise ValueError("Phone number must contain between 10 and 15 digits")
        return clean_phone

class UserResponse(BaseModel):
    id: UUID
    email: EmailStr
    role: str
    is_verified: bool
    phone: Optional[str]
    created_at: datetime
    
    model_config = ConfigDict(from_attributes=True)
