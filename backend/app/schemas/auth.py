from pydantic import BaseModel, EmailStr, Field, field_validator


class EmailVerifyRequest(BaseModel):
    token: str = Field(..., min_length=10, description="The raw verification token")


class LoginRequest(BaseModel):
    """
    Login credentials submitted by the client.

    Email is normalised (strip + lowercase) using the same strategy as
    UserCreate so the lookup is consistent regardless of capitalisation.
    Password is accepted as-is; validation is done by the Argon2 verifier.
    """
    email: EmailStr
    password: str = Field(..., min_length=1)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


class ForgotPasswordRequest(BaseModel):
    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


from app.core.security import validate_password_strength

class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=10)
    new_password: str

    @field_validator("new_password")
    @classmethod
    def validate_password(cls, v: str) -> str:
        if not validate_password_strength(v):
            raise ValueError("Password must be at least 8 characters long")
        return v
