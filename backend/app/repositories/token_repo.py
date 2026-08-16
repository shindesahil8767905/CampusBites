from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Optional
from datetime import datetime, timezone
import uuid
from app.models.user import EmailVerificationToken

class TokenRepository:
    @staticmethod
    def create(db: AsyncSession, user_id: uuid.UUID, token_hash: str, expires_at: datetime) -> EmailVerificationToken:
        token_record = EmailVerificationToken(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
            used_at=None
        )
        db.add(token_record)
        return token_record

    @staticmethod
    async def get_by_hash(db: AsyncSession, token_hash: str) -> Optional[EmailVerificationToken]:
        result = await db.execute(select(EmailVerificationToken).where(EmailVerificationToken.token_hash == token_hash))
        return result.scalars().first()

    @staticmethod
    def mark_used(db: AsyncSession, token_record: EmailVerificationToken):
        token_record.used_at = datetime.now(timezone.utc)
