from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import update
from typing import Optional
from datetime import datetime, timezone
import uuid
from app.models.user import PasswordResetToken

class PasswordResetTokenRepository:
    @staticmethod
    def create(db: AsyncSession, user_id: uuid.UUID, token_hash: str, expires_at: datetime) -> PasswordResetToken:
        token_record = PasswordResetToken(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
            used_at=None
        )
        db.add(token_record)
        return token_record

    @staticmethod
    async def get_by_hash_for_update(db: AsyncSession, token_hash: str) -> Optional[PasswordResetToken]:
        result = await db.execute(
            select(PasswordResetToken)
            .where(PasswordResetToken.token_hash == token_hash)
            .with_for_update()
        )
        return result.scalars().first()

    @staticmethod
    def mark_used(db: AsyncSession, token_record: PasswordResetToken):
        token_record.used_at = datetime.now(timezone.utc)

    @staticmethod
    async def invalidate_unused_for_user(db: AsyncSession, user_id: uuid.UUID):
        """
        Invalidates all unused reset tokens for a user by marking them as used.
        Ensures only the most recent token remains actively valid if requested newly.
        """
        stmt = (
            update(PasswordResetToken)
            .where(PasswordResetToken.user_id == user_id)
            .where(PasswordResetToken.used_at.is_(None))
            .values(used_at=datetime.now(timezone.utc))
        )
        await db.execute(stmt)
