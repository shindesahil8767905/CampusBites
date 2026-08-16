"""
Repository for refresh_sessions table.

Only the SHA-256 hash of the raw refresh token is ever stored here.
The raw token is handed to the client via an HttpOnly cookie and is
never written to the database.
"""
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Optional
from datetime import datetime
import uuid

from app.models.user import RefreshSession


class RefreshSessionRepository:

    @staticmethod
    def create(
        db: AsyncSession,
        user_id: uuid.UUID,
        hashed_token: str,
        expires_at: datetime,
        device_info: Optional[str] = None,
    ) -> RefreshSession:
        """
        Persist a new refresh session.

        Parameters
        ----------
        db            : active async session (no commit — caller's responsibility)
        user_id       : the authenticated user's primary key
        hashed_token  : SHA-256 hex digest of the raw refresh token
                        NEVER pass the raw token here
        expires_at    : absolute UTC expiry datetime
        device_info   : optional, truncated User-Agent snippet for audit purposes
                        NOT used as an authentication secret

        Returns the newly created (and db.add-ed) RefreshSession.
        """
        session = RefreshSession(
            user_id=user_id,
            hashed_token=hashed_token,
            expires_at=expires_at,
            is_revoked=False,
            device_info=device_info,
        )
        db.add(session)
        return session

    @staticmethod
    async def get_by_hashed_token(
        db: AsyncSession, hashed_token: str
    ) -> Optional[RefreshSession]:
        """Look up a refresh session by its stored token hash."""
        result = await db.execute(
            select(RefreshSession).where(
                RefreshSession.hashed_token == hashed_token
            )
        )
        return result.scalars().first()

    @staticmethod
    async def get_by_hashed_token_for_update(
        db: AsyncSession, hashed_token: str
    ) -> Optional[RefreshSession]:
        """
        Look up a refresh session by hash and acquire a pessimistic row-level lock.
        Blocks concurrent reads/writes for this specific row until transaction ends.
        """
        result = await db.execute(
            select(RefreshSession)
            .where(RefreshSession.hashed_token == hashed_token)
            .with_for_update()
        )
        return result.scalars().first()

    @staticmethod
    def revoke(db: AsyncSession, session: RefreshSession) -> None:
        """
        Mark a session as revoked.
        Does not commit.
        """
        session.is_revoked = True
        db.add(session)

    @staticmethod
    async def revoke_all_for_user(db: AsyncSession, user_id: uuid.UUID) -> None:
        """
        Revoke all active refresh sessions for a specific user.
        Used during password resets or critical security events.
        """
        from sqlalchemy import update
        stmt = (
            update(RefreshSession)
            .where(RefreshSession.user_id == user_id)
            .where(RefreshSession.is_revoked == False)
            .values(is_revoked=True)
        )
        await db.execute(stmt)
