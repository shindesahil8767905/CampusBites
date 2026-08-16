from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import Optional
import uuid
from app.models.user import User, RoleEnum

class UserRepository:
    @staticmethod
    async def get_by_email(db: AsyncSession, email: str) -> Optional[User]:
        result = await db.execute(select(User).where(User.email == email))
        return result.scalars().first()

    @staticmethod
    async def get_by_id(db: AsyncSession, user_id: uuid.UUID) -> Optional[User]:
        """
        Load a User by primary key.

        Used by get_current_user: the database is the authoritative source of
        truth for user existence, role, and verification status.  The JWT sub
        field only identifies the user; it does not authorise them.
        """
        result = await db.execute(select(User).where(User.id == user_id))
        return result.scalars().first()

    @staticmethod
    async def get_by_id_for_update(db: AsyncSession, user_id: uuid.UUID) -> Optional[User]:
        result = await db.execute(
            select(User).where(User.id == user_id).with_for_update()
        )
        return result.scalars().first()

    @staticmethod
    def create(db: AsyncSession, email: str, hashed_password: str, phone: Optional[str] = None) -> User:
        # Note: We do not commit here to allow transactions to span multiple operations
        user = User(
            email=email,
            hashed_password=hashed_password,
            phone=phone,
            role=RoleEnum.student,
            is_verified=False
        )
        db.add(user)
        return user
