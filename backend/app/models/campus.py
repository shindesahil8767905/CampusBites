import uuid
import enum
from typing import Optional
from sqlalchemy import String, Enum, ForeignKey, Text, UUID, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.db.base import Base

class BuildingTypeEnum(str, enum.Enum):
    hostel = "hostel"
    department = "department"
    other = "other"

class Campus(Base):
    __tablename__ = "campuses"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    location_details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    buildings = relationship("Building", back_populates="campus", cascade="all, delete-orphan")

class Building(Base):
    __tablename__ = "buildings"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    campus_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("campuses.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    type: Mapped[BuildingTypeEnum] = mapped_column(Enum(BuildingTypeEnum, name="building_type_enum"), nullable=False)

    campus = relationship("Campus", back_populates="buildings")
    delivery_locations = relationship("DeliveryLocation", back_populates="building")

class DeliveryLocation(Base):
    __tablename__ = "delivery_locations"
    __table_args__ = (
        UniqueConstraint("id", "user_id", name="uq_delivery_location_user"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    building_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("buildings.id", ondelete="RESTRICT"), nullable=False)
    floor_room: Mapped[str] = mapped_column(String, nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    building = relationship("Building", back_populates="delivery_locations")
