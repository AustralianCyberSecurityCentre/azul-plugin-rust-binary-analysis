"""Code to interact with rust_commit database."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import Column, String, create_engine, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session


class Base(DeclarativeBase):
    """Base class for tables."""

    pass


class Release(Base):
    """SQLAlchemy model representing a Rust release."""

    __tablename__ = "releases"

    version = Column(String, primary_key=True)
    full_hash = Column(String, unique=True, nullable=False)


@dataclass(slots=True)
class RustVersionInfo:
    """Struct that contains all version data."""

    version: str
    commit_hash: str


class RustVersionLookup:
    """Class used to interact with rust_commit database."""

    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)

        if not self.db_path.exists():
            raise FileNotFoundError(f"Rust DB does not exist: {self.db_path}")

        self.engine: Engine = create_engine(
            f"sqlite:///{self.db_path}",
            future=True,
        )

        #
        # Sanity check that we can connect and query.
        #
        with Session(self.engine) as session:
            session.execute(select(Release).limit(1))

    def get_version_info(
        self,
        full_hash: str,
    ) -> RustVersionInfo | None:
        """Get version information associated to hash."""
        with Session(self.engine) as session:
            tag = session.scalar(select(Release).where(Release.full_hash == full_hash))

            if tag is None:
                return None

            return RustVersionInfo(
                version=tag.version,  # type: ignore
                commit_hash=tag.full_hash,  # type: ignore
            )

    def get_version_from_partial_hash(
        self,
        partial_hash: str,
    ) -> RustVersionInfo | None:
        """Get version information from a partial hash."""
        full_hash = self.resolve_partial_hash(partial_hash)
        if full_hash:
            return self.get_version_info(full_hash)
        return None

    def resolve_partial_hash(
        self,
        partial_hash: str,
    ) -> str | None:
        """Resolve any hash prefix to a full hash.

        Returns:
            full hash if exactly one match found
            None if no matches exist

        Raises:
            ValueError if multiple commits share
            the supplied prefix
        """
        with Session(self.engine) as session:
            matches = session.scalars(
                select(Release.full_hash).where(Release.full_hash.startswith(partial_hash.lower()))
            ).all()

            if not matches:
                return None

            if len(matches) > 1:
                raise ValueError(f"Ambiguous hash prefix: {partial_hash}")

            return matches[0]
