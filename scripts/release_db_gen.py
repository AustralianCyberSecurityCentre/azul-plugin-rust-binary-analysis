#!/usr/bin/env python3

"""Build a SQLite database of Rust release versions and commit hashes."""

from __future__ import annotations

import re
import sqlite3
import subprocess
from collections.abc import Iterator
from pathlib import Path

# DB_PATH = Path("rust_releases.db")
DB_PATH = Path("azul_plugin_rust_binary_analysis/data/rust_releases.db")

RUST_REPO_URL = "https://github.com/rust-lang/rust.git"

# Matches release tags such as:
#   1.75.0
#   1.89.0
#   1.90.1
#
# Does not match:
#   beta
#   nightly
#   release-stable
VERSION_TAG_RE = re.compile(r"^\d+\.\d+\.\d+$")


def run(*args: str) -> str:
    """Execute a command and return stdout."""
    return subprocess.check_output(  # noqa: S603
        args,
        text=True,
    ).strip()


def create_database() -> sqlite3.Connection:
    """Create a fresh database."""
    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    if DB_PATH.exists():
        DB_PATH.unlink()

    conn = sqlite3.connect(DB_PATH)

    conn.execute("""
        CREATE TABLE releases (
            version TEXT PRIMARY KEY,
            full_hash TEXT NOT NULL UNIQUE
        )
    """)

    conn.execute("""
        CREATE UNIQUE INDEX idx_releases_hash
        ON releases(full_hash)
    """)

    return conn


def iter_release_tags() -> Iterator[tuple[str, str]]:
    """Yield (version, commit_hash)."""
    output = run(
        "git",
        "ls-remote",
        "--tags",
        RUST_REPO_URL,
    )

    releases: dict[str, str] = {}

    for line in output.splitlines():
        object_hash, ref = line.split()

        if not ref.startswith("refs/tags/"):
            continue

        tag_name = ref.removeprefix("refs/tags/")

        #
        # Annotated tags appear as:
        #
        #   1.84.0
        #   1.84.0^{}
        #
        # The ^{} entry points at the commit and is the one we
        # actually want.
        #
        if tag_name.endswith("^{}"):
            version = tag_name.removesuffix("^{}")

            if VERSION_TAG_RE.match(version):
                releases[version] = object_hash

            continue

        #
        # Lightweight tags have no ^{} entry.
        #
        if VERSION_TAG_RE.match(tag_name):
            releases.setdefault(tag_name, object_hash)

    yield from releases.items()


def populate_database(conn: sqlite3.Connection) -> None:
    """Populate the releases table."""
    conn.executemany(
        """
        INSERT INTO releases (
            version,
            full_hash
        )
        VALUES (?, ?)
        """,
        iter_release_tags(),
    )

    conn.commit()


def main() -> None:
    """Program entry point."""
    conn = create_database()

    try:
        populate_database(conn)

        release_count = conn.execute(
            """
            SELECT COUNT(*)
            FROM releases
            """
        ).fetchone()[0]

        print(f"Stored {release_count} Rust releases")
        print(f"Database written to: {DB_PATH}")

    finally:
        conn.close()


if __name__ == "__main__":
    main()
