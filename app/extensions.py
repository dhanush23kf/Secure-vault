"""Shared Flask extension instances and database handles."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import gridfs
from pymongo import MongoClient
from pymongo.database import Database


@dataclass
class DatabaseManager:
    """Holds PyMongo clients, databases, and GridFS bucket."""

    client: MongoClient | None = None
    audit_client: MongoClient | None = None
    db: Database | None = None
    audit_db: Database | None = None
    fs: gridfs.GridFS | None = None
    supports_transactions: bool = False
    is_mock: bool = False

    def clear(self) -> None:
        self.client = None
        self.audit_client = None
        self.db = None
        self.audit_db = None
        self.fs = None
        self.supports_transactions = False
        self.is_mock = False


db_manager = DatabaseManager()


def get_db() -> Database:
    """Return the primary application MongoDB database."""
    if db_manager.db is None:
        raise RuntimeError("Primary MongoDB database is not initialised.")
    return db_manager.db


def get_audit_db() -> Database:
    """Return the audit MongoDB database."""
    if db_manager.audit_db is None:
        raise RuntimeError("Audit MongoDB database is not initialised.")
    return db_manager.audit_db


def get_gridfs() -> gridfs.GridFS:
    """Return the GridFS instance backed by the primary database."""
    if db_manager.fs is None:
        raise RuntimeError("GridFS is not initialised.")
    return db_manager.fs


def get_client() -> Any:
    """Return the primary MongoClient."""
    if db_manager.client is None:
        raise RuntimeError("MongoClient is not initialised.")
    return db_manager.client


def get_audit_client() -> Any:
    """Return the audit MongoClient (may be identical to primary client)."""
    if db_manager.audit_client is None:
        raise RuntimeError("Audit MongoClient is not initialised.")
    return db_manager.audit_client
