"""MongoDB connection, index management, and transaction helpers."""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Any, Callable, Iterator

import gridfs
from flask import Flask
from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import OperationFailure, PyMongoError

from app.extensions import db_manager

logger = logging.getLogger(__name__)


def _check_transactions_supported(client: Any) -> bool:
    """Return True if the MongoDB deployment supports multi-document ACID transactions."""
    if getattr(client, "__module__", "").startswith("mongomock"):
        return False
    try:
        hello = client.admin.command("hello")
        return bool(hello.get("setName") or hello.get("msg") == "isdbgrid")
    except PyMongoError:
        try:
            is_master = client.admin.command("isMaster")
            return bool(is_master.get("setName") or is_master.get("msg") == "isdbgrid")
        except PyMongoError:
            return False


def ensure_indexes(db: Any, audit_db: Any | None = None) -> None:
    """Create all required indexes on application and audit collections."""
    # Users
    db.users.create_index([("normalized_email", ASCENDING)], unique=True, name="uniq_normalized_email")
    db.users.create_index(
        [("normalized_username", ASCENDING)],
        unique=True,
        partialFilterExpression={"normalized_username": {"$type": "string"}},
        name="uniq_normalized_username",
    )
    db.users.create_index([("role", ASCENDING), ("status", ASCENDING)], name="idx_role_status")
    db.users.create_index([("organisation_id", ASCENDING), ("status", ASCENDING)], name="idx_org_user_status")
    db.users.create_index([("team_id", ASCENDING)], name="idx_user_team")

    # Organisations & Teams
    db.organisations.create_index([("organisation_code", ASCENDING)], unique=True, name="uniq_org_code")
    db.teams.create_index(
        [("organisation_id", ASCENDING), ("normalized_team_name", ASCENDING)],
        unique=True,
        name="uniq_org_team_name",
    )

    # Email verifications & password recovery
    db.email_verifications.create_index(
        [("user_id", ASCENDING), ("purpose", ASCENDING), ("created_at", DESCENDING)],
        name="idx_email_verif_user_purpose",
    )
    try:
        db.email_verifications.create_index(
            [("expires_at", ASCENDING)],
            expireAfterSeconds=86400,
            name="idx_email_verif_expires",
        )
    except OperationFailure:
        # Upgrade existing non-TTL idx_email_verif_expires if present
        try:
            db.email_verifications.drop_index("idx_email_verif_expires")
            db.email_verifications.create_index(
                [("expires_at", ASCENDING)],
                expireAfterSeconds=86400,
                name="idx_email_verif_expires",
            )
        except PyMongoError:
            pass
    db.org_password_requests.create_index(
        [("organisation_id", ASCENDING), ("status", ASCENDING), ("created_at", DESCENDING)],
        name="idx_org_pw_req",
    )

    # Single-use account activation tokens (hashed)
    db.account_activations.create_index([("token_hash", ASCENDING)], unique=True, name="uniq_activation_token_hash")
    db.account_activations.create_index([("user_id", ASCENDING)], name="idx_activation_user_id")
    db.account_activations.create_index([("expires_at", ASCENDING)], name="idx_activation_expires_at")

    # Sessions
    db.sessions.create_index([("token_hash", ASCENDING)], unique=True, name="uniq_token_hash")
    db.sessions.create_index([("user_id", ASCENDING), ("revoked_at", ASCENDING)], name="idx_user_active_sessions")
    db.sessions.create_index([("expires_at", ASCENDING)], name="idx_session_expires_at")

    # Documents
    db.documents.create_index(
        [("owner_id", ASCENDING), ("created_at", DESCENDING)],
        name="idx_owner_created_at",
    )
    db.documents.create_index([("status", ASCENDING), ("deleted_at", ASCENDING)], name="idx_doc_status")

    # Shares
    db.shares.create_index(
        [("document_id", ASCENDING), ("recipient_id", ASCENDING)],
        name="idx_doc_recipient",
    )
    db.shares.create_index(
        [("recipient_id", ASCENDING), ("revoked_at", ASCENDING)],
        name="idx_recipient_active",
    )
    # Enforce at most one active (unrevoked) share per (document_id, recipient_id)
    db.shares.create_index(
        [("document_id", ASCENDING), ("recipient_id", ASCENDING)],
        unique=True,
        partialFilterExpression={"revoked_at": None},
        name="uniq_active_doc_recipient_share",
    )

    # Persistent rate limiter
    db.rate_limits.create_index([("key", ASCENDING)], unique=True, name="uniq_rate_limit_key")
    db.rate_limits.create_index([("expires_at", ASCENDING)], expireAfterSeconds=0, name="ttl_rate_limit")

    if audit_db is not None:
        try:
            audit_db.audit_events.create_index([("event_id", ASCENDING)], unique=True, name="uniq_event_id")
            audit_db.audit_events.create_index([("sequence", ASCENDING)], unique=True, name="uniq_sequence")
            audit_db.audit_events.create_index(
                [("request_id", ASCENDING)],
                unique=True,
                partialFilterExpression={"request_id": {"$type": "string"}},
                name="uniq_request_id",
            )
            audit_db.audit_events.create_index([("document_id", ASCENDING), ("sequence", DESCENDING)], name="idx_audit_doc_seq")
            audit_db.audit_events.create_index([("actor_id", ASCENDING), ("sequence", DESCENDING)], name="idx_audit_actor_seq")
            audit_db.audit_events.create_index([("action", ASCENDING), ("timestamp", DESCENDING)], name="idx_audit_action_ts")
        except OperationFailure as exc:
            # Restricted runtime audit-writer roles intentionally lack createIndex privilege;
            # indexes must be pre-created by scripts/setup_database.py.
            logger.info("Skipping audit index creation under restricted DB role: %s", exc)


def init_db(app: Flask) -> None:
    """Initialise MongoDB clients, GridFS, and required indexes."""
    test_client = app.config.get("TEST_MONGO_CLIENT")
    test_audit_client = app.config.get("TEST_AUDIT_MONGO_CLIENT")

    if test_client is not None:
        client = test_client
        audit_client = test_audit_client or test_client
    else:
        uri = app.config["MONGODB_URI"]
        client = MongoClient(
            uri,
            serverSelectionTimeoutMS=8000,
            maxIdleTimeMS=45000,
            retryReads=True,
            retryWrites=True,
            tz_aware=True,
        )
        audit_uri = app.config.get("MONGODB_AUDIT_URI") or ""
        if audit_uri and audit_uri != uri:
            audit_client = MongoClient(
                audit_uri,
                serverSelectionTimeoutMS=8000,
                maxIdleTimeMS=45000,
                retryReads=True,
                retryWrites=True,
                tz_aware=True,
            )
        else:
            audit_client = client

    db_name = app.config["MONGODB_DATABASE"]
    audit_db_name = app.config["MONGODB_AUDIT_DATABASE"]

    db = client[db_name]
    audit_db = audit_client[audit_db_name]

    db_manager.client = client
    db_manager.audit_client = audit_client
    db_manager.db = db
    db_manager.audit_db = audit_db
    db_manager.is_mock = getattr(client, "__module__", "").startswith("mongomock")
    if db_manager.is_mock:
        import mongomock.gridfs

        mongomock.gridfs.enable_gridfs_integration()
    db_manager.fs = gridfs.GridFS(db)
    db_manager.supports_transactions = _check_transactions_supported(client)

    if app.config.get("AUTO_CREATE_INDEXES", True):
        try:
            ensure_indexes(db, audit_db)
        except PyMongoError as exc:
            logger.warning("Index initialisation deferred or skipped: %s", exc)


@contextmanager
def mongo_session_transaction(client: Any | None = None) -> Iterator[Any | None]:
    """Yield an active ClientSession inside a transaction if supported, else None."""
    target_client = client or db_manager.client
    if target_client is None or not db_manager.supports_transactions:
        yield None
        return

    with target_client.start_session() as session:
        with session.start_transaction():
            yield session


def run_with_transaction(fn: Callable[[Any | None], Any], client: Any | None = None) -> Any:
    """Execute callback inside a MongoDB transaction if supported, with retry on transient errors."""
    target_client = client or db_manager.client
    if target_client is None or not db_manager.supports_transactions:
        return fn(None)

    with target_client.start_session() as session:
        return session.with_transaction(fn)
