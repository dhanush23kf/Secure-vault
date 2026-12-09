"""Initialize TrustVault MongoDB databases, collections, indexes, and audit genesis head."""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dotenv import load_dotenv
from pymongo import MongoClient

from app.database import ensure_indexes
from app.models.audit import AUDIT_HEAD_ID, GENESIS_HASH

load_dotenv(ROOT_DIR / ".env")


def main() -> int:
    uri = os.environ.get("MONGODB_URI", "mongodb://127.0.0.1:27017/?replicaSet=rs0")
    db_name = os.environ.get("MONGODB_DATABASE", "trustvault")
    audit_db_name = os.environ.get("MONGODB_AUDIT_DATABASE", "trustvault_audit")

    client = MongoClient(uri, serverSelectionTimeoutMS=5000, tz_aware=True)
    client.admin.command("ping")

    db = client[db_name]
    audit_db = client[audit_db_name]

    for coll_name in (
        "users",
        "sessions",
        "documents",
        "shares",
        "rate_limits",
        "organisations",
        "teams",
        "email_verifications",
        "org_password_requests",
    ):
        if coll_name not in db.list_collection_names():
            db.create_collection(coll_name)

    for coll_name in ("audit_events", "audit_heads"):
        if coll_name not in audit_db.list_collection_names():
            audit_db.create_collection(coll_name)

    ensure_indexes(db, audit_db)

    if audit_db.audit_heads.find_one({"_id": AUDIT_HEAD_ID}) is None:
        audit_db.audit_heads.insert_one(
            {
                "_id": AUDIT_HEAD_ID,
                "sequence": 0,
                "latest_hash": GENESIS_HASH,
                "updated_at": datetime.now(timezone.utc),
            }
        )
        print(f"Initialized audit genesis head in {audit_db_name}.audit_heads.")

    print(f"Database setup complete for '{db_name}' and '{audit_db_name}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
