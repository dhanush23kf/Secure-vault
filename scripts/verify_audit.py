"""Independent audit trail verification script (G5).

Verifies:
- Monotonic sequence numbers starting at 1 (no gaps or missing events)
- Valid previous_hash chain links from genesis hash
- Valid HMAC-SHA256 signature on every event
- Audit head record consistency with the final chain state
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from dotenv import load_dotenv

load_dotenv(ROOT_DIR / ".env")

from app import create_app
from app.services.audit_service import AuditService


def main() -> int:
    app = create_app()
    with app.app_context():
        report = AuditService.verify_chain()
    print(json.dumps(report, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
