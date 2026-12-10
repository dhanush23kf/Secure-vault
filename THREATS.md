# TrustVault – THREATS.md

## 1. Unauthorized Document Access (IDOR)
**Threat:** A user guesses or changes another user's document ID or URL.

**Prevention:** Every document request verifies the logged-in user, ownership, and sharing permissions on the Flask backend.


## 2. Permission Bypass
**Threat:** A VIEW user attempts to download a document through a direct API request.

**Prevention:** The backend allows downloads only for owners and users with DOWNLOAD permission.

## 3. Unauthorized Sharing
**Threat:** A user attempts to share or delete someone else's document.

**Prevention:** Flask verifies document ownership before allowing sharing, revocation, or deletion.
