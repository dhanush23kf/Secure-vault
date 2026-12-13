# PROMPTS.md — My Development Log

I built TrustVault with a role-based login and document-sharing system (Personal users, Organisation users / Team Leaders, and Organisation admins). I first sketched my login and dashboard screens on paper and used AI to help build and test the app. Below is an honest log of what I asked for, where the AI got things wrong, and what I fixed myself.

---

                  < DAY 1 — 05 Dec 2026 — Role-Based Login & Authorisation Checks>



- **What I asked for:** I wanted a single login system where personal users go to their personal workspace, org employees go to their company workspace, and org admins go to the admin panel.


- **What the AI gave me:** The first version trusted a `role` / `portal` field sent from the browser form and let admins access too many document endpoints.


- **What was wrong:** Anyone could open DevTools, change the role in the request body, and log in or register with higher privileges. Also, admins should not be able to read employees' private documents.


- **What I changed:** Removed client-side role trust completely, forced `role="user"` on public signup. and made sure `PermissionService.can_manage_document()` checks the actual document `owner_id` on the backend (`tests/test_authorisation.py`, `tests/test_admin.py`).


                     DAY 2 — 06 Dec 2026 — View vs Download & Immediate Revocation


- **What I asked for:** Owners should be able to share a file with either `view` or `download` permission, and clicking Revoke should stop access right away.


- **What the AI gave me:** It only checked permissions once at the start of the request, and the preview route was close to serving raw file data.


- **What was wrong:** A `view`-only user could still try calling `/download`, and if access was revoked while a large file was downloading, the download would still finish.


- **What I changed:** Kept `/view` strictly for converted safe previews (PNGs / extracted text) and `/download` strictly for `owner` or `download` users, and added a mid-stream check (`_guarded_stream`) that re-checks MongoDB permissions on every chunk and stops immediately if revoked (`tests/test_revocation.py`).



                          DAY 3 — 07 Dec 2026 — Tamper-Evident Audit Log





- **What I asked for:** Every upload, share, revoke, view, download, and login must be logged in an append-only audit trail that nobody can silently edit.


- **What the AI gave me:** Initially it wrote audit logs inside a loose `try/except` after saving the document, without hash chaining.


- **What was wrong:** If writing the audit log failed (or two requests happened together), the file upload/share still succeeded with a gap in the audit log.


- **What I changed:** Stored audit events in a separate database (`MONGODB_AUDIT_DATABASE`) with HMAC-SHA256 hash chaining (`prev_hash` + `entry_hash`), and wrapped uploads, shares, renames, and deletes in `execute_audited_operation()` so the operation rolls back if the audit write fails (`tests/test_audit.py`).




                     DAY 4 — 10 Dec 2026 — Email Delivery Failing on Render Free Tier




- **What I asked for:** Send 6-digit OTP verification emails from the live Render deployment using Gmail SMTP.


- **What the AI gave me:** Standard Python `smtplib` code on port 587.


- **What was wrong:** Render's free tier blocks outbound SMTP ports, so every OTP request got stuck and returned `503`. When I tried an Apps Script webhook, it returned `200 OK` even when the body said `"Unauthorized"`, so the app thought the email was sent.


- **What I changed:** Added HTTPS email API support (Brevo, Resend, and Webhook) in `EmailService`, made it check the response body for errors, and cleaned up pending OTP records whenever email delivery fails (`tests/test_security_hardening.py`).




                          ### DAY 5 — 10 Dec 2026 — Exposing Email in `/verify-email` URL



- **What I asked for:** After a user registers, send them to `/verify-email` to type their OTP.


- **What the AI gave me:** It redirected to `/verify-email?email=...` with the user's email in the URL.


- **What was wrong:** Putting an email address in the query string leaks user info into browser history and server logs.



- **What I changed:** Switched it to a signed `HttpOnly` cookie (`_set_pending_email_cookie`) read only by the Flask backend.




              ### DAY 6 — 12 Dec 2026 — Smart Forgot Password, Team Leader Emails, Rename & Viewer Speed




- **What I asked for:** Remove manual role tabs from Forgot Password, let admins create `User` and `Team Leader` accounts with automatic activation emails, add a pencil button to rename uploaded files, and fix lag when opening documents.


- **What the AI gave me:** Earlier versions had separate Personal/Org/Admin tabs on Forgot Password, blocked dots (`.`) in renamed filenames, and re-downloaded the whole PDF from GridFS for every single page preview with slow PNG compression.


- **What I changed:** Made Forgot Password detect the account role automatically on the backend without leaking whether an email exists; added `team_leader` role + single-use SHA-256 hashed activation links (never emailing passwords, and rolling back the user if email fails); allowed dots in renamed filenames (`PATCH /api/documents/<id>`); and added lazy loading + an in-memory preview cache behind live permission checks (`tests/test_enhancements.py`).






                  DAY 7  -- 13/12/2026----INTEGRATED AUTO MAIL SYSTEM AFTER CREATING OGIN CREDINTIALS FOR ORGANISATION USERS BY ADMIN



What I asked for: After an admin creates login credentials for an organisation user or team leader, remove the manual copy-credentials popup and instead ask Yes/No permission to auto-mail the credentials—only showing that popup if the email and inputs are valid.



What the AI gave me: First it showed a "Copy Credentials" modal after creating the user, and when switched to the Yes/No auto-mail popup, the popup still opened even if the email address was already registered.



What was wrong: Admins should not have to manually copy passwords, and showing "Send Auto-Mail?" for a duplicate email wastes a step before failing on the server.


What I changed: Removed the manual copy-credentials popup, added a server-side check to verify the email, username, and password before showing any popup, and added a simple Yes/No confirmation asking the admin whether to automatically email the credentials or create the account without sending an email.