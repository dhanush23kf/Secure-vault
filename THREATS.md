                                     Threats and How TrustVault Stops Them


Here are the ways someone might try to open or mess with files that are not theirs, and how my app stops each one.

---

## 1. Guessing another person's file ID
- **The problem:** Someone logs in and tries to change the document ID in the address bar or request to open someone else's private file.


- **How I stop it:** Every time a user asks for a file, the server checks the database to see if they own it or if it was shared with them. If not, the server blocks the request and saves a denied-access record in the audit log.


- **How I tested it:** Logged in as a normal user and tried to open another user's private document directly, confirming every request is blocked.

## 2. Opening a file after access is removed


- **The problem:** A user saves an old download link or starts downloading a big file right before the owner removes their access.


- **How I stop it:** There are no public file links. Every page view and download checks the database live. While a file is downloading, the server keeps checking permission on every part of the file and stops the download immediately if access is revoked.


- **How I tested it:** Shared a file, revoked access, and verified that old links and active downloads stop working right away.



## 3. Downloading a file when only View is allowed


- **The problem:** Someone who only has view permission tries to download the original file directly.


- **How I stop it:** Downloads are only allowed for the owner or users with download permission. Users with view permission only see safe preview images or plain text, never the original file.


- **How I tested it:** Gave a user view-only permission and confirmed they can preview the document but are blocked from downloading it.



## 4. Changing, sharing, renaming, or deleting someone else's file


- **The problem:** Another user or an admin tries to share, rename, or delete a file they do not own.


- **How I stop it:** Only the person who uploaded the file is allowed to share, revoke, rename, or delete it. The server checks ownership before doing any of those actions.


- **How I tested it:** Tried sharing, renaming, and deleting a document from another user's account and an admin account, confirming all attempts are refused.



## 5. Changing or deleting the audit log



- **The problem:** Someone tries to edit or delete old log entries to hide what they did, or upload a file when logging fails.


- **How I stop it:** There is no edit or delete option for audit logs anywhere in the app. Every log entry is chained to the previous one with a security hash so any change is detected right away. If writing a log fails, the upload or share is cancelled.


- **How I tested it:** Verified every action writes a log, simulated tampering with a log entry to confirm it gets caught, and tested that failed log writes cancel the action.




## 7. Fake requests, old logins, and cross-company access


- **The problem:** Someone tries to send fake form requests, reuse an old login after logging out, guess passwords or OTP codes, or share files with another company.


- **How I stop it:** Every action checks a security token, logging out removes the session on the server, repeated wrong logins or OTPs are blocked, and company files stay strictly inside the same company.


- **How I tested it:** Tested missing security tokens, logged-out sessions, repeated wrong passwords, and sharing across two separate companies.
