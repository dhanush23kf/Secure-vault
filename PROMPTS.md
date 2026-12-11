



I Build this website with "ROLE BASED LOGIN SYSTEM" 

it contain of

 1) organisation admin login (accessed at right corner of login page by clicking "create organisation)

first organisation admin enroll the company name and admin details and generate admin credintials and by using that credintials organisation admin redirect into admin panel

here orgranisation admin can able to create login credintials to the employees who are working in thier organisation ...with that login credintials organisation employees will be login and within organisation documents sharing will be happening..

2) personal login

personal login will be created by individual persons/ non organisational persons...here to share the documents they need to create account and they login and they will upload the file and they will share the files by entering non organisational persons



                propmt i used to build the project




Build **TrustVault**, a production-ready, security-first document-sharing application using HTML, CSS, Vanilla JavaScript, Python, Flask, and MongoDB. Security must be the highest priority. Create a professional, responsive, modern interface with a fully functional backend.

**TECH STACK**
- Frontend: HTML5, CSS3, Vanilla JavaScript.
- Backend: Python Flask with modular architecture.
- Database: MongoDB with proper indexes.
- Authentication: Secure Flask sessions and Argon2id password hashing.
- Storage: Private file storage with no public file URLs.

**CORE FEATURES**
1. User registration, login, logout, and secure session management.
2. Upload documents with private-by-default access.
3. Share documents with registered users using VIEW or DOWNLOAD permissions.
4. VIEW users can preview but cannot download.
5. DOWNLOAD users can preview and download.
6. Owners can grant, modify, and revoke permissions.
7. Revocation must immediately block all previous access routes.
8. Dashboard showing owned documents and received shares.
9. Document management, deletion, and audit history.
10. Admin role with explicitly verified privileges.

**CRITICAL SECURITY REQUIREMENTS**
- Enforce authorization on the server for EVERY document request.
- Verify authentication, ownership, and current permissions directly against MongoDB.
- Prevent IDOR, privilege escalation, unauthorized API access, and document ID guessing.
- Never rely on frontend checks or hidden buttons.
- Never expose storage paths or public download URLs.
- Recheck permissions on every preview and download request.
- Old links, IDs, and tokens must stop working immediately after revocation.
- Only owners or authorized admins can share, revoke, and delete documents.
- Validate uploaded files, MIME types, extensions, filenames, and sizes.
- Prevent SQL/NoSQL injection, XSS, CSRF, path traversal, malicious uploads, and brute-force attacks.
- Use HTTP-only, Secure, SameSite cookies, CSRF protection, session expiration, and login rate limiting.
- Store secrets in environment variables, never in source code.

**AUDIT SYSTEM**
Implement an append-only audit collection recording actor ID, action, document ID, timestamp, and previous-entry hash. Use SHA-256 hash chaining to detect tampering. Record successful uploads, shares, revocations, views, downloads, and logins exactly once. Never expose update or delete operations for audit records.

**SECURITY TESTING**
Write automated tests proving:
G1: Unauthorized users cannot access documents.
G2: Revocation immediately blocks previously authorized users.
G3: VIEW permission cannot download.
G4: Non-owners cannot share, revoke, or delete.
G5: Audit entries cannot be modified or deleted.

Test direct API requests, manipulated IDs, old links, expired sessions, and privilege escalation.

**DELIVERABLES**
Complete working application, responsive UI, Flask backend, MongoDB integration, database indexes, automated tests, README.md, THREATS.md, PROMPTS.md, and deployment configuration.

Use real persistent storage and deploy to a public URL. Never fake functionality. Verify every security guarantee with automated tests before declaring the application complete.




                       CHALLENGES WITH AI




# Challenges Faced During TrustVault Development

### 1. AI-Generated Code Issues
AI-generated code sometimes contained errors, outdated methods, incorrect logic, and incomplete implementations. Some generated features did not integrate properly with the existing project. Manual debugging, code review, and repeated testing were necessary.

### 2. Regular UI Design
Maintaining a consistent and professional UI was challenging. Some AI-generated interfaces looked too generic or had inconsistent layouts, colors, spacing, and components. The design needed additional customization to achieve a clean, user-friendly appearance.

### 3. Duplicate Database Issues
Multiple database connections and repeated collection creation caused duplicate database and data-management issues. Maintaining a single, consistent database structure and preventing duplicate records required careful configuration.

### 4. SMTP Configuration Problems
Email verification and password-related email services faced SMTP authentication failures, configuration errors, connection problems, and delivery issues. Correct SMTP credentials, server settings, and environment variables were essential.

### 5. Login and Authentication Problems
Login pages experienced issues involving session management, password validation, incorrect credentials, authentication failures, and redirect handling. Additional testing was required to ensure secure and reliable authentication.

### 6. Responsive Design Challenges
Making the application flexible across mobile phones, tablets, laptops, and desktops was challenging. Different screen sizes caused layout, spacing, navigation, and component alignment problems. Responsive CSS and device testing helped address these issues.

### 7. Database Management and Control
Managing database changes was another major challenge. Incorrect configuration or unexpected database operations could affect existing records or create inconsistencies. Proper database controls, backups, validation, and migration strategies were necessary to maintain data integrity.

### 8. Overall Learning
These challenges highlighted the importance of not blindly trusting AI-generated code. Every feature requires manual verification, proper testing, security checks, and careful integration before deployment.




DATE :- 5/12/2026

i Done desinging login page firstly but i stuck at login 
page building becuase of how i can integrate role based login system and i desinged my UI in paper and i start propmting to AI

DATE :- 6/12/2026

I completed login page Building and i designed the UI 
and funtinalities of admin dashborad like what admin can do like create username, and password for his employess and giveing credintials to the employes

DATE:-  7/12/2026

i go through with admin UI and all features and funtionalities and creating login credintials for users in orgainsation and start building UI For users ..

DATE:- 8/12/2026

most of my project is completed and i go throgh all the feautres and implementations every day in my local server

DATE :- 9/ 12/2026

I pushed my project into github and check for security issues

DATE :- 10/12/2026

I Put my project into render for server running so finallly my project is in live with good functionalities