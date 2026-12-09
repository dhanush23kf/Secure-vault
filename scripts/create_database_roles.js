// TrustVault MongoDB Least-Privilege Roles and Runtime Accounts
// Usage (mongosh):
//   mongosh "mongodb://127.0.0.1:27017/admin?replicaSet=rs0" scripts/create_database_roles.js
//
// Set environment variables before running or replace placeholder passwords in production:
//   APP_DB_PASSWORD, AUDIT_DB_PASSWORD

const appPassword = process.env.APP_DB_PASSWORD || "ChangeMeAppUser!2026";
const auditPassword = process.env.AUDIT_DB_PASSWORD || "ChangeMeAuditWriter!2026";

const adminDb = db.getSiblingDB("admin");
const appDbName = process.env.MONGODB_DATABASE || "trustvault";
const auditDbName = process.env.MONGODB_AUDIT_DATABASE || "trustvault_audit";

// 1. Restricted append-only audit role in trustvault_audit
// Allows ONLY:
//   - Reading and inserting audit_events (NO update, NO remove/delete)
//   - Reading and updating audit_heads (NO remove/delete)
const auditDb = db.getSiblingDB(auditDbName);

try {
  auditDb.dropRole("trustvaultAuditWriterRole");
} catch (e) {}

auditDb.createRole({
  role: "trustvaultAuditWriterRole",
  privileges: [
    {
      resource: { db: auditDbName, collection: "audit_events" },
      actions: ["find", "insert"],
    },
    {
      resource: { db: auditDbName, collection: "audit_heads" },
      actions: ["find", "insert", "update"],
    },
  ],
  roles: [],
});

// 2. Least-privilege application role for trustvault business collections + GridFS
const appDb = db.getSiblingDB(appDbName);

try {
  appDb.dropRole("trustvaultAppRole");
} catch (e) {}

appDb.createRole({
  role: "trustvaultAppRole",
  privileges: [
    {
      resource: { db: appDbName, collection: "users" },
      actions: ["find", "insert", "update", "remove"],
    },
    {
      resource: { db: appDbName, collection: "organisations" },
      actions: ["find", "insert", "update"],
    },
    {
      resource: { db: appDbName, collection: "teams" },
      actions: ["find", "insert", "update", "remove"],
    },
    {
      resource: { db: appDbName, collection: "email_verifications" },
      actions: ["find", "insert", "update", "remove"],
    },
    {
      resource: { db: appDbName, collection: "org_password_requests" },
      actions: ["find", "insert", "update"],
    },
    {
      resource: { db: appDbName, collection: "sessions" },
      actions: ["find", "insert", "update"],
    },
    {
      resource: { db: appDbName, collection: "documents" },
      actions: ["find", "insert", "update", "remove"],
    },
    {
      resource: { db: appDbName, collection: "shares" },
      actions: ["find", "insert", "update", "remove"],
    },
    {
      resource: { db: appDbName, collection: "rate_limits" },
      actions: ["find", "insert", "update", "remove"],
    },
    {
      resource: { db: appDbName, collection: "fs.files" },
      actions: ["find", "insert", "update", "remove"],
    },
    {
      resource: { db: appDbName, collection: "fs.chunks" },
      actions: ["find", "insert", "update", "remove"],
    },
  ],
  roles: [],
});

// 3. Create dedicated runtime users (never grant dbAdmin, userAdmin, or root)
function upsertUser(targetDb, username, pwd, roles) {
  const existing = targetDb.getUser(username);
  if (existing) {
    targetDb.updateUser(username, { pwd: pwd, roles: roles });
    print(`Updated user ${username}`);
  } else {
    targetDb.createUser({ user: username, pwd: pwd, roles: roles });
    print(`Created user ${username}`);
  }
}

// Separate audit-only writer account (for MONGODB_AUDIT_URI)
upsertUser(auditDb, "trustvault_audit_writer", auditPassword, [
  { role: "trustvaultAuditWriterRole", db: auditDbName },
]);

// Combined runtime account when business + audit share one deployment for multi-DB ACID transactions
// Note: even in combined mode, audit_events has ONLY find + insert (never update/remove).
upsertUser(adminDb, "trustvault_runtime", appPassword, [
  { role: "trustvaultAppRole", db: appDbName },
  { role: "trustvaultAuditWriterRole", db: auditDbName },
]);

print("TrustVault least-privilege roles and users configured successfully.");
