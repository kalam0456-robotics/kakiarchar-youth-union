
"use strict";

const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const helmet = require("helmet");
const cors = require("cors");
const rateLimit = require("express-rate-limit");

const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(express.json({ limit: "15kb" }));

const PORT = Number(process.env.PORT || 3000);
const JWT_SECRET = process.env.JWT_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;

const allowedOrigins = (process.env.CORS_ORIGIN || "")
  .split(",").map(x => x.trim()).filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    callback(new Error("Origin not allowed"));
  }
}));

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSL === "true"
    ? { rejectUnauthorized: false }
    : undefined
});

const generalLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-7",
  legacyHeaders: false
});

const loginLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  message: { success: false, message: "Too many login attempts. Try later." }
});

const registrationLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  message: { success: false, message: "Too many applications. Try later." }
});

const complaintLimit = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  message: { success: false, message: "Too many submissions. Try later." }
});

app.use("/api/", generalLimit);

function fail(res, status, message) {
  return res.status(status).json({ success: false, message });
}

function clean(value, max = 200) {
  return typeof value === "string"
    ? value.trim().slice(0, max)
    : "";
}

function validEmail(value) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

const scopes = ["members", "notices", "complaints", "content"];

function can(user, permission) {
  return user.role === "main_admin" ||
    (user.role === "admin" && user.admin_scope === permission);
}

function requirePermission(permission) {
  return (req, res, next) => {
    if (!can(req.user, permission)) {
      return fail(res, 403, "You do not have permission for this section.");
    }
    next();
  };
}

function tokenFor(user) {
  return jwt.sign(
    { id: user.id, tokenVersion: user.token_version },
    JWT_SECRET,
    {
      expiresIn: "8h",
      issuer: "kakiarchar-youth-union",
      audience: "kyu-web"
    }
  );
}

// Every protected request checks the current database account.
// Suspending an account or changing its token version invalidates old tokens.
async function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

    if (!token) return fail(res, 401, "Login required.");

    const payload = jwt.verify(token, JWT_SECRET, {
      issuer: "kakiarchar-youth-union",
      audience: "kyu-web"
    });

    const result = await pool.query(
      `SELECT id, name, email, role, admin_scope, status, token_version
       FROM users WHERE id = $1`,
      [payload.id]
    );

    const user = result.rows[0];

    if (!user || user.status !== "approved" ||
        user.token_version !== payload.tokenVersion) {
      return fail(res, 401, "Your session is no longer valid. Please log in again.");
    }

    req.user = user;
    next();
  } catch {
    return fail(res, 401, "Invalid or expired login.");
  }
}

function adminOnly(req, res, next) {
  if (!["main_admin", "admin"].includes(req.user.role)) {
    return fail(res, 403, "Admin permission required.");
  }
  next();
}

function mainAdminOnly(req, res, next) {
  if (req.user.role !== "main_admin") {
    return fail(res, 403, "Main Admin permission required.");
  }
  next();
}

async function audit(userId, action, details = {}) {
  await pool.query(
    `INSERT INTO audit_logs (user_id, action, details)
     VALUES ($1, $2, $3)`,
    [userId, action, JSON.stringify(details)]
  );
}

async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(120) NOT NULL,
      email VARCHAR(180) UNIQUE NOT NULL,
      phone VARCHAR(30),
      address VARCHAR(300),
      password_hash TEXT NOT NULL,
      role VARCHAR(20) NOT NULL DEFAULT 'member'
        CHECK (role IN ('member','admin','main_admin')),
      admin_scope VARCHAR(20),
      status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','rejected','suspended')),
      token_version INTEGER NOT NULL DEFAULT 1,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS notices (
      id BIGSERIAL PRIMARY KEY,
      title VARCHAR(200) NOT NULL,
      body TEXT NOT NULL,
      published BOOLEAN NOT NULL DEFAULT TRUE,
      created_by BIGINT REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS complaints (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(120) NOT NULL,
      contact VARCHAR(100),
      message TEXT NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'new'
        CHECK (status IN ('new','reviewing','resolved','closed')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id),
      action VARCHAR(100) NOT NULL,
      details JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    ALTER TABLE users
      ADD COLUMN IF NOT EXISTS admin_scope VARCHAR(20),
      ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1;

    ALTER TABLE notices
      ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

    CREATE INDEX IF NOT EXISTS users_status_idx ON users(status);
    CREATE INDEX IF NOT EXISTS notices_published_idx ON notices(published);
    CREATE INDEX IF NOT EXISTS audit_created_idx ON audit_logs(created_at DESC);
  `);
}

async function createMainAdmin() {
  const email = clean(process.env.MAIN_ADMIN_EMAIL, 180).toLowerCase();
  const password = process.env.MAIN_ADMIN_PASSWORD;

  if (!email || !password) {
    console.log("Main Admin bootstrap not configured.");
    return;
  }

  if (!validEmail(email) || password.length < 14) {
    throw new Error("Set a valid Main Admin email and a password of at least 14 characters.");
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(73190521)");

    const existing = await client.query(
      "SELECT id FROM users WHERE role = 'main_admin' LIMIT 1"
    );

    if (!existing.rowCount) {
      const hash = await bcrypt.hash(password, 12);
      await client.query(
        `INSERT INTO users (name, email, password_hash, role, status)
         VALUES ($1, $2, $3, 'main_admin', 'approved')`,
        ["Main Administrator", email, hash]
      );
      console.log("Initial Main Admin account created.");
    } else {
      console.log("Main Admin already exists. No account changed.");
    }

    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

app.get("/api/health", (req, res) => {
  res.json({ success: true, service: "Kakiarchar Youth Union API" });
});

// MEMBER REGISTRATION
app.post("/api/register", registrationLimit, async (req, res, next) => {
  try {
    const name = clean(req.body.name, 120);
    const email = clean(req.body.email, 180).toLowerCase();
    const phone = clean(req.body.phone, 30);
    const address = clean(req.body.address, 300);
    const password = req.body.password;

    if (!name || !validEmail(email) ||
        typeof password !== "string" || password.length < 12) {
      return fail(res, 400,
        "Name, valid email and password of at least 12 characters are required.");
    }

    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (name, email, phone, address, password_hash)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, name, email, status, created_at`,
      [name, email, phone || null, address || null, hash]
    );

    res.status(201).json({
      success: true,
      message: "Application received. Await admin approval.",
      member: result.rows[0]
    });
  } catch (error) {
    if (error.code === "23505") {
      return fail(res, 409, "This email is already registered.");
    }
    next(error);
  }
});

// LOGIN
app.post("/api/login", loginLimit, async (req, res, next) => {
  try {
    const email = clean(req.body.email, 180).toLowerCase();
    const password = req.body.password;

    if (!validEmail(email) || typeof password !== "string") {
      return fail(res, 400, "Valid email and password required.");
    }

    const result = await pool.query(
      `SELECT id, name, email, password_hash, role,
              admin_scope, status, token_version
       FROM users WHERE email = $1`,
      [email]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return fail(res, 401, "Email or password is incorrect.");
    }

    if (user.status !== "approved") {
      return fail(res, 403, "Account is awaiting approval or is not active.");
    }

    res.json({
      success: true,
      token: tokenFor(user),
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        admin_scope: user.admin_scope
      }
    });
  } catch (error) {
    next(error);
  }
});

// CURRENT ACCOUNT
app.get("/api/me", auth, (req, res) => {
  const u = req.user;
  res.json({
    success: true,
    user: {
      id: u.id,
      name: u.name,
      email: u.email,
      role: u.role,
      admin_scope: u.admin_scope,
      status: u.status
    }
  });
});

// PUBLIC NOTICES
app.get("/api/notices", async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, title, body, created_at, updated_at
       FROM notices WHERE published = TRUE
       ORDER BY created_at DESC LIMIT 100`
    );
    res.json({ success: true, notices: result.rows });
  } catch (error) {
    next(error);
  }
});

// MEMBER MANAGEMENT
app.get("/api/admin/members", auth, adminOnly,
  requirePermission("members"), async (req, res, next) => {
    try {
      const result = await pool.query(
        `SELECT id, name, email, phone, address, status, created_at
         FROM users WHERE role = 'member'
         ORDER BY created_at DESC LIMIT 500`
      );
      res.json({ success: true, members: result.rows });
    } catch (error) {
      next(error);
    }
  }
);

app.patch("/api/admin/members/:id/status", auth, adminOnly,
  requirePermission("members"), async (req, res, next) => {
    try {
      const status = req.body.status;
      if (!["approved", "rejected", "suspended"].includes(status)) {
        return fail(res, 400, "Invalid member status.");
      }

      const result = await pool.query(
        `UPDATE users
         SET status = $1, token_version = token_version + 1
         WHERE id = $2 AND role = 'member'
         RETURNING id, name, email, status`,
        [status, req.params.id]
      );

      if (!result.rowCount) return fail(res, 404, "Member not found.");

      await audit(req.user.id, "member_status_changed", {
        memberId: result.rows[0].id,
        status
      });

      res.json({ success: true, member: result.rows[0] });
    } catch (error) {
      next(error);
    }
  }
);

// NOTICE MANAGEMENT
app.post("/api/admin/notices", auth, adminOnly,
  requirePermission("notices"), async (req, res, next) => {
    try {
      const title = clean(req.body.title, 200);
      const body = clean(req.body.body, 10000);

      if (!title || !body) return fail(res, 400, "Title and notice text required.");

      const result = await pool.query(
        `INSERT INTO notices (title, body, created_by)
         VALUES ($1, $2, $3)
         RETURNING id, title, body, published, created_at`,
        [title, body, req.user.id]
      );

      await audit(req.user.id, "notice_created", {
        noticeId: result.rows[0].id
      });

      res.status(201).json({ success: true, notice: result.rows[0] });
    } catch (error) {
      next(error);
    }
  }
);

app.patch("/api/admin/notices/:id", auth, adminOnly,
  requirePermission("notices"), async (req, res, next) => {
    try {
      const title = clean(req.body.title, 200);
      const body = clean(req.body.body, 10000);
      const published = req.body.published;

      if (!title || !body || typeof published !== "boolean") {
        return fail(res, 400, "Title, body and published status required.");
      }

      const result = await pool.query(
        `UPDATE notices
         SET title = $1, body = $2, published = $3, updated_at = NOW()
         WHERE id = $4
         RETURNING id, title, body, published, updated_at`,
        [title, body, published, req.params.id]
      );

      if (!result.rowCount) return fail(res, 404, "Notice not found.");

      await audit(req.user.id, "notice_updated", {
        noticeId: req.params.id
      });

      res.json({ success: true, notice: result.rows[0] });
    } catch (error) {
      next(error);
    }
  }
);

// COMPLAINT SUBMISSION
app.post("/api/complaints", complaintLimit, async (req, res, next) => {
  try {
    const name = clean(req.body.name, 120);
    const contact = clean(req.body.contact, 100);
    const message = clean(req.body.message, 5000);

    if (!name || !message) {
      return fail(res, 400, "Name and message required.");
    }

    const result = await pool.query(
      `INSERT INTO complaints (name, contact, message)
       VALUES ($1, $2, $3) RETURNING id, created_at`,
      [name, contact || null, message]
    );

    res.status(201).json({
      success: true,
      message: "Your message has been received.",
      complaint: result.rows[0]
    });
  } catch (error) {
    next(error);
  }
});

app.get("/api/admin/complaints", auth, adminOnly,
  requirePermission("complaints"), async (req, res, next) => {
    try {
      const result = await pool.query(
        `SELECT id, name, contact, message, status, created_at
         FROM complaints ORDER BY created_at DESC LIMIT 300`
      );
      res.json({ success: true, complaints: result.rows });
    } catch (error) {
      next(error);
    }
  }
);

app.patch("/api/admin/complaints/:id/status", auth, adminOnly,
  requirePermission("complaints"), async (req, res, next) => {
    try {
      const status = req.body.status;
      if (!["new", "reviewing", "resolved", "closed"].includes(status)) {
        return fail(res, 400, "Invalid complaint status.");
      }

      const result = await pool.query(
        `UPDATE complaints SET status = $1
         WHERE id = $2 RETURNING id, status`,
        [status, req.params.id]
      );

      if (!result.rowCount) return fail(res, 404, "Complaint not found.");

      await audit(req.user.id, "complaint_status_changed", {
        complaintId: req.params.id,
        status
      });

      res.json({ success: true, complaint: result.rows[0] });
    } catch (error) {
      next(error);
    }
  }
);

// MAIN ADMIN: VIEW AND MANAGE ADMIN ACCOUNTS
app.get("/api/main-admin/admins", auth, mainAdminOnly,
  async (req, res, next) => {
    try {
      const result = await pool.query(
        `SELECT id, name, email, role, admin_scope, status, created_at
         FROM users WHERE role IN ('main_admin','admin')
         ORDER BY id`
      );
      res.json({ success: true, admins: result.rows });
    } catch (error) {
      next(error);
    }
  }
);

app.post("/api/main-admin/admins", auth, mainAdminOnly,
  async (req, res, next) => {
    const client = await pool.connect();
    try {
      const name = clean(req.body.name, 120);
      const email = clean(req.body.email, 180).toLowerCase();
      const password = req.body.password;
      const scope = req.body.admin_scope;

      if (!name || !validEmail(email) ||
          typeof password !== "string" || password.length < 14 ||
          !scopes.includes(scope)) {
        return fail(res, 400,
          "Name, valid email, password of at least 14 characters and valid admin scope required.");
      }

      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock(73190521)");

      const count = await client.query(
        `SELECT COUNT(*)::int AS total
         FROM users WHERE role IN ('main_admin','admin')`
      );

      if (count.rows[0].total >= 6) {
        await client.query("ROLLBACK");
        return fail(res, 409, "Maximum of six admin accounts reached.");
      }

      const hash = await bcrypt.hash(password, 12);
      const result = await client.query(
        `INSERT INTO users
         (name, email, password_hash, role, admin_scope, status)
         VALUES ($1, $2, $3, 'admin', $4, 'approved')
         RETURNING id, name, email, role, admin_scope, status`,
        [name, email, hash, scope]
      );

      await client.query(
        `INSERT INTO audit_logs (user_id, action, details)
         VALUES ($1, 'admin_created', $2)`,
        [req.user.id, JSON.stringify({ adminId: result.rows[0].id, scope })]
      );

      await client.query("COMMIT");
      res.status(201).json({ success: true, admin: result.rows[0] });
    } catch (error) {
      await client.query("ROLLBACK");
      if (error.code === "23505") {
        return fail(res, 409, "This email is already registered.");
      }
      next(error);
    } finally {
      client.release();
    }
  }
);

app.patch("/api/main-admin/admins/:id/status", auth, mainAdminOnly,
  async (req, res, next) => {
    try {
      const status = req.body.status;
      if (!["approved", "suspended"].includes(status)) {
        return fail(res, 400, "Status must be approved or suspended.");
      }

      const result = await pool.query(
        `UPDATE users
         SET status = $1, token_version = token_version + 1
         WHERE id = $2 AND role = 'admin'
         RETURNING id, name, email, role, admin_scope, status`,
        [status, req.params.id]
      );

      if (!result.rowCount) return fail(res, 404, "Ordinary admin not found.");

      await audit(req.user.id, "admin_status_changed", {
        adminId: result.rows[0].id,
        status
      });

      res.json({ success: true, admin: result.rows[0] });
    } catch (error) {
      next(error);
    }
  }
);

app.get("/api/main-admin/audit-logs", auth, mainAdminOnly,
  async (req, res, next) => {
    try {
      const result = await pool.query(
        `SELECT id, user_id, action, details, created_at
         FROM audit_logs ORDER BY created_at DESC LIMIT 300`
      );
      res.json({ success: true, logs: result.rows });
    } catch (error) {
      next(error);
    }
  }
);

app.use((req, res) => fail(res, 404, "API endpoint not found."));

app.use((error, req, res, next) => {
  console.error("API error:", error.message);
  if (res.headersSent) return next(error);
  res.status(500).json({
    success: false,
    message: "Internal server error."
  });
});

async function start() {
  if (!DATABASE_URL) {
    throw new Error("DATABASE_URL environment variable is required.");
  }

  if (!JWT_SECRET || JWT_SECRET.length < 32) {
    throw new Error("JWT_SECRET must be at least 32 characters.");
  }

  await setupDatabase();
  await createMainAdmin();

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Kakiarchar Youth Union API listening on port ${PORT}`);
  });
}

start().catch(error => {
  console.error("Startup failed:", error.message);
  process.exit(1);
});
