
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
app.use(express.json({ limit: "20kb" }));

const allowedOrigins = (process.env.CORS_ORIGIN || "")
  .split(",").map(x => x.trim()).filter(Boolean);

app.use(cors({
  origin(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error("Origin not allowed"));
  }
}));

app.use("/api/", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 100,
  standardHeaders: "draft-7",
  legacyHeaders: false
}));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === "true"
    ? { rejectUnauthorized: false }
    : undefined
});

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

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

function tokenFor(user) {
  return jwt.sign(
    { id: user.id, role: user.role },
    JWT_SECRET,
    { expiresIn: "8h", issuer: "kakiarchar-youth-union" }
  );
}

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ")
    ? header.slice(7)
    : "";

  if (!token) return fail(res, 401, "Login required");

  try {
    req.user = jwt.verify(token, JWT_SECRET, {
      issuer: "kakiarchar-youth-union"
    });
    next();
  } catch {
    return fail(res, 401, "Invalid or expired login");
  }
}

function adminOnly(req, res, next) {
  if (!["main_admin", "admin"].includes(req.user.role)) {
    return fail(res, 403, "Admin permission required");
  }
  next();
}

function mainAdminOnly(req, res, next) {
  if (req.user.role !== "main_admin") {
    return fail(res, 403, "Main Admin permission required");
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
      status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','rejected','suspended')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS notices (
      id BIGSERIAL PRIMARY KEY,
      title VARCHAR(200) NOT NULL,
      body TEXT NOT NULL,
      published BOOLEAN NOT NULL DEFAULT TRUE,
      created_by BIGINT REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS complaints (
      id BIGSERIAL PRIMARY KEY,
      name VARCHAR(120) NOT NULL,
      contact VARCHAR(100),
      message TEXT NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'new',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id),
      action VARCHAR(100) NOT NULL,
      details JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

async function createMainAdmin() {
  const email = clean(process.env.MAIN_ADMIN_EMAIL, 180).toLowerCase();
  const password = process.env.MAIN_ADMIN_PASSWORD;

  if (!email || !password) {
    console.log("Main Admin bootstrap not configured yet.");
    return;
  }

  if (!validEmail(email) || password.length < 12) {
    throw new Error("Main Admin email invalid or password too short (minimum 12 characters).");
  }

  const existing = await pool.query(
    "SELECT id FROM users WHERE role = 'main_admin' LIMIT 1"
  );

  if (existing.rowCount) {
    console.log("Main Admin already exists; no account changed.");
    return;
  }

  const hash = await bcrypt.hash(password, 12);

  await pool.query(
    `INSERT INTO users (name, email, password_hash, role, status)
     VALUES ($1, $2, $3, 'main_admin', 'approved')`,
    ["Main Administrator", email, hash]
  );

  console.log("Initial Main Admin account created.");
}

app.get("/api/health", (req, res) => {
  res.json({ success: true, service: "Kakiarchar Youth Union API" });
});

// Member registration: new applications require admin approval.
app.post("/api/register", async (req, res, next) => {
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
      `INSERT INTO users
       (name, email, phone, address, password_hash)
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

// Login
app.post("/api/login", async (req, res, next) => {
  try {
    const email = clean(req.body.email, 180).toLowerCase();
    const password = req.body.password;

    if (!validEmail(email) || typeof password !== "string") {
      return fail(res, 400, "Valid email and password required.");
    }

    const result = await pool.query(
      `SELECT id, name, email, password_hash, role, status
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

    const token = tokenFor(user);

    res.json({
      success: true,
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role
      }
    });
  } catch (error) {
    next(error);
  }
});

// Current logged-in account
app.get("/api/me", auth, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, name, email, phone, address, role, status, created_at
       FROM users WHERE id = $1`,
      [req.user.id]
    );
    if (!result.rowCount) return fail(res, 404, "Account not found.");
    res.json({ success: true, user: result.rows[0] });
  } catch (error) {
    next(error);
  }
});

// Public published notices
app.get("/api/notices", async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, title, body, created_at
       FROM notices WHERE published = TRUE
       ORDER BY created_at DESC LIMIT 100`
    );
    res.json({ success: true, notices: result.rows });
  } catch (error) {
    next(error);
  }
});

// Admin: list member applications and accounts
app.get("/api/admin/members", auth, adminOnly, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, name, email, phone, address, role, status, created_at
       FROM users WHERE role = 'member'
       ORDER BY created_at DESC LIMIT 500`
    );
    res.json({ success: true, members: result.rows });
  } catch (error) {
    next(error);
  }
});

// Admin: approve, reject or suspend a member
app.patch("/api/admin/members/:id/status", auth, adminOnly, async (req, res, next) => {
  try {
    const status = req.body.status;
    if (!["approved", "rejected", "suspended"].includes(status)) {
      return fail(res, 400, "Invalid member status.");
    }

    const result = await pool.query(
      `UPDATE users SET status = $1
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
});

// Admin: create a notice
app.post("/api/admin/notices", auth, adminOnly, async (req, res, next) => {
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

    await audit(req.user.id, "notice_created", { noticeId: result.rows[0].id });
    res.status(201).json({ success: true, notice: result.rows[0] });
  } catch (error) {
    next(error);
  }
});

// Admin: update or unpublish a notice
app.patch("/api/admin/notices/:id", auth, adminOnly, async (req, res, next) => {
  try {
    const title = clean(req.body.title, 200);
    const body = clean(req.body.body, 10000);
    const published = req.body.published;

    if (!title || !body || typeof published !== "boolean") {
      return fail(res, 400, "Title, body and published status required.");
    }

    const result = await pool.query(
      `UPDATE notices SET title = $1, body = $2, published = $3
       WHERE id = $4 RETURNING id, title, body, published, created_at`,
      [title, body, published, req.params.id]
    );

    if (!result.rowCount) return fail(res, 404, "Notice not found.");

    await audit(req.user.id, "notice_updated", { noticeId: req.params.id });
    res.json({ success: true, notice: result.rows[0] });
  } catch (error) {
    next(error);
  }
});

// Public complaint submission
app.post("/api/complaints", async (req, res, next) => {
  try {
    const name = clean(req.body.name, 120);
    const contact = clean(req.body.contact, 100);
    const message = clean(req.body.message, 5000);

    if (!name || !message) return fail(res, 400, "Name and message required.");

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

// Admin: read complaints
app.get("/api/admin/complaints", auth, adminOnly, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, name, contact, message, status, created_at
       FROM complaints ORDER BY created_at DESC LIMIT 300`
    );
    res.json({ success: true, complaints: result.rows });
  } catch (error) {
    next(error);
  }
});

// Main Admin: view admin accounts
app.get("/api/main-admin/admins", auth, mainAdminOnly, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, name, email, role, status, created_at
       FROM users WHERE role IN ('main_admin','admin')
       ORDER BY id`
    );
    res.json({ success: true, admins: result.rows });
  } catch (error) {
    next(error);
  }
});

// Main Admin: create up to five additional admins
app.post("/api/main-admin/admins", auth, mainAdminOnly, async (req, res, next) => {
  try {
    const name = clean(req.body.name, 120);
    const email = clean(req.body.email, 180).toLowerCase();
    const password = req.body.password;

    if (!name || !validEmail(email) ||
        typeof password !== "string" || password.length < 12) {
      return fail(res, 400,
        "Name, valid email and password of at least 12 characters required.");
    }

    const count = await pool.query(
      "SELECT COUNT(*)::int AS total FROM users WHERE role IN ('main_admin','admin')"
    );

    if (count.rows[0].total >= 6) {
      return fail(res, 409, "Maximum of six admin accounts reached.");
    }

    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query(
      `INSERT INTO users (name, email, password_hash, role, status)
       VALUES ($1, $2, $3, 'admin', 'approved')
       RETURNING id, name, email, role, status`,
      [name, email, hash]
    );

    await audit(req.user.id, "admin_created", { adminId: result.rows[0].id });
    res.status(201).json({ success: true, admin: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") {
      return fail(res, 409, "This email is already registered.");
    }
    next(error);
  }
});

// Main Admin: deactivate an ordinary admin (cannot deactivate self here)
app.patch("/api/main-admin/admins/:id/status", auth, mainAdminOnly, async (req, res, next) => {
  try {
    const status = req.body.status;
    if (!["approved", "suspended"].includes(status)) {
      return fail(res, 400, "Status must be approved or suspended.");
    }

    const result = await pool.query(
      `UPDATE users SET status = $1
       WHERE id = $2 AND role = 'admin'
       RETURNING id, name, email, role, status`,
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
});

// Main Admin: view activity log
app.get("/api/main-admin/audit-logs", auth, mainAdminOnly, async (req, res, next) => {
  try {
    const result = await pool.query(
      `SELECT id, user_id, action, details, created_at
       FROM audit_logs ORDER BY created_at DESC LIMIT 300`
    );
    res.json({ success: true, logs: result.rows });
  } catch (error) {
    next(error);
  }
});

app.use((req, res) => fail(res, 404, "API endpoint not found."));

app.use((error, req, res, next) => {
  console.error("API error:", error.message);
  if (res.headersSent) return next(error);
  res.status(500).json({ success: false, message: "Internal server error." });
});

async function start() {
  if (!process.env.DATABASE_URL) {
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
