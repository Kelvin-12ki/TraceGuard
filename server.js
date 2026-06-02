const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
require("dotenv").config();
const { MongoClient } = require("mongodb");

const ROOT = __dirname;
const PUBLIC_FILES = new Set(["/", "/index.html", "/styles.css", "/script.js"]);
const PORT = Number(process.env.PORT || 3000);
const SESSION_TTL_MS = 1000 * 60 * 60 * 8;
const PBKDF2_ITERS = 120000;
const MONGODB_URI = process.env.MONGODB_URI || "mongodb://127.0.0.1:27017";
const MONGODB_DB_NAME = process.env.MONGODB_DB_NAME || "traceguard";
const client = new MongoClient(MONGODB_URI);
let usersCollection;
let incidentsCollection;
let auditCollection;
let logsCollection;
let sessionsCollection;

const adminEmail = process.env.TRACEGUARD_ADMIN_EMAIL || "admin@traceguard.local";
const adminPassword = process.env.TRACEGUARD_ADMIN_PASSWORD;
const analystEmail = process.env.TRACEGUARD_ANALYST_EMAIL || "analyst@traceguard.local";
const analystPassword = process.env.TRACEGUARD_ANALYST_PASSWORD;

if (!adminPassword || !analystPassword) {
  throw new Error("Set TRACEGUARD_ADMIN_PASSWORD and TRACEGUARD_ANALYST_PASSWORD before starting TraceGuard.");
}

const demoIncidents = [
  {
    id: "TG-2041",
    title: "Admin login from new region",
    asset: "Staff Portal",
    severity: "critical",
    status: "open",
    time: "09:19",
    user: "admin@kiagoimports.com",
    ip: "197.248.12.91",
    location: "Unknown region",
    action: "Freeze session and require MFA",
    explainer: "This account usually signs in from Nairobi. The session changed security settings immediately after login.",
    story: [
      ["09:14", "Three failed attempts against the admin account."],
      ["09:17", "Login from a new ASN detected."],
      ["09:19", "Password policy and invoice export opened."]
    ]
  },
  {
    id: "TG-2042",
    title: "Repeated failed sign-ins",
    asset: "Staff Portal",
    severity: "high",
    status: "investigating",
    time: "09:02",
    user: "sales@kiagoimports.com",
    ip: "102.67.18.44",
    location: "Nairobi, KE",
    action: "Monitor and rate-limit account",
    explainer: "The same account failed five times in under four minutes. This often precedes credential stuffing.",
    story: [
      ["08:57", "Failed login burst began."],
      ["09:00", "Password reset page opened twice."],
      ["09:02", "Activity paused after rate limiting."]
    ]
  },
  {
    id: "TG-2043",
    title: "Suspicious file export",
    asset: "Finance App",
    severity: "high",
    status: "open",
    time: "08:41",
    user: "accounts@kiagoimports.com",
    ip: "41.90.12.86",
    location: "Mombasa, KE",
    action: "Review export and confirm business need",
    explainer: "A bulk export started immediately after a permissions change. That combination is worth checking.",
    story: [
      ["08:37", "Permissions page viewed."],
      ["08:39", "Export of invoice data requested."],
      ["08:41", "Bulk download completed."]
    ]
  },
  {
    id: "TG-2044",
    title: "MFA challenge refused",
    asset: "Mail Relay",
    severity: "medium",
    status: "resolved",
    time: "08:05",
    user: "support@kiagoimports.com",
    ip: "196.201.88.22",
    location: "Kisumu, KE",
    action: "Confirmed legitimate after callback",
    explainer: "The location was unusual, but the device matched a known staff phone and the user verified the session.",
    story: [
      ["08:00", "New device requested access."],
      ["08:03", "MFA push denied."],
      ["08:05", "Helpdesk confirmed the user."]
    ]
  },
  {
    id: "TG-2045",
    title: "Outbound traffic spike",
    asset: "File Server",
    severity: "medium",
    status: "investigating",
    time: "Yesterday",
    user: "backup-service",
    ip: "10.12.0.19",
    location: "Internal",
    action: "Check scheduled backup window",
    explainer: "The spike aligns with a backup job, but the file pattern is slightly different from the normal nightly archive.",
    story: [
      ["23:18", "New transfer burst began."],
      ["23:24", "Archive job exceeded baseline by 18%."],
      ["23:31", "On-call analyst flagged the delta."]
    ]
  },
  {
    id: "TG-2046",
    title: "Privilege elevation request",
    asset: "Inventory App",
    severity: "low",
    status: "resolved",
    time: "Yesterday",
    user: "warehouse@kiagoimports.com",
    ip: "10.12.0.44",
    location: "Internal",
    action: "Approved by manager",
    explainer: "A routine role update was approved by the manager and matched the weekly access change list.",
    story: [
      ["11:02", "Request submitted."],
      ["11:15", "Manager approved."],
      ["11:17", "Role updated."]
    ]
  }
];

async function ensureDatabase() {
  await client.connect();
  const db = client.db(MONGODB_DB_NAME);
  usersCollection = db.collection("users");
  incidentsCollection = db.collection("incidents");
  auditCollection = db.collection("audit");
  logsCollection = db.collection("logs");
  sessionsCollection = db.collection("sessions");

  await Promise.all([
    usersCollection.createIndex({ id: 1 }, { unique: true }),
    usersCollection.createIndex({ email: 1 }, { unique: true }),
    incidentsCollection.createIndex({ id: 1 }, { unique: true }),
    incidentsCollection.createIndex({ createdAt: -1 }),
    auditCollection.createIndex({ timestamp: -1 }),
    logsCollection.createIndex({ timestamp: -1 }),
    sessionsCollection.createIndex({ token: 1 }, { unique: true }),
    sessionsCollection.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 })
  ]);

  const demoUsers = [
    {
      id: "user-admin",
      name: "Kelvin Kiago",
      email: adminEmail,
      role: "admin",
      salt: "f8f11f8f6f7c2ef8df8b5e0f1f0d8f11",
      hash: pbkdf2Hash(adminPassword, "f8f11f8f6f7c2ef8df8b5e0f1f0d8f11")
    },
    {
      id: "user-analyst",
      name: "Amina Doe",
      email: analystEmail,
      role: "analyst",
      salt: "a4c1d9f2e3b74b2ea2fb6d1a6ef0b122",
      hash: pbkdf2Hash(analystPassword, "a4c1d9f2e3b74b2ea2fb6d1a6ef0b122")
    }
  ];

  if ((await usersCollection.countDocuments()) === 0) {
    await usersCollection.insertMany(demoUsers);
  }

  if ((await incidentsCollection.countDocuments()) === 0) {
    const base = Date.now();
    const seededIncidents = demoIncidents.map((incident, index) => ({
      ...incident,
      createdAt: new Date(base - (demoIncidents.length - index) * 60000),
      updatedAt: new Date(base - (demoIncidents.length - index) * 60000)
    }));
    await incidentsCollection.insertMany(seededIncidents);
  }
}

async function readJson(file) {
  if (file === "users.json") {
    return usersCollection.find({}, { projection: { _id: 0 } }).sort({ name: 1 }).toArray();
  }
  if (file === "incidents.json") {
    return incidentsCollection.find({}, { projection: { _id: 0 } }).sort({ createdAt: -1 }).toArray();
  }
  if (file === "audit.json") {
    return auditCollection.find({}, { projection: { _id: 0 } }).sort({ timestamp: -1 }).limit(250).toArray();
  }
  throw new Error(`Unknown collection file: ${file}`);
}

async function writeJson(file, data) {
  if (file === "users.json") {
    await usersCollection.deleteMany({});
    if (data.length) {
      await usersCollection.insertMany(data);
    }
    return;
  }
  if (file === "incidents.json") {
    await incidentsCollection.deleteMany({});
    if (data.length) {
      await incidentsCollection.insertMany(data);
    }
    return;
  }
  if (file === "audit.json") {
    await auditCollection.deleteMany({});
    if (data.length) {
      await auditCollection.insertMany(data);
    }
    return;
  }
  throw new Error(`Unknown collection file: ${file}`);
}

function pbkdf2Hash(password, salt) {
  return crypto.pbkdf2Sync(password, salt, PBKDF2_ITERS, 32, "sha256").toString("hex");
}

function verifyPassword(password, user) {
  return crypto.timingSafeEqual(
    Buffer.from(pbkdf2Hash(password, user.salt), "hex"),
    Buffer.from(user.hash, "hex")
  );
}

function createToken() {
  return crypto.randomBytes(24).toString("hex");
}

function json(res, statusCode, payload) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(payload));
}

function text(res, statusCode, payload, contentType = "text/plain; charset=utf-8") {
  res.writeHead(statusCode, {
    "Content-Type": contentType,
    "Cache-Control": "no-store"
  });
  res.end(payload);
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) {
        reject(new Error("Payload too large"));
        req.destroy();
      }
    });
    req.on("end", () => {
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch (error) {
        reject(new Error("Invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

function getToken(req) {
  const auth = req.headers.authorization || "";
  if (!auth.startsWith("Bearer ")) {
    return "";
  }
  return auth.slice(7).trim();
}

async function getSession(req) {
  const token = getToken(req);
  if (!token) {
    return null;
  }
  const session = await sessionsCollection.findOne({ token }, { projection: { _id: 0 } });
  if (!session || session.expiresAt < new Date()) {
    if (session) {
      await sessionsCollection.deleteOne({ token });
    }
    return null;
  }
  return session;
}

async function requireAuth(req, res) {
  const session = await getSession(req);
  if (!session) {
    json(res, 401, { error: "Unauthorized" });
    return null;
  }
  return session;
}

async function recordAudit(entry) {
  await auditCollection.insertOne({
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry
  });
  const overflow = await auditCollection
    .find({}, { projection: { _id: 1 } })
    .sort({ timestamp: -1 })
    .skip(250)
    .toArray();
  if (overflow.length) {
    await auditCollection.deleteMany({ _id: { $in: overflow.map((doc) => doc._id) } });
  }
}

async function recordRequestLog(entry) {
  await logsCollection.insertOne({
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry
  });
  const overflow = await logsCollection
    .find({}, { projection: { _id: 1 } })
    .sort({ timestamp: -1 })
    .skip(250)
    .toArray();
  if (overflow.length) {
    await logsCollection.deleteMany({ _id: { $in: overflow.map((doc) => doc._id) } });
  }
}

async function buildAdminOverview() {
  const [users, incidents, audits, logs, sessions] = await Promise.all([
    readJson("users.json"),
    readJson("incidents.json"),
    readJson("audit.json"),
    logsCollection.find({}, { projection: { _id: 0 } }).sort({ timestamp: -1 }).limit(50).toArray(),
    sessionsCollection.find({}, { projection: { _id: 0 } }).sort({ createdAt: -1 }).limit(50).toArray()
  ]);

  const userMap = new Map(users.map((user) => [user.id, user]));
  const sessionsWithUsers = sessions.map((session) => {
    const user = userMap.get(session.userId) || {};
    return {
      token: session.token.slice(0, 8),
      userId: session.userId,
      userName: user.name || session.userId,
      userEmail: user.email || "",
      role: user.role || "",
      expiresAt: session.expiresAt,
      createdAt: session.createdAt
    };
  });

  return {
    ok: true,
    counts: {
      users: users.length,
      incidents: incidents.length,
      audits: audits.length,
      logs: logs.length,
      sessions: sessions.length
    },
    users,
    incidents: incidents.slice(0, 50),
    audits: audits.slice(0, 50),
    logs,
    sessions: sessionsWithUsers
  };
}

async function summaryPayload() {
  const incidents = await readJson("incidents.json");
  const riskScore = Math.max(
    18,
    Math.min(
      96,
      24 +
        incidents.reduce((sum, item) => sum + ({ critical: 18, high: 12, medium: 7, low: 3 }[item.severity] || 0), 0)
    )
  );
  return {
    ok: true,
    riskScore,
    counts: {
      total: incidents.length,
      open: incidents.filter((item) => item.status === "open").length,
      critical: incidents.filter((item) => item.severity === "critical").length
    }
  };
}

function serveStatic(res, fileName) {
  const filePath = path.join(ROOT, fileName);
  if (!fs.existsSync(filePath)) {
    text(res, 404, "Not found");
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const type = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml"
  }[ext] || "application/octet-stream";
  res.writeHead(200, { "Content-Type": type, "Cache-Control": "no-store" });
  fs.createReadStream(filePath).pipe(res);
}

async function route(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);
  const pathname = url.pathname;
  console.log(`[${new Date().toISOString()}] ${req.method} ${pathname}`);
  const apiSession = pathname.startsWith("/api") ? await getSession(req) : null;

  if (pathname.startsWith("/api")) {
    await recordRequestLog({
      method: req.method,
      path: pathname,
      actor: apiSession?.userId || "anonymous"
    });
  }

  if (req.method === "GET" && pathname === "/api/health") {
    const incidents = await readJson("incidents.json");
    return json(res, 200, {
      ok: true,
      service: "TraceGuard",
      auth: Boolean(await getSession(req)),
      counts: {
        incidents: incidents.length,
        users: await usersCollection.countDocuments(),
        audit: await auditCollection.countDocuments()
      }
    });
  }

  if (req.method === "GET" && pathname === "/api/admin/overview") {
    if (!apiSession) {
      return json(res, 401, { error: "Unauthorized" });
    }
    const user = await usersCollection.findOne({ id: apiSession.userId }, { projection: { _id: 0 } });
    if (!user || user.role !== "admin") {
      return json(res, 403, { error: "Forbidden" });
    }
    return json(res, 200, await buildAdminOverview());
  }

  if (req.method === "POST" && pathname === "/api/auth/login") {
    return parseBody(req)
      .then(async ({ email = "", password = "" }) => {
        const user = await usersCollection.findOne(
          { email: String(email).toLowerCase() },
          { projection: { _id: 0 } }
        );
        if (!user || !verifyPassword(String(password), user)) {
          json(res, 401, { error: "Invalid credentials" });
          return;
        }
        const token = createToken();
        await sessionsCollection.insertOne({
          token,
          userId: user.id,
          expiresAt: new Date(Date.now() + SESSION_TTL_MS),
          createdAt: new Date()
        });
        await recordAudit({ actor: user.email, action: "login", target: "TraceGuard", severity: "low" });
        json(res, 200, {
          token,
          user: { id: user.id, name: user.name, email: user.email, role: user.role }
        });
      })
      .catch((error) => json(res, 400, { error: error.message }));
  }

  if (req.method === "GET" && pathname === "/api/auth/me") {
    if (!apiSession) {
      return json(res, 401, { error: "Unauthorized" });
    }
    const user = await usersCollection.findOne({ id: apiSession.userId }, { projection: { _id: 0 } });
    if (!user) {
      return json(res, 401, { error: "Unauthorized" });
    }
    return json(res, 200, { user: { id: user.id, name: user.name, email: user.email, role: user.role } });
  }

  if (req.method === "GET" && pathname === "/api/summary") {
    return json(res, 200, await summaryPayload());
  }

  if (req.method === "GET" && pathname === "/api/incidents") {
    const session = await requireAuth(req, res);
    if (!session) return;
    return json(res, 200, await readJson("incidents.json"));
  }

  if (req.method === "GET" && pathname === "/api/audit") {
    const session = await requireAuth(req, res);
    if (!session) return;
    return json(res, 200, await readJson("audit.json"));
  }

  if (req.method === "POST" && pathname === "/api/incidents") {
    const session = await requireAuth(req, res);
    if (!session) return;
    return parseBody(req)
      .then(async (payload) => {
        const incident = {
          id: payload.id || `TG-${Math.floor(3000 + Math.random() * 500)}`,
          title: String(payload.title || "New alert"),
          asset: String(payload.asset || "Unknown asset"),
          severity: ["critical", "high", "medium", "low"].includes(payload.severity) ? payload.severity : "medium",
          status: ["open", "investigating", "resolved"].includes(payload.status) ? payload.status : "open",
          time: payload.time || new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
          user: String(payload.user || "unknown@local"),
          ip: String(payload.ip || "0.0.0.0"),
          location: String(payload.location || "Unknown"),
          action: String(payload.action || "Review"),
          explainer: String(payload.explainer || "Added from the dashboard."),
          story: Array.isArray(payload.story) ? payload.story : [["just now", "Created from the dashboard."]],
          createdAt: new Date(),
          updatedAt: new Date()
        };
        await incidentsCollection.insertOne(incident);
        await recordAudit({ actor: session.userId, action: "create_incident", target: incident.id, severity: incident.severity });
        json(res, 201, incident);
      })
      .catch((error) => json(res, 400, { error: error.message }));
  }

  if (req.method === "PATCH" && pathname.startsWith("/api/incidents/")) {
    const session = await requireAuth(req, res);
    if (!session) return;
    const id = pathname.split("/").pop();
    return parseBody(req)
      .then(async ({ status }) => {
        const allowed = ["open", "investigating", "resolved"];
        if (!allowed.includes(status)) {
          json(res, 400, { error: "Invalid status" });
          return;
        }
        const incident = await incidentsCollection.findOne({ id }, { projection: { _id: 0 } });
        if (!incident) {
          json(res, 404, { error: "Incident not found" });
          return;
        }
        await incidentsCollection.updateOne(
          { id },
          { $set: { status, updatedAt: new Date() } }
        );
        incident.status = status;
        incident.updatedAt = new Date();
        await recordAudit({ actor: session.userId, action: "update_incident", target: id, severity: incident.severity });
        json(res, 200, incident);
      })
      .catch((error) => json(res, 400, { error: error.message }));
  }

  if (req.method === "GET" && PUBLIC_FILES.has(pathname)) {
    return serveStatic(res, pathname === "/" ? "index.html" : pathname.slice(1));
  }

  const assetPath = path.join(ROOT, pathname);
  if (req.method === "GET" && assetPath.startsWith(ROOT) && fs.existsSync(assetPath) && fs.statSync(assetPath).isFile()) {
    return serveStatic(res, pathname.slice(1));
  }

  text(res, 404, "Not found");
}

async function boot() {
  await ensureDatabase();
  http
    .createServer((req, res) => {
      route(req, res).catch((error) => {
        console.error(error);
        if (!res.headersSent) {
          json(res, 500, { error: "Internal server error" });
          return;
        }
        res.destroy();
      });
    })
    .listen(PORT, () => {
      console.log(`TraceGuard listening on http://localhost:${PORT}`);
    });
}

boot().catch((error) => {
  console.error("TraceGuard failed to start:", error);
  process.exit(1);
});
