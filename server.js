const express = require("express");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cookieParser = require("cookie-parser");
const QRCode = require("qrcode");
const { authenticator } = require("otplib");

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "change-this-secret-before-production";
const OTP_TTL_MS = 3 * 60 * 1000;
const RESEND_COOLDOWN_MS = 25 * 1000;
const MAX_OTP_ATTEMPTS = 3;
const LOCK_AFTER_FAILURES = 5;
const LOCKOUT_MS = 5 * 60 * 1000;

const users = new Map();
const challenges = new Map();
const sessions = new Map();
const loginFailures = new Map();

function id() {
  return crypto.randomBytes(18).toString("hex");
}

function now() {
  return Date.now();
}

function normalizeEmail(value) {
  return String(value || "").trim().toLowerCase();
}

function validPassword(password) {
  return typeof password === "string"
    && password.length >= 8
    && /[A-Z]/.test(password)
    && /[a-z]/.test(password)
    && /[0-9]/.test(password)
    && /[^A-Za-z0-9]/.test(password);
}

function generateOtp() {
  return String(crypto.randomInt(0, 1000000)).padStart(6, "0");
}

function hashOtp(otp) {
  return crypto.createHash("sha256").update(otp).digest("hex");
}

function createChallenge({ userId, channel, purpose = "registration", maxAttempts = MAX_OTP_ATTEMPTS }) {
  const challengeId = id();
  const otp = generateOtp();
  const challenge = {
    challengeId,
    userId,
    channel,
    purpose,
    otpHash: hashOtp(otp),
    expiresAt: now() + OTP_TTL_MS,
    attempts: 0,
    maxAttempts,
    used: false,
    lastSentAt: now()
  };
  challenges.set(challengeId, challenge);

  console.log(`\n[SIMULATED ${channel.toUpperCase()}]`);
  console.log(`OTP: ${otp}`);
  console.log(`Expires in: ${OTP_TTL_MS / 1000}s`);
  console.log(`Challenge: ${challengeId}\n`);

  return challenge;
}

function getUserByEmail(email) {
  return users.get(normalizeEmail(email));
}

function safeUser(user) {
  return {
    id: user.id,
    fullName: user.fullName,
    email: user.email,
    mobile: user.mobile,
    mfaEnabled: user.mfaEnabled
  };
}

function setSessionCookie(res, userId, rememberMe = false) {
  const sessionId = id();
  sessions.set(sessionId, {
    userId,
    createdAt: now(),
    expiresAt: now() + (rememberMe ? 30 * 24 * 60 * 60 * 1000 : 8 * 60 * 60 * 1000)
  });

  res.cookie("sid", sessionId, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: rememberMe ? 30 * 24 * 60 * 60 * 1000 : 8 * 60 * 60 * 1000
  });
}

function sessionUser(req) {
  const sessionId = req.cookies.sid;
  if (!sessionId) return null;
  const session = sessions.get(sessionId);
  if (!session || session.expiresAt < now()) {
    if (sessionId) sessions.delete(sessionId);
    return null;
  }
  return users.get(session.userId) || null;
}

function issueJwt(user) {
  return jwt.sign(
    { sub: user.id, email: user.email, type: "access" },
    JWT_SECRET,
    { expiresIn: "15m" }
  );
}

function authenticateJwt(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Bearer token required." });

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = [...users.values()].find((u) => u.id === payload.sub);
    if (!user) return res.status(401).json({ error: "User not found." });
    req.jwtUser = user;
    next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired JWT." });
  }
}

function requireFields(body, fields) {
  return fields.filter((field) => !String(body?.[field] ?? "").trim());
}

// Registration
app.post("/api/register", async (req, res) => {
  try {
    const missing = requireFields(req.body, ["fullName", "email", "mobile", "password"]);
    if (missing.length) return res.status(400).json({ error: `Missing: ${missing.join(", ")}` });

    const fullName = String(req.body.fullName).trim();
    const email = normalizeEmail(req.body.email);
    const mobile = String(req.body.mobile).trim();
    const password = String(req.body.password);

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    if (!validPassword(password)) {
      return res.status(400).json({
        error: "Password must contain at least 8 characters, one uppercase letter, one number and one special character."
      });
    }
    if (users.has(email)) return res.status(409).json({ error: "An account with this email already exists." });

    const user = {
      id: id(),
      fullName,
      email,
      mobile,
      passwordHash: await bcrypt.hash(password, 12),
      emailVerified: false,
      mobileVerified: false,
      mfaEnabled: false,
      mfaSecret: authenticator.generateSecret(),
      createdAt: new Date().toISOString()
    };

    users.set(email, user);
    const challenge = createChallenge({ userId: user.id, channel: "email", purpose: "registration" });

    return res.json({
      ok: true,
      challengeId: challenge.challengeId,
      next: "email-otp"
    });
  } catch (error) {
    console.error(error);
    return res.status(500).json({ error: "Registration failed." });
  }
});

app.post("/api/send-email-otp", (req, res) => {
  const { challengeId } = req.body;
  const old = challenges.get(challengeId);
  if (!old) return res.status(404).json({ error: "Challenge not found." });

  if (now() - old.lastSentAt < RESEND_COOLDOWN_MS) {
    return res.status(429).json({ error: "Please wait before requesting another code." });
  }

  const fresh = createChallenge({
    userId: old.userId,
    channel: "email",
    purpose: old.purpose,
    maxAttempts: old.maxAttempts
  });

  res.json({ ok: true, challengeId: fresh.challengeId, expiresIn: OTP_TTL_MS / 1000 });
});

app.post("/api/verify-email-otp", (req, res) => {
  return verifyOtp(req, res, "email");
});

function verifyOtp(req, res, channel) {
  const { challengeId, otp } = req.body;
  const challenge = challenges.get(challengeId);
  if (!challenge) return res.status(404).json({ error: "Challenge not found." });
  if (challenge.channel !== channel) return res.status(400).json({ error: "Wrong verification channel." });

  if (challenge.used) return res.status(400).json({ error: "This code has already been used." });
  if (now() > challenge.expiresAt) {
    return res.status(410).json({ error: "Code expired.", code: "OTP_EXPIRED" });
  }
  if (challenge.attempts >= challenge.maxAttempts) {
    return res.status(429).json({ error: "Maximum attempts reached. Please request a new code.", code: "MAX_ATTEMPTS" });
  }

  challenge.attempts += 1;
  if (hashOtp(String(otp || "")) !== challenge.otpHash) {
    const left = Math.max(0, challenge.maxAttempts - challenge.attempts);
    return res.status(401).json({
      error: "Incorrect code. Please try again.",
      attemptsLeft: left,
      code: left === 0 ? "MAX_ATTEMPTS" : "WRONG_OTP"
    });
  }

  challenge.used = true;
  const user = [...users.values()].find((u) => u.id === challenge.userId);
  if (!user) return res.status(404).json({ error: "User not found." });

  if (challenge.purpose === "registration") {
    user.emailVerified = true;
    const sms = createChallenge({ userId: user.id, channel: "sms", purpose: "registration" });
    return res.json({
      ok: true,
      next: "sms-otp",
      challengeId: sms.challengeId,
      userId: user.id
    });
  }

  user.loginEmailVerified = true;
  return res.json({ ok: true, next: "authenticated", userId: user.id });
}

app.post("/api/send-sms-otp", (req, res) => {
  const { challengeId } = req.body;
  const old = challenges.get(challengeId);
  if (!old) return res.status(404).json({ error: "Challenge not found." });

  const fresh = createChallenge({ userId: old.userId, channel: "sms", purpose: old.purpose });
  res.json({ ok: true, challengeId: fresh.challengeId, expiresIn: OTP_TTL_MS / 1000 });
});

app.post("/api/verify-sms-otp", (req, res) => {
  const result = verifyOtp(req, res, "sms");
  return result;
});

// MFA setup
app.post("/api/mfa/setup", async (req, res) => {
  const user = sessionUser(req);
  const userId = req.body.userId;
  const target = user || [...users.values()].find((u) => u.id === userId);
  if (!target) return res.status(401).json({ error: "User not found." });

  const issuer = "SecureID";
  const uri = authenticator.keyuri(target.email, issuer, target.mfaSecret);
  const qrDataUrl = await QRCode.toDataURL(uri, { margin: 1, width: 220 });

  return res.json({
    ok: true,
    qrDataUrl,
    setupKey: target.mfaSecret,
    next: "mfa-verification"
  });
});

app.post("/api/mfa/verify", (req, res) => {
  const { userId, code } = req.body;
  const user = [...users.values()].find((u) => u.id === userId);
  if (!user) return res.status(404).json({ error: "User not found." });

  const valid = authenticator.check(String(code || ""), user.mfaSecret);
  if (!valid) return res.status(401).json({ error: "Invalid code. Please try again." });

  user.mfaEnabled = true;
  return res.json({ ok: true, next: "registration-success" });
});

// Login
app.post("/api/login", async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || "");
  const rememberMe = Boolean(req.body.rememberMe);

  const lock = loginFailures.get(email);
  if (lock?.lockedUntil > now()) {
    return res.status(423).json({ error: "Account temporarily locked. Please try again later.", code: "LOCKED" });
  }

  const user = getUserByEmail(email);
  const valid = user && await bcrypt.compare(password, user.passwordHash);

  if (!valid) {
    const item = loginFailures.get(email) || { failures: 0, lockedUntil: 0 };
    item.failures += 1;
    if (item.failures >= LOCK_AFTER_FAILURES) {
      item.lockedUntil = now() + LOCKOUT_MS;
      item.failures = 0;
    }
    loginFailures.set(email, item);
    return res.status(401).json({ error: "Invalid email or password. Please try again.", code: "INVALID_CREDENTIALS" });
  }

  loginFailures.delete(email);

  if (!user.mfaEnabled) {
    return res.json({
      ok: true,
      mfaRequired: false,
      next: "authenticated",
      user: safeUser(user)
    });
  }

  const challenge = createChallenge({ userId: user.id, channel: "email", purpose: "login" });

  return res.json({
    ok: true,
    mfaRequired: true,
    method: "email",
    challengeId: challenge.challengeId
  });
});

app.post("/api/verify-login-otp", (req, res) => {
  const { challengeId, otp, rememberMe } = req.body;
  const challenge = challenges.get(challengeId);
  if (!challenge) return res.status(404).json({ error: "Challenge not found." });

  if (challenge.used) return res.status(400).json({ error: "This code has already been used." });
  if (now() > challenge.expiresAt) return res.status(410).json({ error: "Code expired.", code: "OTP_EXPIRED" });
  if (challenge.attempts >= challenge.maxAttempts) {
    return res.status(429).json({ error: "Maximum attempts reached. Please request a new code.", code: "MAX_ATTEMPTS" });
  }

  challenge.attempts += 1;
  if (hashOtp(String(otp || "")) !== challenge.otpHash) {
    const left = challenge.maxAttempts - challenge.attempts;
    return res.status(401).json({
      error: "Incorrect code. Please try again.",
      attemptsLeft: Math.max(0, left),
      code: left <= 0 ? "MAX_ATTEMPTS" : "WRONG_OTP"
    });
  }

  challenge.used = true;
  const user = [...users.values()].find((u) => u.id === challenge.userId);
  if (!user) return res.status(404).json({ error: "User not found." });

  setSessionCookie(res, user.id, Boolean(rememberMe));
  return res.json({ ok: true, next: "authenticated", user: safeUser(user) });
});

// Session APIs
app.get("/api/me", (req, res) => {
  const user = sessionUser(req);
  if (!user) return res.status(401).json({ authenticated: false });
  res.json({ authenticated: true, user: safeUser(user) });
});

app.post("/api/logout", (req, res) => {
  const sessionId = req.cookies.sid;
  if (sessionId) sessions.delete(sessionId);
  res.clearCookie("sid");
  res.json({ ok: true });
});

// JWT APIs
app.post("/api/token", async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = String(req.body.password || "");
  const user = getUserByEmail(email);

  if (!user || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: "Invalid credentials." });
  }

  const token = issueJwt(user);
  // The token is intentionally returned only by this token endpoint for the assignment's
  // protected-API demonstration. It is NOT stored in localStorage by the frontend.
  res.json({ accessToken: token, tokenType: "Bearer", expiresIn: 900 });
});

app.get("/api/protected", authenticateJwt, (req, res) => {
  res.json({
    ok: true,
    message: "JWT validated successfully. You can access this protected API.",
    user: safeUser(req.jwtUser)
  });
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

if (require.main === module && !process.env.VERCEL) {
  app.listen(PORT, () => {
    console.log(`SecureID running at http://localhost:${PORT}`);
  });
}

module.exports = app;
