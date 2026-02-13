const express = require("express");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = process.env.PORT || 3000;

// In-memory stores
const loginSessions = {};
const otpStore = {};

// Middleware
app.use(express.json());
app.use(cookieParser());

// Root route
app.get("/", (req, res) => {
  return res.json({
    message: "Authentication Server Running",
    instruction: "Complete login → verify OTP → get token → access protected route",
  });
});

// LOGIN
app.post("/auth/login", (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ error: "Email and password required" });
    }

    const loginSessionId = Math.random().toString(36).substring(7);
    const otp = Math.floor(100000 + Math.random() * 900000);

    loginSessions[loginSessionId] = {
      email,
      createdAt: Date.now(),
      expiresAt: Date.now() + 2 * 60 * 1000,
    };

    otpStore[loginSessionId] = otp;

    console.log(`OTP for session ${loginSessionId}: ${otp}`);

    return res.status(200).json({
      message: "OTP generated (check server console)",
      loginSessionId,
    });
  } catch (err) {
    return res.status(500).json({ error: "Login failed" });
  }
});

// VERIFY OTP
app.post("/auth/verify-otp", (req, res) => {
  try {
    const { loginSessionId, otp } = req.body;

    if (!loginSessionId || !otp) {
      return res.status(400).json({ error: "loginSessionId and otp required" });
    }

    const session = loginSessions[loginSessionId];

    if (!session) {
      return res.status(401).json({ error: "Invalid session" });
    }

    if (Date.now() > session.expiresAt) {
      return res.status(401).json({ error: "Session expired" });
    }

    if (parseInt(otp) !== otpStore[loginSessionId]) {
      return res.status(401).json({ error: "Invalid OTP" });
    }

    res.cookie("session_token", loginSessionId, {
      httpOnly: true,
      maxAge: 15 * 60 * 1000,
    });

    delete otpStore[loginSessionId];

    return res.status(200).json({
      message: "OTP verified successfully",
    });
  } catch (err) {
    return res.status(500).json({ error: "OTP verification failed" });
  }
});

// GENERATE TOKEN
app.post("/auth/token", (req, res) => {
  try {
    const sessionId = req.cookies.session_token;

    if (!sessionId) {
      return res.status(401).json({ error: "Session cookie required" });
    }

    const session = loginSessions[sessionId];

    if (!session) {
      return res.status(401).json({ error: "Invalid session" });
    }

    const accessToken = jwt.sign(
      { email: session.email },
      "default-secret-key",
      { expiresIn: "15m" }
    );

    return res.status(200).json({
      access_token: accessToken,
      expires_in: 900,
    });
  } catch (err) {
    return res.status(500).json({ error: "Token generation failed" });
  }
});

// AUTH MIDDLEWARE
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Bearer token required" });
  }

  const token = authHeader.split(" ")[1];

  try {
    const decoded = jwt.verify(token, "default-secret-key");
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

// PROTECTED ROUTE
app.get("/protected", authMiddleware, (req, res) => {
  return res.json({
    message: "Access granted",
    user: req.user,
    success_flag:
      "FLAG-" +
      Buffer.from(req.user.email + "_COMPLETED_ASSIGNMENT").toString("base64"),
  });
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
