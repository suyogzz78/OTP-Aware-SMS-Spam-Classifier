import express from "express";
import cors from "cors";
import axios from "axios";
import {
  initializeUsers,
  verifyCredentials,
} from "./config/db.js";
import {
  generateAccessTokens,
  generateRefreshTokens,
  verifyRefreshToken,
} from "./utils/generatetokens.js";
import authenticateToken from "./middleware/auth.js";
import config from "./config/app.js";
import redis from "./config/redis.js";

const app = express();
app.use(cors());
app.use(express.json());

await initializeUsers();
await initializeUsers();

// Debug: Check what users exist
const testUsers = await redis.hGetAll("users");
console.log("Users in Redis:", testUsers);

const PYTHON_URL = process.env.PYTHON_URL || "http://localhost:5000";
const ACCESS_TOKEN_EXPIRY_MINUTES = Number(config.jwt.accessTokenExpiry) || 15;
const REFRESH_TOKEN_EXPIRY_DAYS = Number(config.jwt.refreshTokenExpiry) || 7;

const ACCESS_TOKEN_EXPIRY_SECONDS = ACCESS_TOKEN_EXPIRY_MINUTES * 60;
const REFRESH_TOKEN_EXPIRY_SECONDS = REFRESH_TOKEN_EXPIRY_DAYS * 24 * 60 * 60;

app.get("/health", (req, res) => {
  res.json({ status: "ok", timestamp: new Date().toISOString() });
});

app.post("/api/login", async (req, res) => {
  try {
    const { username, password } = req.body;

    const user = await verifyCredentials(username, password);
    if (!user) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const accessToken = generateAccessTokens(user);
    const refreshToken = generateRefreshTokens(user);

    await redis.setEx(
      `refresh:${refreshToken}`,
      REFRESH_TOKEN_EXPIRY_SECONDS,
      username,
    );

    const getrefresh = await redis.get(`refresh:${refreshToken}`);

    console.log(`what is refresh value: ${getrefresh}`);

    res.json({
      success: true,
      accessToken: accessToken,
      refreshToken: refreshToken,
      accessTokenExpiry: ACCESS_TOKEN_EXPIRY_SECONDS,
      refreshTokenExpiry: REFRESH_TOKEN_EXPIRY_SECONDS,
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Login failed" });
  }
});

app.get("/api/admin/redis-tokens", authenticateToken, async (req, res) => {
  if (req.user.role !== "developer") {
    return res.status(403).json({ error: "Forbidden" });
  }

  try {
    const keys = await redis.keys("refresh:*");
    const tokens = [];

    for (const key of keys) {
      const username = await redis.get(key);
      const ttl = await redis.ttl(key);

      tokens.push({
        tokenKey: key.substring(0, 80) + "...",
        username: username,
        expiresInSeconds: ttl,
        expiresInHours: Math.round(ttl / 3600),
        expiresInDays: (ttl / 86400).toFixed(2),
      });
    }

    res.json({
      totalActiveTokens: tokens.length,
      tokens: tokens,
      redisMemory: await redis.info("memory"),
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post("/api/refresh", async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: "Refresh token required" });
    }

    const username = await redis.get(`refresh:${refreshToken}`);
    if (!username) {
      return res
        .status(401)
        .json({ error: "Invalid or expired refresh token" });
    }

    const decodedtoken = verifyRefreshToken(refreshToken);

    if (!decodedtoken) {
      return res.status(401).json({
        error: "Refresh token revoked",
      });
    }

    if (decodedtoken.username !== username) {
      return res.status(401).json({ error: "Token user mismatch" });
    }

    const newAccesstoken = generateAccessTokens({
      id: decodedtoken.id,
      username: decodedtoken.username,
      role: decodedtoken.role,
    });

    res.json({
      success: true,
      accessToken: newAccesstoken,
      expiresIn: Number(config.jwt.accessTokenExpiry) * 60 * 60,
    });
  } catch (err) {
    res.status(500).json({ error: "Refresh failed" });
  }
});

app.post("/api/checkspam", authenticateToken, async (req, res) => {
  try {
    const { message } = req.body;

    if (!message) {
      return res.status(400).json({ error: "Your input message is required" });
    }

    const token = req.headers["authorization"];
    const response = await axios.post(
      `${PYTHON_URL}/predict`,
      { message },
      { headers: { Authorization: token } },
    );
    const result = response.data;

    if (result.category === "otp") {
      return res.json({
        success: true,
        category: "otp",
        is_ham:true,
        category: "otp",
        message: message,
        action: "accept",
        confidence: result.confidence,
      });
    }

    if (result.category === "spam") {
      return res.json({
        success: true,
        category: "spam",
        is_spam: true,
        action:"review",
        message: message,

        confidence: result.confidence,
      });
    }

    return res.json({
      // success: true,
      // category: result.category,
      // is_otp: false,
      // is_spam: false,
      // confidence: result.confidence,
      // message: message,
      // action: "allow",
      // notify_user: result.category === "transactional",
      // is_promotional: result.category === "promotional",
      // is_transactional: result.category === "transactional",
      // is_ham: result.category === "ham",

      success: true,
      category:result.category,
      is_ham:true,
      message: message,
      action: "accept",
      confidence: result.confidence,

    });
  } catch (error) {
    console.error("Error:", error.message);
    console.error("Error response status:", error.response?.status);
    console.error("Error response data:", error.response?.data);
    console.error("Error config:", {
      url: error.config?.url,
      method: error.config?.method,
      headers: error.config?.headers,
    });
    res.status(error.response?.status || 500).json({
      success: false,
      error: "Failed to check message",
      details: error.message,
      pythonStatus: error.response?.status,
    });
  }
});

app.post("/api/batchpredict", authenticateToken, async (req, res) => {
  try {
    const { messages } = req.body;

    if (!messages || !Array.isArray(messages)) {
      return res.status(400).json({
        error: "Request must contain 'messages' array",
      });
    }

    if (messages.length > 100) {
      return res.status(400).json({
        error: "Maximum 100 messages per req",
      });
    }
    const token = req.headers["authorization"];
    const response = await axios.post(
      `${PYTHON_URL}/batch_predict`,
      {
        messages: messages,
      },
      { headers: { Authorization: token } },
    );

    return res.json(response.data);
  } catch (error) {
    console.error("Batch predict error:", error.message);
    console.error("Error response status:", error.response?.status);
    console.error("Error response data:", error.response?.data);
    res.status(error.response?.status || 500).json({ 
      error: error.message,
      pythonStatus: error.response?.status 
    });
  }
});
app.delete("/api/admin/remove-user", authenticateToken, async (req, res) => {
    if (req.user.username !== 'DevNestSms') {
        return res.status(403).json({ error: "Forbidden" });
    }
    
    await redis.hDel("users", "NestSms");
    res.json({ message: "User removed" });
});

const PORT = Number(process.env.PORT) || 3000;
const server = app.listen(PORT, (error) => {
  if (error) {
    if (error.code === "EADDRINUSE") {
      console.error(
        `Port ${PORT} is already in use. Stop the other process or set a different PORT.`,
      );
    } else {
      console.error("Failed to start Node.js server:", error);
    }

    process.exit(1);
  }

  console.log(` Node.js server running on port ${PORT}`);
  console.log(`Python service URL: ${PYTHON_URL}`);
});

process.on("SIGINT", () => {
  server.close(() => {
    process.exit(0);
  });
});
