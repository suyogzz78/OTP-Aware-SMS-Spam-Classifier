import { verifyCredentials } from "../config/db.js";
import { generateAccessTokens, generateRefreshTokens, verifyRefreshToken } from "../utils/generatetokens.js";
import redis from "../config/redis.js";
import config from "../config/app.js";

const ACCESS_TOKEN_EXPIRY_MINUTES = Number(config.jwt.accessTokenExpiry) || 15;
const REFRESH_TOKEN_EXPIRY_DAYS = Number(config.jwt.refreshTokenExpiry) || 7;
const ACCESS_TOKEN_EXPIRY_SECONDS = ACCESS_TOKEN_EXPIRY_MINUTES * 60;
const REFRESH_TOKEN_EXPIRY_SECONDS = REFRESH_TOKEN_EXPIRY_DAYS * 24 * 60 * 60;

export const login = async (req, res) => {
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
};

export const refreshToken = async (req, res) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: "Refresh token required" });
    }

    const username = await redis.get(`refresh:${refreshToken}`);
    if (!username) {
      return res.status(401).json({ error: "Invalid or expired refresh token" });
    }

    const decodedtoken = verifyRefreshToken(refreshToken);

    if (!decodedtoken || decodedtoken.username !== username) {
      return res.status(401).json({ error: "Invalid refresh token" });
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
};