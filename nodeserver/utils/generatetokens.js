import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import crypto from "crypto"
import { randomBytes } from "crypto";

dotenv.config();

const ACCESS_SECRET = process.env.ACCESS_SECRET;
const REFRESH_SECRET = process.env.REFRESH_SECRET;
const ACCESS_EXPIRY = "15m";
const REFRESH_EXPIRY="7d"

export function generateAccessTokens(user) {
  if (!ACCESS_SECRET) {
    throw new Error("ACCESS_SECRET is not defined in environment variables");
  }

  return jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    ACCESS_SECRET,
    { expiresIn: ACCESS_EXPIRY },
  );
}

export function generateRefreshTokens(user) {
  const tokenId = crypto.randomBytes(32).toString("hex");

  return jwt.sign(
    {
      id: user.id,
      username: user.username,
      role: user.role,
      tokenId:tokenId
    },
    REFRESH_SECRET,
    {expiresIn:REFRESH_EXPIRY}
  );
}

export function verifyAccessToken(token) {
    try {
        return jwt.verify(token, ACCESS_SECRET);
    } catch (error) {
        return null;
    }
}

export function verifyRefreshToken(token) {
    try {
        return jwt.verify(token, REFRESH_SECRET);
    } catch (error) {
        return null;
    }
}

