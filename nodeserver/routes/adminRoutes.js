import express from "express";
import { getRedisTokens, removeUser } from "../controllers/adminController.js";
import authenticateToken from "../middleware/auth.js";

const router = express.Router();

router.get("/admin/redis-tokens", authenticateToken, getRedisTokens);
router.delete("/admin/remove-user", authenticateToken, removeUser);

export default router;