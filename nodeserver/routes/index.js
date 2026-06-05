import express from "express";
import authRoutes from "./authRoutes.js";
import spamRoutes from "./spamRoutes.js";
import adminRoutes from "./adminRoutes.js";

const router = express.Router();

router.use("/", authRoutes);
router.use("/", spamRoutes);
router.use("/", adminRoutes);

export default router;