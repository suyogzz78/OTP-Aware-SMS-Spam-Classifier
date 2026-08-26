import express from "express";
import { checkSpam, batchPredict } from "../controllers/spamController.js";
import authenticateToken from "../middleware/auth.js";
import { contentFilterMiddleware } from "../middleware/contentFiltermiddleware.js";

const router = express.Router();

router.post("/checkspam", authenticateToken, contentFilterMiddleware, checkSpam);
router.post("/batchpredict", authenticateToken, contentFilterMiddleware, batchPredict);

export default router;