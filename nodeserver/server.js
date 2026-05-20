import express from "express";
import cors from "cors";
import axios from "axios";

const app = express();
app.use(cors());
app.use(express.json());

const PYTHON_URL = "http://localhost:5000/predict";

// Health check
app.get("/health", (req, res) => {
  res.json({ status: "ok", timestamp: new Date().toISOString() });
});

// Main endpoint - checks both OTP and spam
app.post("/api/checkspam", async (req, res) => {
  try {
    const { message } = req.body;

    if (!message) {
      return res.status(400).json({ error: "Message is required" });
    }

    console.log(`📝 Checking: ${message.substring(0, 50)}...`);

    // Call Python ML service
    const response = await axios.post(PYTHON_URL, { message });
    const result = response.data;

    // If it's an OTP
    if (result.type === "otp") {
      return res.json({
        success: true,
        category: "otp",
        is_otp: true,
        is_spam: false,
        message: message,
        action: "verify_otp",
      });
    }

    // Regular spam/ham response
    return res.json({
      success: true,
      category: result.prediction,
      is_spam: result.is_spam,
      confidence: result.confidence,
      action: result.is_spam ? "block" : "allow",
    });
  } catch (error) {
   
    res.status(500).json({
      success: false,
      error: "Failed to check message",
      details: error.message,
    });
  }
});

// Batch check multiple messages


const PORT = 3000;
app.listen(PORT, () => {
  console.log(`\n Node.js server running on port ${PORT}`);

});
