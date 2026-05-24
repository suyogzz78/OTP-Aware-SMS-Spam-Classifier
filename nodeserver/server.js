import express from "express";
import cors from "cors";
import axios from "axios";

const app = express();
app.use(cors());
app.use(express.json());

const PYTHON_URL = process.env.PYTHON_URL|| "http://localhost:5000/predict";

app.get("/health", (re1q, res) => {
  res.json({ status: "ok", timestamp: new Date().toISOString() });
});

app.post("/api/checkspam", async (req, res) => {
  try {
    const { message } = req.body;

    if (!message) {
      return res.status(400).json({ error: "Your input message is required" });
    }

    //after getting the messages we need to send the message to the python
    const response = await axios.post(PYTHON_URL, { message });
    const result = response.data;

    //for otp prediction if the python detects it is otp then return this json
    if (result.prediction === "otp") {
      return res.json({
        success: true,
        category: "otp",
        is_otp: true,
        is_spam: false,
        message: message,
        action: "verify_otp",
        confidence: result.confidence, //here the confidence value willbe 1 if its otp as se are following a certain template
      });
    }

    // for spam prediction if the confidence is graeter than 0.5 then we will predic the spam and categorize it to spam

    if (result.prediction === "spam") {
      return res.json({
        success: true,
        category: "spam",
        is_otp: false,
        is_spam: true,
        message: message,
        action: "block",
        confidence: result.confidence,
      });
    }

    // Ham response (promotional, transactional, or ham)
    return res.json({
      success: true,
      category: result.prediction,
      is_otp: false,
      is_spam: false,
      confidence: result.confidence,
      message: message,
      action: "allow",
      notify_user: result.prediction === "transactional",
      is_promotional: result.prediction === "promotional",
      is_transactional: result.prediction === "transactional",
      is_ham: result.prediction === "ham",
    });
  } catch (error) {
    res.status(500).json({
      success: false,
      error: "Failed to check message",
      details: error.message,
    });
  }
});

app.post("/api/batchpredict", async (req, res) => {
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

    const response = await axios.post("http://localhost:5000/batch_predict", {
      messages: messages, // ← Pass the array
    });

    return res.json(response.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// Start server
const PORT = 3000;
const server = app.listen(PORT, () => {
  console.log(`✅ Node.js server running on port ${PORT}`);
});

// Handle shutdown gracefully
process.on("SIGINT", () => {
  server.close(() => {
    process.exit(0);
  });
});
