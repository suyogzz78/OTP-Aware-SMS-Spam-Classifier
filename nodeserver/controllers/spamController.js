import axios from "axios";

const PYTHON_URL = process.env.PYTHON_URL || "http://localhost:5000";

export const checkSpam = async (req, res) => {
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
        is_spam: false,
        confidence: result.confidence,
      });
    }

    if (result.category === "spam") {
      return res.json({
        success: true,
        is_spam: true,
        confidence: result.confidence,
      });
    }

    return res.json({
      success: true,
      category: result.category,
      is_spam: false,
      confidence: result.confidence,
    });
  } catch (error) {
    console.error("Error:", error.message);
    res.status(error.response?.status || 500).json({
      success: false,
      error: "Failed to check message",
      details: error.message,
      pythonStatus: error.response?.status,
    });
  }
};

export const batchPredict = async (req, res) => {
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
      { messages },
      { headers: { Authorization: token } },
    );

    return res.json(response.data);
  } catch (error) {
    console.error("Batch predict error:", error.message);
    res.status(error.response?.status || 500).json({ 
      error: error.message,
      pythonStatus: error.response?.status 
    });
  }
};