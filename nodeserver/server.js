import express from "express";
import cors from "cors";
import axios from "axios";
import { getRefreshToken, initializeUsers, storeRefreshToken, verifyCredentials } from "./config/db.js";
import  { generateAccessTokens, generateRefreshTokens, verifyRefreshToken } from "./utils/generatetokens.js";
import authenticateToken from "./middleware/auth.js";

const app = express();
app.use(cors());
app.use(express.json());

await initializeUsers();

const PYTHON_URL = process.env.PYTHON_URL || "http://localhost:5000";

app.get("/health", (req, res) => {
  res.json({ status: "ok", timestamp: new Date().toISOString() });
});

app.post("/api/login", async (req, res) => {
  const { username, password } = req.body;

  const user = await verifyCredentials(username, password);
  if (!user) {
    return res.status(401).json({
      error: "Invalid credentials, Try again"
    });
  }

  const accessToken = generateAccessTokens(user);
  const refreshToken = generateRefreshTokens(user);

  storeRefreshToken(refreshToken,user.username);

    res.json({
            success: true,
            accessToken: accessToken,
            refreshToken: refreshToken,
            expiresIn: "15m",
            user: { username: user.username, role: user.role }
        });

  
});

app.post("/api/refresh",async(req,res)=>{
  try{

    const { refreshToken } = req.body;

     if(!refreshToken){
      return res.status(401).json({
        error:"Refresh tokens are required"
      })
     }
    
     const decodedtoken = verifyRefreshToken(refreshToken)

     if(!decodedtoken){
      return res.status(401).json({
        error:"Refresh token revoked"
      })
     }

     const refreshtoken = getRefreshToken(refreshToken)

     if(!refreshtoken){
      return res.status(401).json({
        error:"Refresh token revoked "
      })
     }

     const newAccesstoken = generateAccessTokens({
      id:decodedtoken.id,
      username:decodedtoken.username,
      role:decodedtoken.role
     })


     res.json({
      success:true,
      accessToken:newAccesstoken,
      expiresIn:"15m"
     })


  }catch(err){
      res.status(500).json({error:"Refresh failed"})
  }
})

app.post("/api/checkspam", authenticateToken, async (req, res) => {
  try {
    const { message } = req.body;

    if (!message) {
      return res.status(400).json({ error: "Your input message is required" });
    }

    const token = req.headers['authorization'];
    const response = await axios.post(`${PYTHON_URL}/predict`, { message },{headers:{'Authorization':token}});
    const result = response.data;

    if (result.prediction === "otp") {
      return res.json({
        success: true,
        category: "otp",
        is_otp: true,
        is_spam: false,
        message: message,
        action: "verify_otp",
        confidence: result.confidence,
      });
    }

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
    console.error("Error:", error.message);
    res.status(500).json({
      success: false,
      error: "Failed to check message",
      details: error.message,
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
    const token = req.headers['authorization'];
    const response = await axios.post(`${PYTHON_URL}/batch_predict`, {
      messages: messages,
    },{headers:{'Authorization':token}});

    return res.json(response.data);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

const PORT = Number(process.env.PORT) || 3000;
const server = app.listen(PORT, (error) => {
  if (error) {
    if (error.code === "EADDRINUSE") {
      console.error(`Port ${PORT} is already in use. Stop the other process or set a different PORT.`);
    } else {
      console.error("Failed to start Node.js server:", error);
    }

    process.exit(1);
  }

  console.log(` Node.js server running on port ${PORT}`);
  console.log(`📡 Python service URL: ${PYTHON_URL}`);
});

process.on("SIGINT", () => {
  server.close(() => {
    process.exit(0);
  });
});
