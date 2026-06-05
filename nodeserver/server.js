import express from "express";
import cors from "cors";
import { initializeUsers } from "./config/db.js";
import redis from "./config/redis.js";
import routes from "./routes/index.js";

const app = express();
app.use(cors());
app.use(express.json());

await initializeUsers();

const testUsers = await redis.hGetAll("users");
console.log("Users in Redis:", testUsers);

app.get("/health", (req, res) => {
  res.json({ status: "ok", timestamp: new Date().toISOString() });
});

app.use("/api", routes);

const PORT = Number(process.env.PORT) || 3000;
const server = app.listen(PORT, () => {
  console.log(` Server running on http://localhost:${PORT}`);
 
});

process.on("SIGINT", () => {

  server.close(() => process.exit(0));
});

export default app;