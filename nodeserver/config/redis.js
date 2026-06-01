import { createClient } from "redis";
import "dotenv/config";

const redis = createClient({
    url: process.env.REDIS_HOST,
});

// event listeners
redis.on("connect", () => {
    console.log("Redis connected successfully");
});

redis.on("error", (err) => {
    console.log("Redis connection error:", err);
});

// connect to redis
await redis.connect();

export default redis;