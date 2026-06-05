import redis from "../config/redis.js";

export const getRedisTokens = async (req, res) => {
  if (req.user.role !== "developer") {
    return res.status(403).json({ error: "Forbidden" });
  }

  try {
    const keys = await redis.keys("refresh:*");
    const tokens = [];

    for (const key of keys) {
      const username = await redis.get(key);
      const ttl = await redis.ttl(key);

      tokens.push({
        tokenKey: key.substring(0, 80) + "...",
        username: username,
        expiresInSeconds: ttl,
        expiresInHours: Math.round(ttl / 3600),
        expiresInDays: (ttl / 86400).toFixed(2),
      });
    }

    res.json({
      totalActiveTokens: tokens.length,
      tokens: tokens,
      redisMemory: await redis.info("memory"),
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
};

export const removeUser = async (req, res) => {
  if (req.user.username !== 'DevNestSms') {
    return res.status(403).json({ error: "Forbidden" });
  }
  
  await redis.hDel("users", "NestSms");
  res.json({ message: "User removed" });
};