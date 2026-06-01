import bcrypt from "bcryptjs";
import redis from "./redis.js";

const userCache = new Map();

export async function initializeUsers() {
    const devUserExists = await redis.hExists("users", "DevNestSms");
    const prodUserExists = await redis.hExists("users", "ProdNestSms");
    
    if (!devUserExists) {
        const devPass = await bcrypt.hash("Nestydev@4545", 12);
        const devUserData = JSON.stringify({
            id: "1",
            username: "DevNestSms",
            password: devPass,
            role: "developer",
            createdAt: new Date().toISOString()
        });
        await redis.hSet("users", "DevNestSms", devUserData);
        console.log("✅ DevNestSms user created");
    }
    
    if (!prodUserExists) {
        const prodPass = await bcrypt.hash("Risavshorthair@25", 12);
        const prodUserData = JSON.stringify({
            id: "2",
            username: "ProdNestSms",
            password: prodPass,
            role: "developer",
            createdAt: new Date().toISOString()
        });
        await redis.hSet("users", "ProdNestSms", prodUserData);
        console.log("✅ ProdNestSms user created");
    }
    
    const allUsers = await redis.hGetAll("users");
    for (const [username, userData] of Object.entries(allUsers)) {
        userCache.set(username, JSON.parse(userData));
    }
    
    console.log(`✅ Loaded ${userCache.size} user(s) into cache`);
}

export async function verifyCredentials(username, password) {
    let user = userCache.get(username);
    
    if (!user) {
        const userData = await redis.hGet("users", username);
        if (userData) {
            user = JSON.parse(userData);
            userCache.set(username, user);
        }
    }
    
    console.log(`[AUTH] User found:`, user ? "YES" : "NO");
    
    if (!user) return null;
    
    const isValid = await bcrypt.compare(password, user.password);
    console.log(`[AUTH] Password valid: ${isValid}`);
    
    if (!isValid) return null;
    
    return {
        id: user.id,
        username: user.username,
        role: user.role,
    };
}