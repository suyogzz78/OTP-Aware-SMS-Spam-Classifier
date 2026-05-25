import jwt from "jsonwebtoken";

const JWT_SECRET = process.env.JWT_SECRET;

export default function generateTokens(user) {
    if (!user || !user.id) {
        throw new Error("Invalid user object");
    }
    
    return jwt.sign(
        { id: user.id },
        JWT_SECRET,
        { expiresIn: "30d" }
    );
}