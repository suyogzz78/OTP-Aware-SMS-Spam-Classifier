// test-ai.js
import dotenv from "dotenv";
import { aiModerate } from "./geminiModerator.js";

dotenv.config();

async function test() {
    console.log("🧪 Testing AI Moderator\n");
    
    const testMessages = [
        "fuck you",
        "hello world", 
        "machikne",
        "you are stupid",
        "motherfucker",
        "how are you?"
    ];
    
    for (const msg of testMessages) {
        console.log(`\n Message: "${msg}"`);
        try {
            const result = await aiModerate(msg);
            console.log(`   Result:`, result);
        } catch (error) {
            console.log(`    Error:`, error.message);
        }
    }
}

test();