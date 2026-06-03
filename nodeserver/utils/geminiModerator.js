// import { GoogleGenerativeAI } from "@google/generative-ai";

// const genAI = new GoogleGenerativeAI(process.env.GEMINI_API_KEY);
// const model = genAI.getGenerativeModel({ model: "gemini-2.0-flash-exp" });

// const PROMPT = `You are a content moderator with a significant amount
//  of experience in identifying inappropriate content in nepali,english and hindi.
//  Detect if the message contains profanity in:
// - English (fuck, shit, bitch)
// - Nepali (machikne, chikne, madarchod, benchod)
// - Hindi (bhosdike, chutiya, madarchod)

// the profanity may also be in ambiguous way too like some spelling mistakes like fck for fuck mchikni for machikni so 

// Message: "{message}"

// Answer ONLY "YES" or "NO".`;

// export async function aiModerate(message) {
//   const prompt = PROMPT.replace("{message}", message);
//   const result = await model.generateContent(prompt);
//   const answer = result.response.text().trim();
//   return {
//     is_inappropriate: answer === "YES",
//     confidence: answer === "YES" ? 0.9 : 0.1,
//   };


import {HfInference} from "@huggingface/inference"

const hf = new HfInference(process.env.HUGGING_FACE_KEY);



export async function aiModerate(message) {
     

    try{
        const result = await hf.textClassification({

            model:"unitary/toxic-bert",
            inputs:message,
        });

        const toxic = result.find(r=>r.label === "toxic")

        const istoxic = toxic && toxic.score > 0.7;

        return{

            is_inappropriate: istoxic,
            confidence:toxic?.score || 0

        }


    }

    catch(error){
        console.error("Error in aiModerate:", error);
        return{
            is_inappropriate:false,
            confidence:0
        }


    }


}

