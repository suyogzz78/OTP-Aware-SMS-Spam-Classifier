import { checkContent } from "../utils/contentFilter.js";

export const contentFilterMiddleware = async (req, res, next) => {
  try {
    const { message } = req.body;

    if(!message){
        return res.status(400).json({
            success:false,
            error:"Message is required for content filtering"
        })
    }

    const result =  checkContent(message);
    if(result.decision !== "PASS")
    {
        return res.status(400).json({
            success:true,
            is_spam:true,
            action:"review",
            confidence: result.riskScore,
        })
    }
    next();
  } catch (error) {
    console.error("Error in content filter middleware:", error);
    return res.status(500).json({
      success: false,
      error: "Internal server error in content filter middleware",
    });
  }
};
