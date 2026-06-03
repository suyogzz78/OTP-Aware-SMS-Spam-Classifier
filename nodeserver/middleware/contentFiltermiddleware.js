import { checkContent } from "../utils/contentFilter.js";
import { aiModerate } from "../utils/geminiModerator.js";

export const contentFilterMiddleware = async (req, res, next) => {
  try {
    const { message } = req.body;

    if(!message){
        return res.status(400).json({
            success:false,
            error:"Message is required for content filtering"
        })
    }

    const Rulebasedresult =  checkContent(message);
    if(Rulebasedresult.decision !== "PASS")
    {
        return res.status(403).json({
            success:true,
            is_spam:true,
            action:"review",
            confidence: Rulebasedresult.riskScore,
            source:"rule-based"
        })
    }

    const aiBasedResult = await aiModerate(message);
    if(aiBasedResult.is_inappropriate )
    {
        return res.status(403).json({
            success:true,
            is_spam:true,
            action:"review",
            confidence: aiBasedResult.confidence,
            source:"ai-based"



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
