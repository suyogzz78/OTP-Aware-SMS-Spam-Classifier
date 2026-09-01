import { checkContent } from "../utils/contentFilter.js";
import { aiModerate } from "../utils/geminiModerator.js";

export const contentFilterMiddleware = async (req, res, next) => {
  try {
    const { message, messages } = req.body;
    const items = messages ?? (message ? [message] : []);

    if (items.length === 0) {
      return res.status(400).json({
        success: false,
        error: "Message is required for content filtering"
      });
    }

    for (const msg of items) {
      const ruleResult = checkContent(msg);
      if (ruleResult.decision !== "PASS") {
        return res.status(403).json({
          success: true,
          is_spam: true,
          action: "review",
          confidence: ruleResult.riskScore,
          source: "rule-based",
          message: msg
        });
      }

      const aiResult = await aiModerate(msg);
      if (aiResult.is_inappropriate) {
        return res.status(403).json({
          success: true,
          is_spam: true,
          action: "review",
          confidence: aiResult.confidence,
          source: "ai-based",
          message: msg
        });
      }
    }

    next();
  } catch (error) {
    console.error("Error in content filter middleware:", error);
    return res.status(500).json({ success: false, error: "Internal server error in content filter middleware" });
  }
};