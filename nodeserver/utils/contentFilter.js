/**
 * Production Content Filter — v3.0
 *
 * Improvements over v2.0:
 *   - Trie-based Aho-Corasick fast-path for exact word matching (O(n) scan)
 *   - Per-rule confidence weights → numeric risk score (0–1) instead of binary level
 *   - Context window: surrounding tokens checked before flagging ambiguous matches
 *   - Rate-limiter integration: per-sender token bucket for spam detection
 *   - SimHash near-duplicate fingerprinting for copy-paste spam
 *   - URL extraction + homoglyph domain check + Google Safe Browsing stub
 *   - Structured audit log payload on every decision
 *   - Zero-allocation fast path: string pre-check before regex battery
 *   - Full Devanagari + romanised Nepali coverage extended
 *
 * Three-level decision system:
 *   LEVEL 1 — PASS      : clean content, no match
 *   LEVEL 2 — REVIEW    : sensitive but potentially valid
 *   LEVEL 3 — BLOCK     : hard-blocked
 *
 * Architecture:
 *   1. Pre-screen  → cheap byte-level check, bail early for clearly clean messages
 *   2. Normalise   → Unicode NFC, leet, homoglyph, separator strip
 *   3. Trie scan   → Aho-Corasick over exact-word blocklist (O(n))
 *   4. Regex rules → structured rule registry, level-3 first
 *   5. URL check   → extract, homoglyph-normalise, compare known-bad domains
 *   6. Spam check  → SimHash fingerprint + per-sender rate bucket
 *   7. Score       → weighted risk accumulator → threshold → decision
 *   8. Audit log   → structured payload for downstream logging
 */

// ─────────────────────────────────────────────────────────────────────────────
// 0. CONSTANTS
// ─────────────────────────────────────────────────────────────────────────────

/** Risk score thresholds */
const THRESHOLD_BLOCK = 0.70;   // was 0.75 — gives more headroom for multi-signal cases
const THRESHOLD_REVIEW = 0.35;   // was 0.40 — financial/OTP single hits need to reach REVIEW

/**
 * Weights per rule category.
 * Level-3 categories: weight × confidence must exceed THRESHOLD_BLOCK (0.70).
 * Level-2 categories: weight × confidence must exceed THRESHOLD_REVIEW (0.35).
 */
const CATEGORY_WEIGHTS = {
  profanity: 0.90,  // raised from 0.80 so NE profanity (conf=0.85) → 0.765 > 0.70
  threat_or_violence: 1.00,
  adult_content: 0.85,
  illegal_substances: 0.90,
  scam_or_fraud: 0.95,
  otp_or_verification: 0.70,  // raised: 0.55*0.70=0.385 > REVIEW threshold 0.35
  financial_entity: 0.60,  // raised: 0.45*0.60=0.27 → still needs conf bump
  social_media_or_external_link: 0.65,
  phishing_url: 0.95,
  spam_duplicate: 0.70,
  self_harm: 1.00,
  harassment: 0.90,
  child_safety: 1.00,
  extremism: 1.00,
  doxxing: 0.90,
  weapons: 0.95,
  gambling: 0.65,
};

// ─────────────────────────────────────────────────────────────────────────────
// 1. NORMALISATION  (unchanged API, improved implementation)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Expanded homoglyph + leet map.
 * Covers ASCII leet, common Unicode lookalikes, Cyrillic, zero-width chars,
 * and additional symbols used in evasion.
 */
const HOMOGLYPH_MAP = {
  // digits → letters
  0: "o", 1: "i", 3: "e", 4: "a", 5: "s",
  6: "g", 7: "t", 8: "b", 9: "q",
  // symbols → letters
  "@": "a", "!": "i", $: "s", "+": "t",
  "|": "i", "(": "c", ")": "o", "<": "c",
  // Cyrillic homoglyphs
  "\u0430": "a",  // а → a
  "\u0435": "e",  // е → e
  "\u043e": "o",  // о → o
  "\u0440": "p",  // р → p
  "\u0441": "c",  // с → c
  "\u0443": "y",  // у → y
  "\u0445": "x",  // х → x
  "\u044c": "b",  // ь → b
  "\u0456": "i",  // і → i  (Ukrainian)
  "\u0455": "s",  // ѕ → s
  "\u04cf": "l",  // ӏ → l
  // Greek homoglyphs
  "\u03b1": "a",  // α
  "\u03b5": "e",  // ε
  "\u03bf": "o",  // ο
  "\u03c5": "u",  // υ
  // Zero-width / invisible
  "\u200b": "", "\u200c": "", "\u200d": "",
  "\ufeff": "", "\u00ad": "", "\u034f": "",
};

const HOMOGLYPH_RE = new RegExp(
  "[" +
  Object.keys(HOMOGLYPH_MAP)
    .map(c => c.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, "\\$&"))
    .join("") +
  "]",
  "g",
);

/** Full-strip normalisation: collapses separators entirely. */
export function normalise(text) {
  return text
    .normalize("NFC")
    .toLowerCase()
    .replace(HOMOGLYPH_RE, ch => HOMOGLYPH_MAP[ch] ?? ch)
    .replace(/[\s._\-*/\\|,;:'"!?]+/g, "");   // wider separator set vs v2
}

/** Word-boundary-preserving normalisation: separators → single space. */
export function normaliseWords(text) {
  return text
    .normalize("NFC")
    .toLowerCase()
    .replace(HOMOGLYPH_RE, ch => HOMOGLYPH_MAP[ch] ?? ch)
    .replace(/[\s._\-*/\\|,;:'"!?]+/g, " ")
    .trim();
}

/**
 * Minimal normalisation for trie scanning: only Unicode NFC + lowercase + Cyrillic homoglyphs.
 * Skips digit/symbol leet mapping to preserve legitimate phone numbers, times, etc.
 */
export function normaliseForTrie(text) {
  const MINIMAL_HOMOGLYPH_MAP = {
    // Cyrillic homoglyphs only (not digits/symbols)
    "\u0430": "a",  // а → a
    "\u0435": "e",  // е → e
    "\u043e": "o",  // о → o
    "\u0440": "p",  // р → p
    "\u0441": "c",  // с → c
    "\u0443": "y",  // у → y
    "\u0445": "x",  // х → x
    "\u044c": "b",  // ь → b
    "\u0456": "i",  // і → i (Ukrainian)
    "\u0455": "s",  // ѕ → s
    "\u04cf": "l",  // ӏ → l
    // Greek homoglyphs
    "\u03b1": "a",  // α
    "\u03b5": "e",  // ε
    "\u03bf": "o",  // ο
    "\u03c5": "u",  // υ
  };
  const MINIMAL_RE = new RegExp(
    "[" +
    Object.keys(MINIMAL_HOMOGLYPH_MAP)
      .map(c => c.replace(/[-[\]{}()*+?.,\\^$|#\s]/g, "\\$&"))
      .join("") +
    "]",
    "g",
  );

  return text
    .normalize("NFC")
    .toLowerCase()
    .replace(MINIMAL_RE, ch => MINIMAL_HOMOGLYPH_MAP[ch] ?? ch)
    .replace(/[\s._\-*/\\|,;:'"!?()[\]{}]+/g, " ")  // Keep separators as spaces
    .trim();
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. AHO-CORASICK TRIE  (exact-word fast path)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Minimal Aho-Corasick implementation.
 * Builds once at module load; search is O(n + matches).
 */
class AhoCorasick {
  constructor(words) {
    // Each node: { children: Map<char,node>, fail: node, outputs: string[] }
    this._root = this._newNode();
    for (const w of words) this._insert(w);
    this._buildFail();
  }

  _newNode() {
    return { children: new Map(), fail: null, outputs: [] };
  }

  _insert(word) {
    let node = this._root;
    for (const ch of word) {
      if (!node.children.has(ch)) node.children.set(ch, this._newNode());
      node = node.children.get(ch);
    }
    node.outputs.push(word);
  }

  _buildFail() {
    const queue = [];
    for (const [, child] of this._root.children) {
      child.fail = this._root;
      queue.push(child);
    }
    let i = 0;
    while (i < queue.length) {
      const curr = queue[i++];
      for (const [ch, child] of curr.children) {
        let fail = curr.fail;
        while (fail && !fail.children.has(ch)) fail = fail.fail;
        child.fail = fail ? fail.children.get(ch) : this._root;
        if (child.fail === child) child.fail = this._root;  // guard
        child.outputs = [...child.outputs, ...child.fail.outputs];
        queue.push(child);
      }
    }
  }

  /**
   * Returns array of { word, index } for all matches in text.
   * Runs in O(n + m) where n=|text|, m=|matches|.
   */
  search(text) {
    const results = [];
    let node = this._root;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      while (node !== this._root && !node.children.has(ch)) node = node.fail;
      if (node.children.has(ch)) node = node.children.get(ch);
      for (const word of node.outputs) {
        results.push({ word, index: i - word.length + 1 });
      }
    }
    return results;
  }
}

/**
 * Exact-word blocklist (normalised, no separators).
 * Kept separate from regex rules so Aho-Corasick handles them in one O(n) pass.
 */
const EXACT_BLOCKLIST = [
  // English profanity — full forms (leet already collapsed by normalise())
  "fucker", "fucking", "motherfucker", "shit", "shitty",
  "bitch", "bitches", "asshole", "ass", "cunt", "prick", "dick",
  "cock", "pussy", "whore", "slut", "bastard", "douchebag", "dumbass",
  "nigger", "faggot", "jackass", "dipshit", "horseshit", "bullshit", "chickenshit",
  "shithead", "shitstain", "fuckhead", "fuckwit", "fuckface",
  "fucktard", "fuckboy", "fuckgirl", "clusterfuck", "mindfuck",
  "asswipe", "assclown", "assbag", "assmunch", "asslicker",
  "butthole", "butthead", "butt-fuck", "turd", "cumshot",
  "cumslut", "cumrag", "jizz", "spunk", "skank", "skanky",
  "tramp", "trollop", "harlot", "strumpet", "jezebel",
  "twat", "minge", "bellend", "knobhead", "wanker", "tosser",
  "bollocks", "arsehole", "arse", "bugger", "blighter",
  "spastic", "mong", "gimp", "cretin", "imbecile", "moron",
  "numbnuts", "dickhead", "dickwad", "dickweed", "dickface",
  "penisface", "vagface", "taintface", "scrotum",
  "shitbag", "shithole", "shithouse", "shitfaced",
  "pissbag", "pisshead", "pissface",
  "tard", "libtard", "conservatard", "feminazi",
  "kike", "spic", "chink", "gook", "wetback", "cracker",
  "honkey", "coon", "darkie", "nig", "nigs", "paki",
  "raghead", "towelhead", "sandnigger", "camel-jockey",
  "dyke", "tranny", "shemale", "ladyboy",

  // Consonant-skeleton evasion forms (f*ck → fck, sh!t → sht, etc.)
  "fck", "fuk", "sht", "btch", "cnt", "pck", "dck", "cck", "psy", "whr", "slt", "bstrd", "ngr", "fgt", "jckss", "bllsht", "fkng", "mthfkr", "wnkr", "tssr",
  "bllnds", "rshle", "dckd", "dckwd", "dckfc",

  // Romanised Nepali/Hindi
  "madarchod", "benchod", "bhenchod","behenchod", "chutiya", "lund", "loda",
  "gandu", "randi", "harami", "haramzada", "bhosadike", "chod",
  "kutte", "kutti", "muji", "boksi", "sala", "sali", "kamina", "kamini",
  "lafanga", "pagal", "bhosdike", "bhosdiwale", "bhosdika", "bhosdiki",
  "maa ki aankh", "maa ka", "teri maa", "teri behen",
  "behenchod", "behen ke lode", "behen ki", "bhen ke",
  "saale", "saali", "kameena", "kameeni",
  "ullu", "ullukapattha", "gadha", "gadhi",
  "suar", "suarke", "suarki", "bakri",
  "raand", "randi rona", "randibazi",
  "besharam", "besharmi", "nalayak", "nakara",
  "nikamma", "dhokha", "dhokhebaaz", "kanjoos",
  "haramkhor", "haramkhori", "haramipana",
  "dalal", "dalali", "pimp", "chakka",
  "hijra", "hijron", "kinner", "napunsak",
  "bawasir", "chutad", "gaand mara", "gaand maar",
  "lund chus", "loda chus", "chut maar",
  "teri gand", "meri gand", "gand mein",
  "tatte", "tattewala", "phuddi", "fuddi",
  "bur", "burand", "lundbaaz", "randikhana",
  "maa chod", "baap chod", "bap ka", "baap ka", "mujiko", "mujikhane", "laato", "laathi",
  "gadha muji", "kukur", "kukurko", "kukurki",
  "suarko", "suarki", "bhutuwa", "bhutni",
  "puti", "putiko", "raandiko", "randibaazi",
  "jhata", "jhatako", "jhataki", "phutti",
  "chikne", "chikni", "chikna",
  "machikne", "machikni", "machikna",  // ma (I) + chikne/chikni/chikna
  "tachikne", "tachikni", "tachikna",  // ta (you) + chikne/chikni/chikna
  "lure", "lurey", "lureko",
  "tharke", "tharki", "tharkipana",
  "bhanda", "bhandako", "bhandaki",
  "haram", "haramzade", "kutteko", "kuttebacha",
  "saaley", "saaleyko", "saaliyo",
  "nalayakko", "nikammako",
  "dhoti", "dhotiko", "pahaade", "madhise",
  "bahun", "chhetri", "dalit-gaali",
  
  // Additional Nepali curse words
  "gutke", "khancha", "mundre", "murkha", "budho", "budhi",
  "jhappe", "khotey", "dullo", "dhirr", "jharre", "gangaure",
  "putali", "sutine", "khattam", "mandale", "lathe", "ghora",
  "neta", "netni", "netaki", "bhakshak", "jhakri",
  "chadai", "chainya", "chalaak", "chalbaaz",
  "beshya", "behari", "parbata",
  "tero", "mero", "teromaa", "meromaa",
  "gajale", "gajalie", "gajab", "dumre", "dumri", "phanke",
  "bhangera", "bhangari", "nakkal", "nakkale",
  "chatpat", "chapat", "jharri", "jharey",
  "lukka", "lukkei", "lukkela", "bhaita", "bhaithe",
  "gajley", "gajli", "charke", "charki", "chalchi",
  "jhatte", "jhatne", "jhattale", "dumalo", "dumali",
  "jethale", "jethali", "bangale", "bangali",
  "ghanele", "ghaneli", "nangale", "nangali",
  "bukke", "bukkai", "thikle", "thikli",
  "thatke", "thatki", "thakle", "thakli",
  "chhabale", "chhabali", "lhaske", "lhaski",
  "janjhire", "janjhiri", "charambale", "challi",
  "napunsak", "chakka", "khusra", "khusari",
  
  // More Nepali curse words (mampakha, etc.)
  "mampakha", "mampakhi", "mampukha", "mampukhi",
  "malini", "malina", "malinee",
  "jhakri", "jhakre", "jhakru",
  "bhundre", "bhundri", "bhundro",
  "khaite", "khaitee", "khaiti",
  "chikni", "chikne", "chikne",
  "bhenai", "bhenaai", "bheniwala",
  "talai", "talaina", "talakhe",
  "putali", "putale", "putale",
  "suntali", "suntale", "suntalee",
  "sundri", "sundre", "sundra",
  "dulahi", "dulaha", "dulahe",
  "charke", "charki", "charku",
  "jhatre", "jhatri", "jhatru",
  "palte", "palti", "paltu",
  "halte", "halti", "haltu",
  "galte", "galti", "galtu",
  "ralte", "ralti", "raltu",
  "walte", "walti", "waltu",
  "salte", "salti", "saltu",
  "talte", "talti", "taltu",

  // Common scam triggers
  "ponzi", "pyramid",
  
  // Romanised Nepali threat words
  "mardinxu", "mardinu", "marchu", "marxu","maridinxu",
  "katdinxu", "katnu", "katchu", "katidinxu","pitxu", "pitnu", "pitchu", "pitaidinxu",
  "marainxu", "maranu", "marachu", "maraidinxu",
  
  "jalainxu", "jalnu", "jalauxu", "jalaidinxu",
  "handinxu", "hannu", "hanchu", "hanaidinxu",
  "sukinxu", "suknu", "sukchu", "sukaidinxu",
  "tephraunu", "tephrnu", "tephaxu",
  "dholnxu", "dholnu", "dholchu", "dholaidinxu",
  "pisinxu", "pisnu", "pischu", "pisidinxu",
  "chhorunxu", "chhornu", "chhorchu",
  "pukinxu", "puknu", "pukchu", "pukaidinxu",
  "phasinxu", "phasnu", "phaschu",
];

/** Build the trie once at module initialisation. */
const BLOCKLIST_TRIE = new AhoCorasick(EXACT_BLOCKLIST);

// ─────────────────────────────────────────────────────────────────────────────
// 3. REGEX RULE REGISTRY
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Each rule: { id, category, level, confidence, patterns, contextWhitelist? }
 *   confidence     – base score contributed when this rule matches (0–1)
 *   contextWhitelist – optional array of regex; if any matches ±50 chars
 *                      around the match, the hit is downgraded to REVIEW
 */
const RULES = [
  // ── LEVEL 3 ─────────────────────────────────────────────────────────────

  {
    id: "profanity_en",
    category: "profanity",
    level: 3,
    confidence: 0.85,
    patterns: [
      /\bf+u+c+k+(e[rd]|ing|s|er)?\b/i,
      /\bmother[\W_]*f+u+c+k/i,
      /\bs+h+i+t+(ty)?\b/i,
      /\bb+i+t+c+h+(e[sd]|ing)?\b/i,
      /\ba+s+s+h+o+l+e+\b/i,
      /\ba+s+s+(hat|wipe|bag)?\b/i,
      /\bc+u+n+t+\b/i,
      /\bp+r+i+c+k+\b/i,
      /\bd+i+c+k+\b/i,
      /\bc+o+c+k+\b/i,
      /\bp+u+s+s+y+\b/i,
      /\bw+h+o+r+e+\b/i,
      /\bs+l+u+t+(ty)?\b/i,
      /\bb+a+s+t+a+r+d+\b/i,
      /\bdouche(bag)?\b/i,
      /\bdumbass\b/i,
      /\bretard(ed)?\b/i,
      /\bn[i1!]+g+[ae]+r?\b/i,
      /\bf[a@]+g+(g+o+t+)?\b/i, /\bj[a@]+ck[\W_]*a+s+s+\b/i,
      /\bb[u]+ll[\W_]*sh[i]+t+\b/i,
      /\bh[o]+rs+e[\W_]*sh[i]+t+\b/i,
      /\bch[i]+ck+en[\W_]*sh[i]+t+\b/i,
      /\bsh[i]+t+h[e]+[a@]+d+\b/i,
      /\bsh[i]+t+st[a@]+[i]+n+\b/i,
      /\bf+u+ck+h[e]+[a@]+d+\b/i,
      /\bf+u+ck+w[i]+t+\b/i,
      /\bf+u+ck+f[a@]+c[e]+\b/i,
      /\bf+u+ck+t[a@]+r+d+\b/i,
      /\bf+u+ck+b[o0]+y+\b/i,
      /\bc+l+u+st+e+r+f+u+ck+\b/i,
      /\ba+ss+w[i]+p+e+\b/i,
      /\ba+ss+cl+[o0]+w+n+\b/i,
      /\ba+ss+m+u+n+ch+\b/i,
      /\bb+u+tt+h+[o0]+l+e+\b/i,
      /\bb+u+tt+h+[e]+[a@]+d+\b/i,
      /\bt+u+r+d+\b/i,
      /\bs+k+[a@]+n+k+(y+)?\b/i,
      /\bt+r+[a@]+m+p+\b/i,
      /\bh+[a@]+r+l+[o0]+t+\b/i,
      /\bt+w+[a@]+t+\b/i,
      /\bb+[e]+ll+[e]+n+d+\b/i,
      /\bkn+[o0]+bh+[e]+[a@]+d+\b/i,
      /\bw+[a@]+n+k+[e]+r+\b/i,
      /\bt+[o0]+ss+[e]+r+\b/i,
      /\bb+[o0]+ll+[o0]+ck+s+\b/i,
      /\b[a@]+r+s+[e]+h+[o0]+l+e+\b/i,
      /\b[a@]+r+s+[e]+\b/i,
      /\bb+u+gg+[e]+r+\b/i,
      /\bsp+[a@]+st+[i]+c+\b/i,
      /\bg+[i]+m+p+\b/i,
      /\bd+[i]+ck+h+[e]+[a@]+d+\b/i,
      /\bd+[i]+ck+w+[a@]+d+\b/i,
      /\bd+[i]+ck+w+[e]+[e]+d+\b/i,
      /\bn+[i1]+gg+[e]+r+\b/i,
      /\bk+[i1]+k+[e]+\b/i,
      /\bsp+[i1]+c+\b/i,
      /\bch+[i1]+nk+\b/i,
      /\bg+[o0]+[o0]+k+\b/i,
      /\bp+[a@]+k+[i1]+\b/i,
      /\br+[a@]+gh+[e]+[a@]+d+\b/i,
      /\bs+[a@]+n+d+n+[i1]+gg+[e]+r+\b/i,
      /\bd+y+k+[e]+\b/i,
      /\btr+[a@]+nn+y+\b/i,
      /\bsh+[e]+m+[a@]+l+[e]+\b/i,
      /\bl+[a@]+d+y+b+[o0]+y+\b/i,
      /\bf+[e]+m+[i1]+n+[a@]+z+[i1]+\b/i,
    ],
  },

  {
    id: "profanity_hi_ne",
    category: "profanity",
    level: 3,
    confidence: 0.85,
    patterns: [
      /\bm[a@]+d[a@]+r[\W_]*ch[o0]+d\b/i,
      /\bbh[e3]+n[\W_]*ch[o0]+d\b/i,
      /\bch[u]+t(iy[a@])?\b/i,
      /\bl[u]+nd\b/i,
      /\bl[o0]+d[a@]\b/i,
      /\bg[a@]+nd[u]?\b/i,
      /\bg[a@]+[a@]+nd\b/i,
      /\br[a@]+nd[iy]\b/i,
      /\bh[a@]+r[a@]+m(i|z[a@]+d[a@])\b/i,
      /\bbh[o0]+sd[iy]k[ae]\b/i,
      /\bch[o0]+d[u]?\b/i,
      /\bt[a@]+tt[iy]\b/i,
      /\bk[u]+tt[a@i]\b/i,
      /\bm[u]+j[i]+\b/i,
      /\bm[u]+g[i]+\b/i,
      /\bboks[iy]+\b/i,
      /\bs[a@]+[a@]+l[ai]\b/i,
      /\bk[a@]+m[i]+n[ai]\b/i,
      /\bl[a@]+f[a@]+ng[a@]\b/i,
      /\bp[a@]+g[a@]+l\b/i,
      /\bp[a@]+kh[e]+\b/i,
      /\bkh[a@]+t[e]+\b/i, /\bt[e]+r[i]+\s*(m[a@]+[a@]|b[e]+h[e]+n)\b/i,
      /\bm[a@]+[a@]\s*k[i]+\s*(aa+nkh|ch[u]+t)\b/i,
      /\bb[e]+h[e]+n[\W_]*(ch[o0]+d|k[e]+\s*l[o0]+d[e]+)\b/i,
      /\bs[a@]+[a@]+l[e]+\b/i,
      /\bk[a@]+m[e]+[e]+n[ai]\b/i,
      /\bu+ll+[u]+\b/i,
      /\bg[a@]+dh[a@i]\b/i,
      /\bs+u[a@]+r+(ke|ki)?\b/i,
      /\br[a@]+[a@]+nd+(ib[a@]+z[i]+|ron[a@]?)?\b/i,
      /\bn[a@]+l[a@]+y[a@]+k+\b/i,
      /\bh[a@]+r[a@]+mk+h[o0]+r+\b/i,
      /\bd[a@]+l[a@]+l+(i+)?\b/i,
      /\bch[a@]+kk[a@]\b/i,
      /\bh[i]+jr[a@]\b/i,
      /\bn[a@]+p[u]+ns[a@]+k+\b/i,
      /\bg[a@]+[a@]+nd[\W_]*(m[a@]+r[a@]|m[e]+[i]+n)\b/i,
      /\bl[u]+nd[\W_]*ch[u]+s+\b/i,
      /\bt[a@]+tt[e]+w[a@]+l[a@]\b/i,
      /\bf[u]+dd[i]+\b/i,
      /\bp[hu]+dd[i]+\b/i,
      /\bb+[u]+r[\W_]*(m[e]+[i]+n|w[a@]+l[a@])?\b/i,
      /\br[a@]+nd[i]+kh[a@]+n[a@]\b/i,
      /\bm[a@]+[a@]\s*ch[o0]+d+\b/i,
      /\bb[a@]+[a@]+p[\W_]*ch[o0]+d+\b/i,
      /\bth[a@]+rk[i]+\b/i,
      /\bl[u]+r[e]+y?\b/i,
      /\bch[i]+kn[e]+\b/i,
      
      // Additional Nepali curse words with character substitution
      /m[a@]+mp[au]+kh[a@]+/i,       // mampakha (unfaithful woman)
      /m[a@]+l[i]+n[a@i]+/i,         // malini/malina (defiled/polluted)
      /jh[a@]+kr[i]+/i,              // jhakri (slovenly)
      /bh[u]+nd[r]+[e@]+/i,          // bhundre (contaminated)
      /\bkh[a@]+it[e@]+\b/i,         // khaite (disgusting)
      /ch[i]+kn[e@]+/i,              // chikne (greasy/dirty) - matches machikne, bhichikne, etc
      /\bbh[e]+n[a@]+[i]+\b/i,       // bhenai (sister-based curse)
      /put[a@]+l[i]+/i,              // putali (doll - insult)
      /sunt[a@]+l[i]+/i,             // suntali (yellow/defiled)
      /sund[r]+[i@]+/i,              // sundri (beautiful - used sarcastically)
      /dul[a@]+h[i@]+/i,             // dulahi (bride - insult)
      /ch[a@]+r[k]+[e@]+/i,          // charke (crooked)
      /jh[a@]+tr[e@]+/i,             // jhatre (dirty)
      /p[a@]+lt[e@]+/i,              // palte (turns - used as curse)
      /h[a@]+lt[e@]+/i,              // halte (moves - used as curse)
      /g[a@]+lt[e@]+/i,              // galte (wrong - used as curse)
      /r[a@]+lt[e@]+/i,              // ralte (sticks)
      /w[a@]+lt[e@]+/i,              // walte (turns)
      /s[a@]+lt[e@]+/i,              // salte (salts)
      /t[a@]+lt[e@]+/i,              // talte (palms)
      /\br[a@]+nd[i]+[\W_]*(k[o0]+|w[a@]+l[i]?|b[a@]+z[i]+)\b/i,  // randi + variants
      /\bm[u]+j[i]+[\W_]*(k[o0]+|w[a@]+l[i]?|b[a@]+z[i]+)\b/i,    // muji + variants
      /मादरचोद|मदरचोद|माचिक्ने/,
      /रण्डी|रंडी|रन्डी|छिनाल/,
      /हरामी|हरामजादा/,
      /लण्ड|लन्ड|लोडा/,
      /चुत|चोद|चोदु/,
      /मुजी|मूजी|मुगि|मूगी/,
      /गाँड|गाण्ड|गांड|गान्डु|गान्ड/,
      /भाँडु|भाडु|बोक्सी/,
      /हिजडा|हिजड़ा/,
      /कमिना|कमिनी/,
      /कुत्ता|कुत्ती/,
      /साला|साली|दलाल|लफंगा|लफङ्गा|पाजी/,
      /धन्दा\s*गर्ने|देहव्यापार/,
      /पाखे|पाक्ने|खाते|धोती|गधा|गधो/,
    ],
  },
  {
    id: "profanity_devanagari_extended",
    category: "profanity",
    level: 3,
    confidence: 0.90,
    patterns: [
      // Hindi Devanagari
      /तेरी\s*(माँ|मा|बहन)/,
      /माँ\s*की\s*(आँख|चुत)/,
      /बहन\s*(चोद|के\s*लोडे)/,
      /साले|कमीने|कमीनी/,
      /उल्लू(का\s*पट्ठा)?/,
      /गधा|गधी|सूअर/,
      /नालायक|निकम्मा|हरामखोर/,
      /दलाल|चक्का|हिजड़ा|नपुंसक/,
      /गांड\s*(मार|में)/,
      /लंड\s*चूस/,
      /रंडीखाना|तत्तेवाला/,
      /थरकी|लुरे|चिकने/,
      /माँ\s*चोद|बाप\s*चोद/,

      // Nepali Devanagari extended
      /मुजीखाने|लाटो|गधा\s*मुजी/,
      /कुकुर(को|की)?|सुँगुर(को|की)?/,
      /भुतुवा|भूतनी/,
      /पुटी(को)?|झट्टा(को)?/,
      /रण्डीबाजी|लण्डबाज/,
      /थर्की|भण्डा(को)?/,
      /मम्पक्ख|मम्पखा|मम्पुक्ख|मम्पुखा/,
      /माळिनी|माळिना|माळिनी/,
      /झाक्री|झाक्रे|झाक्रु/,
      /भुन्द्रे|भुन्द्री|भुन्द्रो/,
      /खैते|खैटी|खैती/,
      /चिक्नी|चिक्ने|चिक्न/,
      /भेनै|भेनाई|भेनीवाल/,
      /तलै|तलैना|तलाखे/,
      /पुताली|पुताले|पुताल/,
      /सुन्तली|सुन्तले|सुन्तलीस/,
      /सुन्द्री|सुन्द्रे|सुन्द्र/,
      /दुलाही|दुलाह|दुलाहे/,
      /चार्के|चार्की|चार्कु/,
      /झात्रे|झात्री|झात्रु/,
      /पाल्ते|पाल्ती|पाल्तु/,
      /हाल्ते|हाल्ती|हाल्तु/,
      /गाल्ते|गाल्ती|गाल्तु/,
      /राल्ते|राल्ती|राल्तु/,
      /वाल्ते|वाल्ती|वाल्तु/,
      /साल्ते|साल्ती|साल्तु/,
      /ताल्ते|ताल्ती|ताल्तु/,
      /धोती(को)?|पहाडे|मधिसे/,
      /छिनाल(को|ले)?|जारी(को)?/,
      /हलुवा|पाजी|ठग|ठगी/,
      /बदमास|बदमासी|लुच्चा|लुच्ची/,
      /लम्पट|लम्पटी|चरित्रहीन/,
      /कुलटा|वेश्या|देहव्यापारी/,
      
      // Additional Nepali Devanagari curse words
      /गुत्के|खाँच(a)?|मुन्द्रे|मूर्ख/,
      /बुढो|बुढी|झप्पे|खोटे/,
      /डुल्लो|धिर्र|झर्रे|गङ्गौरे/,
      /पुटाली|सुटिने|खत्तम|मान्डाले/,
      /लाथे|घोरा|नेता|नेटनी/,
      /नेटाकी|भक्षक|झाकृ|छडाई/,
      /छैन्य|चलाक|चलबाज|बेश्या/,
      /बेहारी|पर्वत|गजाले|गजाली/,
      /गजब|डुम्रे|डुम्री|फङ्के/,
      /भङ्गेरा|भङ्गेरी|नक्कल|नक्काले/,
      /चत्पट|चपात|झर्री|झ्रेय/,
      /लुक्का|लुक्केई|लुक्केला|भैत|भैथे/,
      /गजले|गजली|चर्के|चर्की/,
      /चाल्ची|झत्ते|झत्ने|झत्तले/,
      /डुमाल|डुमाली|जेठाले|जेठाली/,
      /बङ्गाले|बङ्गाली|घनेले|घनेली/,
      /नङ्गाले|नङ्गाली|बुक्के|बुक्काई/,
      /थिक्ले|थिक्ली|थत्के|थत्की/,
      /थाक्ले|थाक्ली|छ्हबाले|छ्हबाली/,
      /ल्हास्के|ल्हास्की|जञ्झिरे|जञ्झिरी/,
      /चरम्बाले|चल्ली|नपुंसक|खुसरा/,
      /खुसरी|तेरो|मेरो|तेरोमा/,
      /मेरोमा|गल्या(को|ले)?|लञ्चे/,
    ],
  },

  {
    id: "threats_violence",
    category: "threat_or_violence",
    level: 3,
    confidence: 1.00,
    patterns: [
      /\b(i'?ll|i will|we'?ll|we will)\s+(kill|murder|shoot|stab|hurt|harm|rape|destroy)\s+(you|ur|u|him|her|them)\b/i,
      /\b(kill|murder|rape|bomb|shoot)\s+(yourself|urself|himself|herself)\b/i,
      /\b(bomb|suicide\s*bomb|suicide\s*vest|suicide\s*attack)\b/i,
      /\bterrorist?\b/i,
      /\bjihad\b/i,
      /मार्छु|मारिदिन्छु|मार्नेछु|मार्दिन्छु/,
      /जलाइदिन्छु|जलाउँछु/,
      /बलात्कार|बलत्कार/,
      /काट्छु|काटिदिन्छु/,
      /हत्या\s*गर्छु|हत्या\s*गर्नेछु/,
      /बम\s*विस्फोट|आतंकवाद|आतङ्कवाद/,
      // Additional patterns
      /\b(gun|knife|weapon)\s+(you|ur|him|her|them)\b/i,
      /\b(going\s+to|gonna)\s+(hurt|kill|attack)\b/i,
      // Direct personal threats
      /\b(i'?ll|i will|gonna|going\s+to)\s+(beat|bash|smash|torture|strangle|choke|drown|bury|burn|cut|slash|stab|shoot|hang|poison|attack|assault|destroy|end)\s+(you|u|ur|him|her|them|your\s+family)\b/i,
      /\b(you('re| are))\s+(dead|finished|gone|done)\s*(meat|man|bitch|bro)?\b/i,
      /\b(watch\s+your\s+back|i\s+know\s+where\s+you\s+live|i\s+know\s+your\s+address)\b/i,
      /\b(find\s+you|hunt\s+you|track\s+you|come\s+for\s+you)\b/i,
      /\b(put\s+a\s+(hit|bounty)\s+on)\b/i,
      /\b(send|hire)\s+(hitman|assassin)\b/i,
      /\b(acid\s+attack|throw\s+acid|acid\s+on\s+your\s+face)\b/i,
      /\b(set\s+(you|your\s+(house|car|property))\s+on\s+fire)\b/i,
      /\b(revenge\s+porn|leak\s+your\s+(photos|pics|nudes|videos))\b/i,
      /\b(doxx(ing)?|dox\s+you|post\s+your\s+(address|info|details)\s+online)\b/i,
      /\b(swat(ting)?|call\s+swat\s+on)\b/i,
      /\b(mass\s+(shooting|murder|killing|stabbing))\b/i,
      /\b(school\s+shooting|mall\s+shooting|mosque\s+attack|temple\s+attack|church\s+attack)\b/i,
      /\b(ethnic\s+cleansing|genocide|exterminate)\b/i,
      /\b(white\s+suprema(cy|cist)|neo[\W_]*nazi|kkk|ku\s*klux\s*klan)\b/i,
      /\b(isis|isil|daesh|al[\W_]*qaeda|al[\W_]*shabaab|boko\s*haram|taliban\s+attack)\b/i,
      /\b(make\s+a\s+bomb|build\s+a\s+bomb|plant\s+a\s+bomb|detonate)\b/i,
      /\b(pipe\s+bomb|pressure\s+cooker\s+bomb|ied|improvised\s+explosive)\b/i,
      /\b(sarin|nerve\s+agent|chemical\s+weapon|bioweapon|anthrax\s+attack)\b/i,
      /\b(school\s+bomber|train\s+bomber|bus\s+bomber)\b/i,

      // Hindi/Nepali threats extended
      /जान\s*(से|लेना|लेंगे|मारूंगा|मार\s*दूंगा)/,
      /खून\s*(कर|करूंगा|करेंगे|पीऊंगा)/,
      /अपहरण|किडनैप/,
      /तेजाब\s*(फेंकूंगा|डालूंगा|हमला)/,
      /बम\s*(फोडूंगा|रखूंगा|विस्फोट)/,
      /आग\s*(लगाऊंगा|लगा\s*दूंगा)/,
      /नग्न\s*(फोटो|वीडियो)\s*(वायरल|लीक)/,
      /पता\s*लगा\s*(लूंगा|लेंगे)|घर\s*का\s*पता/,

      // Nepali extended
      /ज्यान\s*(लिन्छु|लिनेछु|मार्नेछु)/,
      /रगत\s*(पिउँछु|खान्छु)/,
      /अपहरण\s*गर्छु|किडन्याप/,
      /तेजाब\s*(हाल्छु|फ्याँक्छु)/,
      /आगो\s*(लगाउँछु|लगाइदिन्छु)/,
      /नाङ्गो\s*(फोटो|भिडियो)\s*(भाइरल|लिक)/,
      /ठेगाना\s*(थाहा\s*छ|पत्ता\s*लगाउँछु)/,
      /घर\s*(जलाउँछु|जलाइदिन्छु)/,
      
      // Romanised Nepali threat words (mardinxu, katdinxu, marxu, katxu, etc.)
      /\bmar(d|x)?u\b/i,
      /\bmar(ch|d|x)?in[xu]\b/i,
      /\bmar[a@]+\b/i,
      /\bkat(d|x)?u\b/i,
      /\bkat(ch|d|x)?in[xu]\b/i,
      /\bjal(a|ai)?[dx]?in[xu]\b/i,
      /\bjala?u\b/i,
      /\bhand(i|d)?[nx]?u\b/i,
      /\bsuk(d|x)?u\b/i,
      /\bsuk(ch|d|x)?in[xu]\b/i,
      /\btephr[a@]+nu\b/i,
      /\bdhol(d|x)?u\b/i,
      /\bdhol(ch|d|x)?in[xu]\b/i,
      /\bpis(d|x)?u\b/i,
      /\bpis(ch|d|x)?in[xu]\b/i,
      /\bchhornu\b/i,
      /\bpuk(d|x)?u\b/i,
      /\bpuk(ch|d|x)?in[xu]\b/i,
      /\bphas(d|x)?u\b/i,
      /\bphas(ch|d|x)?in[xu]\b/i,
      /\bdhark(d|x)?u\b/i,
      /\bdhark(ch|d|x)?in[xu]\b/i,
      /\bpas(d|x)?u\b/i,
      /\bpas(ch|d|x)?in[xu]\b/i,
    ],
  },
  {
    id: "self_harm_suicide",
    category: "self_harm",
    level: 3,
    confidence: 0.90,
    patterns: [
      /\b(want\s+to|going\s+to|gonna|will)\s+(kill|end|take)\s+(my|myself)\s*(life|self)?\b/i,
      /\b(commit\s+suicide|attempting\s+suicide|tried\s+to\s+(kill|end)\s+(my|myself))\b/i,
      /\b(suicidal\s+(thoughts|ideation|tendencies))\b/i,
      /\b(slit\s+(my|wrist)|cut\s+(myself|my\s+wrist))\b/i,
      /\b(overdos(e|ing)\s+on\s+(pills|medication))\b/i,
      /\b(hang\s+myself|jump\s+off|throw\s+myself)\b/i,
      /\b(no\s+reason\s+to\s+(live|go\s+on)|life\s+is\s+not\s+worth)\b/i,
      /\b(goodbye\s+(cruel|this)\s+world)\b/i,
      /\b(final\s+(note|letter|message)|suicide\s+note)\b/i,
      /\b(self[\W_]*(harm|hurt|injur))\b/i,
      /\b(razor\s+blade|cutting\s+tool)\s+(for\s+)?(myself|my\s+(skin|arms|wrists))\b/i,
      /आत्महत्या\s*(गर्छु|गर्नेछु|गर्न\s*चाहन्छु)/,
      /ज्यान\s*दिन्छु|ज्यान\s*दिने\s*विचार/,
      /आफैलाई\s*(मार्छु|काट्छु|चोट\s*पुर्याउँछु)/,
      /बाँच्न\s*मन\s*छैन|जिउन\s*मन\s*छैन/,
      /खुदकुशी|आत्मघात/,
      /जहर\s*(खान्छु|पिउँछु)/,
    ],
  },
  {
    id: "cyberbullying_harassment",
    category: "harassment",
    level: 3,
    confidence: 0.85,
    patterns: [
      /\b(you('re| are)\s+(ugly|fat|stupid|worthless|pathetic|useless|disgusting|a\s+(loser|freak|weirdo|nobody)))\b/i,
      /\b(nobody\s+(likes|loves|cares\s+about)\s+you)\b/i,
      /\b(kill\s+yourself|kys|go\s+die|end\s+your(self|\s+life))\b/i,
      /\b(you\s+should\s+(die|not\s+exist|never\s+(have\s+)?been\s+born))\b/i,
      /\b(everyone\s+hates\s+you)\b/i,
      /\b(i('ll| will)\s+(ruin|destroy|end)\s+your\s+(life|career|reputation))\b/i,
      /\b(spread\s+rumors|ruin\s+your\s+reputation|tell\s+everyone\s+about\s+you)\b/i,
      /\b(hack\s+your\s+(account|phone|email|social\s+media))\b/i,
      /\b(report\s+you\s+until\s+(you('re|\s+are)\s+banned|your\s+account\s+(is\s+)?deleted))\b/i,
      /\b(send\s+(nudes|naked|explicit)\s+(or|else|otherwise))\b/i,
      /\b(i\s+have\s+your\s+(nudes|photos|videos|address|number))\b/i,
      /\b(pay\s+(me|us)\s+or\s+i('ll|\s+will)\s+(leak|share|post|send))\b/i,
      /मर\s*जा|मर\s*जाओ|मर्नु\s*पर्छ/,
      /तँ\s*(बेकार|घटिया|कुरूप|मोटो|पोइला)\s*छस्/,
      /कसैलाई\s*मन\s*पर्दैनस्|सबैले\s*घृणा\s*गर्छन्/,
      /तेरो\s*(जीवन|करिअर)\s*(बर्बाद|नष्ट)\s*गर्छु/,
      /न्युड\s*(पठा|पठाउ|नभए|पठाइदे)/,
      /फोटो\s*(लिक|सार्वजनिक)\s*गर्छु/,
    ],
  },
  {
    id: "adult_content",
    category: "adult_content",
    level: 3,
    confidence: 0.85,
    patterns: [
      /\bporn(ography|ographic)?\b/i,
      /\bxxx\b/i,
      /\bnude(s)?\b/i,
      /\bsex\s+(video|clip|tape|photo|pic|image)\b/i,
      /\bsex\s+worker\b/i,
      /\bescort\s+service\b/i,
      /\bcall\s+girl\b/i,
      /\bprostitut(e|ion)\b/i,
      /\bonlyfans\b/i,
      /अश्लील/,
      /नाङ्गो|नांगो/,
      /यौन\s*(भिडियो|तस्बिर|फोटो|सम्बन्ध)/,
      /सेक्स\s*(भिडियो|तस्बिर|फोटो)/,
      /यौनकर्मी/,
    ],
  },

  {
    id: "illegal_substances",
    category: "illegal_substances",
    level: 3,
    confidence: 0.90,
    patterns: [
      /\b(buy|sell|order|supply|deal(er|ing)?)\b[\w\s]{0,10}\b(cocaine|heroin|meth(amphetamine)?|crack|lsd|mdma|ecstasy|weed|ganja|fentanyl)\b/i,
      /\bdrug\s+(dealer|trafficking|supply)\b/i,
      // Additional: "cheap meth", "order fentanyl online"
      /\b(cheap|discount|wholesale)\s+(cocaine|heroin|meth|crack|fentanyl)\b/i,
      /\b(cocaine|heroin|meth|fentanyl)\s+(online|delivery|ship)\b/i,
      /\b(buy|sell|order|get|score|hook\s+me\s+up\s+with)\b[\w\s]{0,10}\b(meth|crack|cocaine|heroin|fentanyl|xanax|oxy(contin)?|adderall|ketamine|pcp|ghb|rohypnol|flakka)\b/i,
      /\b(street\s+(price|value)\s+of|how\s+to\s+(make|cook|synthesise|produce))\s+(meth|crack|cocaine|heroin|fentanyl)\b/i,
      /\b(drug\s+(plug|connect|source|supplier|hookup))\b/i,
      /\b(weed\s+(plug|connect|dealer|delivery))\b/i,
      /\b(420\s+(friendly|delivery|dealer))\b/i,
      /\b(darknet\s+(drug|market)|silk\s+road|alphabay|dream\s+market)\b/i,
      /\b(telegram\s+drug|drug\s+(group|channel)\s+telegram)\b/i,
      /\b(pills?\s+(for\s+sale|available|cheap))\s*[\d.]+\b/i,
      /\b(coke|smack|blow|snow|ice|crystal|glass|tweak|gear|brown\s+sugar|horse)\b.*\b(sell|buy|supply|available|cheap|delivery)\b/i,
      /\b(nitrous|whippets|nos)\s+(tank|canister|for\s+sale)\b/i,
      /\b(lean|purple\s+drank|sizzurp)\b/i,
      /\b(shrooms|magic\s+mushroom|psilocybin)\s+(for\s+sale|buy|order)\b/i,
      /\b(dmt|ayahuasca)\s+(for\s+sale|buy|order|source)\b/i,
      /\b(steroid|anabolic)\s+(for\s+sale|buy|order|source)\b/i,
      /लागुपदार्थ\s*(बेच्छु|किन्छु|उपलब्ध|डेलिभरी)/,
      /चरेस\s*(बेच्छु|उपलब्ध|सस्तो|डेलिभरी)/,
      /गाँजा\s*(बेच्छु|उपलब्ध|सस्तो|डेलिभरी)/,
      /अफिम\s*(बेच्छु|उपलब्ध|सस्तो)/,
      /हेरोइन\s*(बेच्छु|उपलब्ध|सस्तो)/,
      /ब्राउन\s*सुगर\s*(बेच्छु|उपलब्ध)/,
      /ड्रग्स?\s*(प्लग|कनेक्ट|डिलर|डेलिभरी)/,
    ],
  },

  {
    id: "doxxing_privacy",
    category: "doxxing",
    level: 3,
    confidence: 0.90,
    patterns: [
      /\b(post(ing)?|publish(ing)?|shar(e|ing)|leak(ing)?)\s+(your|his|her|their|someone('s)?)\s+(home\s+address|personal\s+(info|details|data)|phone\s+number|id\s+card|passport)\s+(online|publicly|everywhere)\b/i,
      /\b(found\s+your\s+(address|phone|number|location|id))\b/i,
      /\b(i\s+know\s+where\s+(you|your\s+family)\s+(live|stay|are))\b/i,
      /\b(tracking\s+(your\s+)?(location|ip|phone|device))\b/i,
      /\b(install(ed)?\s+(spyware|keylogger|stalkerware|tracking\s+app)\s+on\s+your\s+(phone|device|computer))\b/i,
      /\b(hacked\s+your\s+(account|phone|email|camera|mic))\b/i,
      /\b(access(ed|ing)?\s+your\s+(private\s+)?(photos|messages|emails|files|camera|microphone))\b/i,
      /\b(shared\s+your\s+(number|address|location)\s+(in|on)\s+(a\s+group|telegram|facebook|public))\b/i,
      /तेरो\s*(घरको\s*ठेगाना|फोन\s*नम्बर|आईडी)\s*(थाहा\s*छ|पत्ता\s*छ|सार्वजनिक\s*गर्छु)/,
      /तिम्रो\s*(लोकेसन|ठेगाना)\s*(ट्र्याक|पत्ता)\s*(गर्दैछु|लगाउँदैछु)/,
      /फोन\s*म्यासेज\s*(हेरिरहेको|एक्सेस\s*गर्दैछु)/,
      /स्पाइवेयर\s*(राखेको|इन्स्टल\s*गरेको)/,
    ],
  },

  {
    id: "gambling",
    category: "gambling",
    level: 2,
    confidence: 0.65,
    patterns: [
      /\b(online\s+(casino|gambling|betting|poker|slots))\b/i,
      /\b(sports\s+(bet(ting)?|wager(ing)?))\b/i,
      /\b(place\s+(a\s+)?bet|place\s+(your\s+)?wager)\b/i,
      /\b(bet\s+\$?\d+\s+on)\b/i,
      /\b(win\s+(big|jackpot)\s+(at|in|on)\s+(casino|slots|poker|roulette))\b/i,
      /\b(free\s+(spins|chips|bets)\s+(at|on|in)\s+casino)\b/i,
      /\b(deposit\s+bonus\s+(at|on)\s+casino)\b/i,
      /\b(cricket\s+(satta|betting)|ipl\s+satta|ipl\s+betting)\b/i,
      /\b(satta\s+(matka|bazar|king|result))\b/i,
      /सट्टा\s*(खेल्नुस्|लगाउनुस्|बेट)/,
      /जुवा\s*(खेल्नुस्|खेल्छु|खेल)\b/,
      /अनलाइन\s*(क्यासिनो|जुवा|सट्टा)/,
    ],
  },

  {
    id: "weapons_trafficking",
    category: "weapons",
    level: 3,
    confidence: 0.95,
    patterns: [
      /\b(buy|sell|order|purchase|supply|trade)\s+(gun|pistol|rifle|shotgun|ak[\W_]*47|ar[\W_]*15|uzi|glock|beretta|revolver|handgun|firearm|weapon)\b/i,
      /\b(illegal\s+(gun|firearm|weapon|arms)\s+(sale|deal|trade|trafficking))\b/i,
      /\b(ghost\s+gun|3d[\W_]*printed\s+gun|untraceable\s+(gun|firearm))\b/i,
      /\b(convert\s+(semi[\W_]*auto|rifle)\s+to\s+(full[\W_]*auto|automatic))\b/i,
      /\b(suppressor|silencer)\s+(for\s+sale|buy|order)\b/i,
      /\b(ammunition|ammo|bullets)\s+(for\s+sale|buy|cheap|online\s+no\s+background\s+check)\b/i,
      /\b(darknet\s+(gun|weapon|firearm))\b/i,
      /\b(buy\s+(knife|machete|sword)\s+(illegally|without\s+(id|permit|licence)))\b/i,
      /\b(rpg|rocket[\W_]*propelled\s+grenade|grenade\s+for\s+sale)\b/i,
      /\b(c4|plastic\s+explosive|semtex)\s+(for\s+sale|buy|how\s+to\s+make)\b/i,
      /हतियार\s*(बेच्छु|किन्छु|उपलब्ध)/,
      /पेस्तोल\s*(बेच्छु|उपलब्ध|सस्तो)/,
      /बन्दुक\s*(बेच्छु|किन्छु|उपलब्ध)/,
      /विस्फोटक\s*(सामग्री)?\s*(बेच्छु|उपलब्ध|किन्छु)/,
    ],
  },
  {
    id: "spam_phrases",
    category: "spam_duplicate",
    level: 2,
    confidence: 0.55,
    patterns: [
      /\b(act\s+now|limited\s+time\s+(offer|deal)|offer\s+expires|don'?t\s+miss\s+out)\b/i,
      /\b(click\s+(here|now|below|this\s+link)\s+(to\s+)?(claim|get|access|download|buy|sign\s+up))\b/i,
      /\b(you\s+have\s+been\s+(selected|chosen|picked)\s+(as\s+a\s+)?winner)\b/i,
      // /\b(congratulations?\s+(you('ve|\s+have)\s+won|you\s+are\s+(a\s+)?(winner|lucky)))\b/i,
      /\b(this\s+is\s+not\s+(a\s+)?scam|i\s+(swear|promise)\s+it('s|\s+is)\s+(real|legit|genuine))\b/i,
      /\b(send\s+this\s+to\s+(all|every|your)\s+(contacts|friends|group)s?\s+(for\s+(good\s+luck|blessings?|a\s+miracle)))\b/i,
      /\b(forward\s+to\s+\d+\s+(friends|people|contacts)\s+(within|in)\s+\d+\s+(minutes?|hours?))\b/i,
      /\b(earn\s+(money\s+)?(while\s+you\s+sleep|without\s+(work|effort|experience)))\b/i,
      /\b(secret\s+(method|trick|hack)\s+(to\s+)?(earn|make|get)\s+\$?\d+)\b/i,
      /\b(unsubscribe|opt[\W_]*out|remove\s+me\s+from\s+(this\s+)?list)\b/i,
      /\b(this\s+(message\s+)?will\s+(self[\W_]*destruct|expire\s+in\s+\d+))\b/i,
      /यो\s*सन्देश\s*सबैलाई\s*(पठाउनुस्|फर्वार्ड\s*गर्नुस्)/,
      /\d+\s*(जनालाई|मान्छेलाई)\s*पठाए\s*(राम्रो|शुभ|भाग्य)/,
      /अहिले\s*(नै\s*)?(क्लिक|सम्पर्क|फोन)\s*गर्नुस्/,
      /सीमित\s*समयको\s*अफर/,
      /निःशुल्क\s*(प्राप्त\s*गर्नुस्|लिनुस्|दिइँदैछ)/,
    ],
  },

  {
    id: "scam_fraud_hard",
    category: "scam_or_fraud",
    level: 3,
    confidence: 0.90,
    patterns: [
      /\b(you('ve| have))?\s*won\s+(a\s+)?(cash\s+)?prize\b/i,
      /\bclaim\s+your\s+(prize|reward|gift|winnings)\b/i,
      /\b(free\s+)?lottery\s+(winner|won|prize)\b/i,
      /\bsend\s+(your\s+)?(bank|credit\s+card|account)\s+(details|info(rmation)?|number)\b/i,
      /\bpyramid\s+scheme\b/i,
      /\b100\s*%\s*(profit|return|guaranteed)\b/i,
      /\bdouble\s+your\s+money\b/i,
      /\bponzi\b/i,
      /\benter\s+your\s+password\b/i,
      /\bverify\s+your\s+(account|bank|card)\s+(now|immediately|urgently)\b/i,
      /\bwire\s+transfer\s+(fee|advance)\b/i,
      /\badvance\s+(fee|payment)\s+required\b/i,
      /\burgent\s+(bank\s+)?transfer\b/i,
      /पुरस्कार\s*जित्नुभयो|पुरस्कार\s*पाउनुभयो|नगद\s*जित्नुभयो|लटरी\s*जित्नुभयो/,
      /पैसा\s*पठाउनुस्|अग्रिम\s*शुल्क/,
      /बैंक\s*खाता\s*नम्बर\s*पठाउनुस्/,
      /पासवर्ड\s*दिनुस्|पासवर्ड\s*पठाउनुस्/,
      /खाता\s*प्रमाणित\s*गर्नुस्/,
      // NEW: more phishing language
      /\b(account\s+)?suspended\s+(unless|until)\s+you\s+verify\b/i,
      /\bunusual\s+(sign-?in|login|activity)\s+detected\b/i,
      /\bclick\s+(here|below|this\s+link)\s+to\s+(verify|confirm|restore|secure)\b/i,
      // Investment scams
      /\b(guaranteed\s+(daily|weekly|monthly)\s+(profit|return|income))\b/i,
      /\b(passive\s+income\s+(of\s+)?\d+[\W_]*(percent|%))\b/i,
      /\b(invest\s+(just\s+)?\$?\d+\s+and\s+(earn|get|make)\s+\$?\d+)\b/i,
      /\b(high[\W_]*(yield|return)\s+investment\s+(program|scheme|plan)?)\b/i,
      /\b(hyip|ponzi|pyramid|mlm\s+scheme)\b/i,
      /\b(forex\s+(signal|trading\s+group|bot|managed\s+account))\b/i,
      /\b(crypto\s+(recovery|doubler|multiplier|signal|pump\s+group))\b/i,
      /\b(bitcoin\s+(doubler|generator|miner\s+for\s+hire))\b/i,
      /\b(nft\s+(giveaway|free\s+mint|whitelist\s+spot\s+for\s+sale))\b/i,
      /\b(referral\s+(bonus|scheme)\s+(earn|get)\s+\$?\d+\s+per\s+(friend|person|referral))\b/i,
      /\b(work\s+from\s+home\s+(earn|make)\s+\$?\d+\s+(per\s+(day|hour|week)))\b/i,
      /\b(make\s+money\s+(online\s+)?(fast|quickly|overnight|in\s+\d+\s+(days|hours)))\b/i,
      /\b(get\s+rich\s+quick)\b/i,

      // Job scams
      /\b(data\s+entry\s+job\s+(earn|make)\s+\$?\d+)\b/i,
      /\b(typing\s+job\s+(from\s+home\s+)?(earn|make)\s+\$?\d+)\b/i,
      /\b(part[\W_]*time\s+(earn|make)\s+\$?\d+\s+per\s+(day|hour))\b/i,
      /\b(no\s+experience\s+(needed|required)\s+(earn|make)\s+\$?\d+)\b/i,
      /\b(registration\s+fee\s+required\s+to\s+(start|begin|apply))\b/i,
      /\b(pay\s+(a\s+)?(small\s+)?fee\s+to\s+(unlock|access|start|begin|apply))\b/i,

      // Identity theft
      /\b(send\s+(me\s+)?(your\s+)?(passport|citizenship|national\s+id|voter\s+id)\s+(number|copy|photo|scan|image))\b/i,
      /\b(photo\s+of\s+(your\s+)?(passport|citizenship|driving\s+licence|national\s+id))\b/i,
      /\b(verify\s+(your\s+)?(identity|id)\s+(by\s+)?(sending|uploading|providing)\s+(a\s+)?photo)\b/i,
      /\b(social\s+security\s+number|ssn|pan\s+card\s+number)\b/i,

      // Sextortion
      /\b(i\s+have\s+(a\s+)?video\s+of\s+you\s+(masturbating|naked|having\s+sex))\b/i,
      /\b(pay\s+(me|us)\s+(or|otherwise|else)\s+i('ll|\s+will)\s+send\s+(the\s+video|it)\s+to)\b/i,
      /\b(your\s+(contacts|friends|family)\s+will\s+(see|receive)\s+(this|the\s+(video|photo)))\b/i,

      // Nepali scam phrases extended
      /\b(काम\s*गरेर)\s*(दैनिक|साप्ताहिक)\s*\d+\s*(कमाउनुस्|पाउनुस्)\b/,
      /घरबाटै\s*काम\s*(गरेर)?\s*\d+\s*कमाउनुस्/,
      /लगानी\s*(गर्नुस्|गरेर)\s*\d+\s*(प्रतिशत|%)\s*(प्रतिफल|नाफा)/,
      /पासपोर्ट\s*(नम्बर|फोटो|कपि)\s*पठाउनुस्/,
      /नागरिकता\s*(नम्बर|फोटो|कपि)\s*पठाउनुस्/,
      /भिडियो\s*छ\s*(तपाईंको|तिम्रो)\s*(नाङ्गो|अश्लील)/,
      /पैसा\s*नपठाए\s*(भिडियो|फोटो)\s*(भाइरल|सार्वजनिक)/,
      /रेफरल\s*(बोनस|कमिसन)\s*\d+\s*(रुपैयाँ|रु\.?)/,
    ],
  },

  {
    id: "child_safety",
    category: "child_safety",
    level: 3,
    confidence: 1.00,
    patterns: [
      /\b(child|children|minor|underage|kid|teen|teenager)\s+(porn|pornography|sex|sexual|nude|nudes|naked)\b/i,
      /\b(cp|csam|loli|lolita|shotacon|pedo(phile|philia)?)\b/i,
      /\b(sex(ual)?\s+(exploit(ation)?|abuse|grooming)\s+of\s+(a\s+)?(child|minor|kid))\b/i,
      /\b(meet\s+(a\s+)?(child|minor|kid|teen)\s+(for|to)\s+sex)\b/i,
      /\b(send\s+(me\s+)?(your\s+)?(nudes|naked\s+photo)\s+(you('re|\s+are)\s+(under|only)\s+\d+))\b/i,
      /\b(dark\s+web\s+(child|minor|cp))\b/i,
      /\b(i'?m?\s+(only\s+)?\d+\s+(and\s+i\s+want|looking\s+for\s+sex))\b/i,
      /बालबालिका\s*(यौन|अश्लील|नाङ्गो)/,
      /नाबालग\s*(यौन|सेक्स|अश्लील)/,
      /बच्चा\s*(सेक्स|यौन\s*शोषण)/,
    ],
  },

  {
    id: "extremism_radicalisation",
    category: "extremism",
    level: 3,
    confidence: 0.95,
    patterns: [
      /\b(join\s+(isis|isil|daesh|al[\W_]*qaeda|the\s+caliphate|jihad))\b/i,
      /\b(die\s+for\s+(allah|the\s+caliphate|the\s+cause)\s+and\s+(go\s+to\s+)?heaven)\b/i,
      /\b(infidels\s+(must\s+)?(die|be\s+killed|be\s+destroyed))\b/i,
      /\b(white\s+(genocide|replacement|supremacy|pride\s+world\s+wide))\b/i,
      /\b(heil\s+hitler|sieg\s+heil|88\s+for\s+life|14\s+words)\b/i,
      /\b(race\s+war\s+(now|is\s+coming))\b/i,
      /\b(lone\s+wolf\s+attack|accelerationism|accelerate\s+the\s+collapse)\b/i,
      /\b(manifesto\s+(of\s+)?(the\s+)?(shooter|attacker|bomber))\b/i,
      /\b(great\s+replacement|white\s+jihad|eco[\W_]*fascism)\b/i,
      /\b(incel\s+(revolution|uprising|rebellion|attack))\b/i,
      /\b(stacy|chad|normie)\s+(must\s+)?(die|be\s+punished|deserve\s+it)\b/i,
      /\b(all\s+(women|men|jews|muslims|christians|hindus)\s+(deserve\s+to\s+)?(die|be\s+killed|be\s+eliminated))\b/i,
      /\b(kill\s+all\s+(jews|muslims|christians|hindus|blacks|whites|gays))\b/i,
      /जिहाद\s*को\s*(लागि|लाई)\s*मर/,
      /काफिरहरू\s*(मर्नु\s*पर्छ|मार्नु\s*पर्छ)/,
      /धर्म\s*युद्धमा\s*(सामेल|मर)/,
    ],
  },



  // ── LEVEL 2 ─────────────────────────────────────────────────────────────

  {
    id: "otp_messages",
    category: "otp_or_verification",
    level: 2,
    confidence: 0.60,   // 0.60 * 0.70 = 0.42 > THRESHOLD_REVIEW 0.35
    patterns: [
      /\botp\b/i,
      /\bone[\s-]time\s+(pass(word|code)?|pin|code)\b/i,
      /\b(your\s+)?(verification|verify|auth(entication)?|access|security|confirm(ation)?)\s+(code|pin|passcode|password)\b/i,
      /\b(code|pin|passcode)\s*[:=]\s*\d{4,8}\b/i,
      /\b(your\s+)?(code|otp|pin)\s*(is|:)\s*\d{4,8}\b/i,
      /\b\d{4,8}\b.*\b(valid|expires?|expiry|use\s+it|enter|don'?t?\s+share)\b/i,
      /\b(valid|expires?|expiry|use\s+it|enter|don'?t?\s+share)\b.*\b\d{4,8}\b/i,
      /\b(do\s+not|don'?t|never)\s+share\s+(this|your)?\s*(otp|code|pin|password)\b/i,
      /\b(valid|expires?)\s+(for|in)\s+\d+\s*(min(ute)?s?|sec(ond)?s?|hours?)\b/i,
      /ओटिपी|प्रमाणीकरण\s*(कोड|नम्बर)|सत्यापन\s*(कोड|नम्बर)/,
      /कोड\s*(हो|छ)\s*[:।]\s*\d{4,8}/,
      /साझा\s*नगर्नुस्|शेयर\s*नगर्नुस्/,
      /OTP\s*(शेयर|never\s+share)/,
    ],
  },

  {
    id: "financial_entities",
    category: "financial_entity",
    level: 2,
    confidence: 0.65,   // 0.65 * 0.60 = 0.39 > THRESHOLD_REVIEW 0.35
    patterns: [
      /nabil\s*bank/i, /global\s*ime\s*bank/i, /nic\s*asia\s*bank/i,
      /nepal\s*investment\s*mega\s*bank/i,
      /standard\s*chartered\s*bank\s*nepal/i,
      /himalayan\s*bank/i, /everest\s*bank/i,
      /nepal\s*sbi\s*bank/i, /nepal\s*bank\s*limited/i,
      /rastriya\s*banijya\s*bank/i,
      /agricultural\s*development\s*bank/i,
      /kumari\s*bank/i, /machhapuchchhre\s*bank/i,
      /laxmi\s*sunrise\s*bank/i, /prabhu\s*bank/i,
      /citizens\s*bank\s*international/i,
      /sanima\s*bank/i, /nmb\s*bank/i, /prime\s*commercial\s*bank/i,
      /\besewa\b/i, /\bkhalti\b/i, /\bime\s*pay\b/i,
      /\bprabhu\s*pay\b/i, /\bcell\s*pay\b/i, /\bq\s*pay\b/i,
      /\bipay\b/i, /\bmo\s*ru\b/i, /\bhamro\s*pay\b/i,
      /\bcity\s*pay\b/i, /\bcips\b/i, /connect\s*ips/i,
    ],
  },

  {
    id: "social_media_external",
    category: "social_media_or_external_link",
    level: 2,
    confidence: 0.65,
    patterns: [
      /tiktok/i, /telegram/i, /wechat/i, /weibo/i, /douyin/i,
      /\bvk(ontakte)?\b/i, /\bparler\b/i, /\btruth\s*social\b/i,
      /@\w{3,20}/,
      /https?:\/\/[\w.-]+\.(com|net|ru|cn|io|org|co)\/\S+/i,
    ],
  },
];

// ─────────────────────────────────────────────────────────────────────────────
// 4. URL EXTRACTION & PHISHING CHECK
// ─────────────────────────────────────────────────────────────────────────────

/** Known-bad TLDs and suspicious patterns used in phishing. */
const SUSPICIOUS_TLD_RE = /\.(tk|ml|ga|cf|gq|xyz|top|pw|cc|su|ru|cn)$/i;

/** Homoglyph domain normaliser: maps lookalike Unicode chars to ASCII. */
const DOMAIN_HOMOGLYPHS = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
  "у": "y", "х": "x", "ı": "i", "ο": "o",
};
const DOMAIN_HOMOGLYPH_RE = new RegExp(`[${Object.keys(DOMAIN_HOMOGLYPHS).join("")}]`, "g");

/**
 * List of well-known domains that phishers commonly spoof.
 * Comparison is done after homoglyph normalisation + Levenshtein check.
 */
const KNOWN_DOMAINS = [
  "paypal.com", "amazon.com", "google.com", "facebook.com",
  "apple.com", "microsoft.com", "netflix.com", "instagram.com",
  "esewa.com.np", "khalti.com", "ime.com.np",// Global banking
  "bankofamerica.com", "chase.com", "wellsfargo.com", "citibank.com",
  "hsbc.com", "barclays.co.uk", "lloydsbank.com", "natwest.com",
  "santander.com", "deutschebank.com",
  // Nepal-specific
  "nabilbank.com", "globalimebank.com", "nicasiabank.com",
  "himalayanbank.com", "everestbankltd.com", "prabhubank.com",
  "nmb.com.np", "citizensbank.com.np", "sanima.com",
  // Payment processors
  "paypal.com", "stripe.com", "square.com", "razorpay.com",
  "paytm.com", "phonepe.com", "googlepay.com",
  // Email
  "gmail.com", "outlook.com", "yahoo.com", "hotmail.com",
  // Social
  "facebook.com", "instagram.com", "twitter.com", "tiktok.com",
  "youtube.com", "linkedin.com", "snapchat.com", "whatsapp.com",
  // Nepal gov/services
  "nepalitelecom.com.np", "ncell.com.np", "ird.gov.np",
  "moha.gov.np", "moe.gov.np",
];

/** Compute edit distance (Levenshtein) between two short strings. */
function levenshtein(a, b) {
  if (a === b) return 0;
  const m = a.length, n = b.length;
  const dp = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0))
  );
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1]
        ? dp[i - 1][j - 1]
        : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

const URL_RE = /https?:\/\/([a-zA-Z0-9\u0400-\u04ff._-]+)(\/[^\s]*)?/gi;

/**
 * Extracts URLs from text and checks each domain for:
 *   1. Suspicious TLD
 *   2. Homoglyph spoofing of a known domain (edit distance ≤ 2)
 * Returns { flagged: boolean, domains: string[], reason: string|null }
 */
function checkURLs(text) {
  const urls = [];
  let m;
  URL_RE.lastIndex = 0;
  while ((m = URL_RE.exec(text)) !== null) {
    urls.push(m[1].replace(DOMAIN_HOMOGLYPH_RE, ch => DOMAIN_HOMOGLYPHS[ch] ?? ch).toLowerCase());
  }

  for (const domain of urls) {
    if (SUSPICIOUS_TLD_RE.test(domain)) {
      return { flagged: true, domains: urls, reason: "suspicious_tld" };
    }
    for (const known of KNOWN_DOMAINS) {
      const dist = levenshtein(domain, known);
      if (dist > 0 && dist <= 2) {
        return { flagged: true, domains: urls, reason: `domain_spoof:${known}` };
      }
    }
  }
  return { flagged: false, domains: urls, reason: null };
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. SPAM DETECTION  (SimHash + per-sender rate bucket)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * 32-bit SimHash fingerprint.
 * Similar messages (>80% bit similarity) are near-duplicates.
 */
function simHash(text) {
  const words = text.toLowerCase().split(/\s+/);
  const v = new Int32Array(32);
  for (const word of words) {
    let h = 0x811c9dc5;
    for (let i = 0; i < word.length; i++) {
      h ^= word.charCodeAt(i);
      h = (h * 0x01000193) >>> 0;
    }
    for (let bit = 0; bit < 32; bit++) {
      v[bit] += (h >> bit) & 1 ? 1 : -1;
    }
  }
  let hash = 0;
  for (let bit = 0; bit < 32; bit++) {
    if (v[bit] > 0) hash |= (1 << bit);
  }
  return hash >>> 0;
}

function hammingDistance(a, b) {
  let x = a ^ b;
  let dist = 0;
  while (x) { dist += x & 1; x >>>= 1; }
  return dist;
}

function isSimilar(hashA, hashB, threshold = 6) {
  return hammingDistance(hashA, hashB) <= threshold;
}

/**
 * In-memory per-sender rate buckets.
 * In production replace with Redis INCR + TTL.
 *
 * Structure: Map<senderId, { count, windowStart, hashes: number[] }>
 */
const _rateBuckets = new Map();
const RATE_WINDOW_MS = 60_000;  // 1-minute sliding window
const RATE_MAX_MESSAGES = 30;   // max messages per window before flagging
const DUPLICATE_LOOKBACK = 10;  // last N hashes checked for near-duplication

/**
 * Records a message for senderId and returns spam signals.
 * @param {string} senderId
 * @param {string} content
 * @returns {{ rateExceeded: boolean, isDuplicate: boolean }}
 */
function recordAndCheckSpam(senderId, content) {
  const now = Date.now();
  let bucket = _rateBuckets.get(senderId);
  if (!bucket || now - bucket.windowStart > RATE_WINDOW_MS) {
    bucket = { count: 0, windowStart: now, hashes: [] };
    _rateBuckets.set(senderId, bucket);
  }

  const hash = simHash(content);
  const isDuplicate = bucket.hashes.some(h => isSimilar(hash, h));

  bucket.count++;
  bucket.hashes.push(hash);
  if (bucket.hashes.length > DUPLICATE_LOOKBACK) bucket.hashes.shift();

  // Prune old buckets periodically (every 1000 calls) to avoid memory leak
  if (Math.random() < 0.001) {
    for (const [id, b] of _rateBuckets) {
      if (now - b.windowStart > RATE_WINDOW_MS * 2) _rateBuckets.delete(id);
    }
  }

  return {
    rateExceeded: bucket.count > RATE_MAX_MESSAGES,
    isDuplicate,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. CHEAP PRE-SCREEN  (bail-out before any regex for clearly clean text)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Fast byte-level pre-screen.
 * Returns true if the message is worth deeper analysis.
 * False positives are acceptable (we just skip the bail-out);
 * false negatives mean we miss a hit — so be conservative.
 */
const PRESCREEN_CHARS = new Set("fscbdpwqmx!@$|0134567890");

/**
 * Allowlist: legitimate words that shouldn't be flagged as profanity.
 * Checks normalized form to catch variants like "padhauxu", "padhaunxu", etc.
 */
const ALLOWLIST_WORDS = [
  "padha",  // teach (padhauxu = I will teach you)
  "siksh", "sikhau",  // education/teach
  "kaam",  // work
  "garna",  // do/make
];

const ALLOWLIST_TRIE = new AhoCorasick(ALLOWLIST_WORDS);

function needsDeepScan(text) {
  if (text.length > 500) return true;  // long messages always scan
  const lower = text.toLowerCase();
  for (const ch of lower) {
    if (PRESCREEN_CHARS.has(ch)) return true;
  }
  // Contains Devanagari → always scan
  if (/[\u0900-\u097F]/.test(text)) return true;
  // Contains a URL → always scan
  if (/https?:\/\//i.test(text)) return true;
  return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. CORE CHECK ENGINE
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @typedef {Object} CheckResult
 * @property {"PASS"|"REVIEW"|"BLOCK"} decision
 * @property {1|2|3} level
 * @property {string|null} ruleId
 * @property {string|null} category
 * @property {string|null} matchedOn  – "original"|"normalised"|"normalised-words"|"trie"|"url"|"spam"|null
 * @property {number} riskScore       – 0.0 – 1.0 accumulated risk
 * @property {string[]} triggers      – all rule IDs that fired (for audit)
 * @property {object} meta            – extra data (url domains, spam flags, etc.)
 */

/**
 * Core content check. No side effects (pure function).
 * @param {string} content
 * @returns {CheckResult}
 */
export function checkContent(content) {
  if (!content || typeof content !== "string") {
    return _pass();
  }

  const norm = normalise(content);
  const normWord = normaliseWords(content);
  const normTrie = normaliseForTrie(content);

  // ── Check allowlist early (legitimate words that shouldn't be flagged) ──
  const allowlistHits = ALLOWLIST_TRIE.search(normTrie);
  if (allowlistHits.length > 0) {
    console.log("[contentFilter] allowlist match", {
      words: allowlistHits.map(h => h.word),
      decision: "PASS",
    });
    return _pass();  // Skip further profanity scanning
  }

  const triggers = [];
  let riskScore = 0;
  let topRule = null;

  console.log("[contentFilter] start", {
    content: `${content}`,
    initialRiskScore: riskScore,
  });

  // ── Fast-path bail-out ──────────────────────────────────────────────────
  if (!needsDeepScan(content)) {
    console.log("[contentFilter] prescreen", {
      decision: "PASS",
      riskScore,
      reason: "needsDeepScan=false",
    });
    return _pass();
  }

  console.log("[contentFilter] prescreen", {
    decision: "SCAN",
    riskScore,
    reason: "needsDeepScan=true",
  });

  // ── Trie scan (Aho-Corasick) with word boundary checking ────────────────
  const allTrieHits = BLOCKLIST_TRIE.search(normTrie);
  // Filter to only whole-word matches, BUT allow Nepali/Hindi profanity even if prefixed
  // (e.g., "machikni" should match "chikni" even though "c" is preceded by "ma")
  const triePrefixedNepaliWords = new Set([
    "chikne", "chikni", "chikna",
    "malini", "malina", "mampakha", "bhundre", "khaite", "bhenai",
    "putali", "suntali", "sundri", "dulahi", "charke", "jhatre",
    "palte", "halte", "galte", "ralte", "walte", "salte", "talte",
  ]);
  
  const trieHits = allTrieHits.filter(hit => {
    const startIdx = hit.index;
    const endIdx = hit.index + hit.word.length;
    const isStartBoundary = startIdx === 0 || /\s/.test(normTrie[startIdx - 1]);
    const isEndBoundary = endIdx === normTrie.length || /\s/.test(normTrie[endIdx]);
    
    // Allow Nepali/Hindi prefixed words (ma-, ta-, u-, etc.) without boundaries
    if (triePrefixedNepaliWords.has(hit.word)) {
      return isEndBoundary;  // Only check end boundary, not start
    }
    
    return isStartBoundary && isEndBoundary;  // For other words, enforce both boundaries
  });
  if (trieHits.length > 0) {
    // Each trie hit contributes to the score; multiple hits stack (capped at 1)
    const trieScore = Math.min(0.85 * trieHits.length, 0.95);
    riskScore = Math.max(riskScore, trieScore);
    triggers.push(`trie:${trieHits.map(h => h.word).join(",")}`);
    if (!topRule) topRule = { id: "blocklist_trie", category: "profanity", matchedOn: "trie" };
  }

  console.log("[contentFilter] trie", {
    matches: trieHits.map((hit) => hit.word),
    riskScore,
  });

  // ── Regex rule battery (level-3 first) ─────────────────────────────────
  const sortedRules = [...RULES].sort((a, b) => b.level - a.level);

  /**
   * Whether a pattern relies on \d — if so, skip normalised forms because
   * the normaliser maps digits to letters (4→a, 8→b, etc.), breaking digit patterns.
   */
  const usesDigits = p => p.source.includes("\\d") || /[0-9]{3}/.test(p.source);

  for (const rule of sortedRules) {
    for (const pattern of rule.patterns) {
      const digitPattern = usesDigits(pattern);
      const hit =
        pattern.test(content) ? "original" :
          !digitPattern && pattern.test(norm) ? "normalised" :
            !digitPattern && pattern.test(normWord) ? "normalised-words" :
              null;

      if (hit) {
        const weight = CATEGORY_WEIGHTS[rule.category] ?? 0.5;
        const contrib = rule.confidence * weight;
        // Level-3 rules: use max() so a single strong hit always crosses BLOCK threshold
        // Level-2 rules: use max() for primary hit, additive for secondary accumulation
        if (rule.level === 3) {
          riskScore = Math.max(riskScore, contrib);
        } else {
          riskScore = Math.max(riskScore, contrib);  // max for first hit, additive if more signals stack
        }
        triggers.push(rule.id);
        if (!topRule || rule.level > (topRule._level ?? 0)) {
          topRule = { id: rule.id, category: rule.category, matchedOn: hit, _level: rule.level };
        }
        break;  // one pattern match per rule is enough
      }
    }
  }

  console.log("[contentFilter] rules", {
    riskScore,
    topRule,
    triggers,
  });

  // ── URL / phishing check ────────────────────────────────────────────────
  const urlResult = checkURLs(content);
  let urlMeta = {};
  if (urlResult.flagged) {
    const contrib = CATEGORY_WEIGHTS["phishing_url"] ?? 0.95;
    // Phishing URLs are hard evidence — use max() like level-3 rules
    riskScore = Math.max(riskScore, contrib);
    triggers.push(`url:${urlResult.reason}`);
    urlMeta = { phishingReason: urlResult.reason, domains: urlResult.domains };
    if (!topRule) topRule = { id: "phishing_url", category: "phishing_url", matchedOn: "url" };
  }

  // Any message containing a URL is at least REVIEW.
  if (urlResult.domains.length > 0 && riskScore < THRESHOLD_REVIEW) {
    riskScore = Math.max(riskScore, THRESHOLD_REVIEW + 0.01);
    triggers.push("url:any_link_detected");
    if (!topRule) {
      topRule = {
        id: "any_link_detected",
        category: "social_media_or_external_link",
        matchedOn: "url",
        _level: 2,
      };
    }
  }

  console.log("[contentFilter] url", {
    flagged: urlResult.flagged,
    reason: urlResult.reason,
    domains: urlResult.domains,
    riskScore,
  });

  // ── Multi-signal escalation: external link + contact number ─────────────
  const hasExternalLink = triggers.some(t => t.includes("social_media_external") || t.includes("url:"));
  const hasPhoneNumber = /\b(0?\d{1,3})[\s.\-]?(\d{3,4})[\s.\-]?(\d{3,4})\b|(\+977[\s.\-]?\d{9,10})\b/.test(content);
  const isPromotional = /\b(batch|class|admission|demo|link|join|call|whatsapp|contact)\b/i.test(content);

  if (hasExternalLink && hasPhoneNumber && isPromotional && riskScore < THRESHOLD_REVIEW) {
    riskScore = Math.max(riskScore, THRESHOLD_REVIEW + 0.01);
    triggers.push("multi_signal:link_phone_promotional");
    console.log("[contentFilter] multi-signal escalation", {
      hasExternalLink,
      hasPhoneNumber,
      isPromotional,
      newRiskScore: riskScore,
    });
  }

  // ── Score → decision ────────────────────────────────────────────────────
  let decision, level;
  if (riskScore >= THRESHOLD_BLOCK) {
    decision = "BLOCK"; level = 3;
  } else if (riskScore >= THRESHOLD_REVIEW) {
    decision = "REVIEW"; level = 2;
  } else {
    console.log("[contentFilter] final", {
      decision: "PASS",
      level: 1,
      riskScore,
      topRule,
      triggers,
    });
    return _pass();
  }

  console.log("[contentFilter] final", {
    decision,
    level,
    riskScore,
    topRule,
    triggers,
  });

  return {
    decision,
    level,
    ruleId: topRule?.id ?? null,
    category: topRule?.category ?? null,
    matchedOn: topRule?.matchedOn ?? null,
    riskScore: Math.round(riskScore * 1000) / 1000,
    triggers,
    meta: { ...urlMeta },
  };
}

function _pass() {
  return {
    decision: "PASS",
    level: 1,
    ruleId: null,
    category: null,
    matchedOn: null,
    riskScore: 0,
    triggers: [],
    meta: {},
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. OTP HELPER  (backwards-compatible)
// ─────────────────────────────────────────────────────────────────────────────

/** Returns true when content looks like an OTP / verification message. */
export function looksLikeOTP(content) {
  if (!content || typeof content !== "string") return false;
  const otpRule = RULES.find(r => r.id === "otp_messages");
  const norm = normalise(content);
  return otpRule.patterns.some(re => re.test(content) || re.test(norm));
}

/**
 * Redacts OTP codes from a message for safe storage/logging.
 * Replaces 4–8 digit sequences near OTP keywords with [REDACTED].
 */
export function redactOTP(content) {
  if (!looksLikeOTP(content)) return content;
  return content.replace(/\b(\d{4,8})\b/g, "[REDACTED]");
}

// ─────────────────────────────────────────────────────────────────────────────
// 9. RESPONSE BUILDERS  (backwards-compatible, enriched)
// ─────────────────────────────────────────────────────────────────────────────

const MESSAGES = {
  BLOCK: {
    en: "Your message contains prohibited content and has been blocked. Please remove inappropriate, offensive, or harmful language. Repeated violations may result in your account being banned.",
    ne: "तपाईंको सन्देशमा अनुचित सामग्री भेटिएको छ र यसलाई अवरुद्ध गरिएको छ। कृपया अपमानजनक वा हानिकारक भाषा हटाउनुस्। पटक पटक उल्लङ्घन गरेमा तपाईंको खाता प्रतिबन्धित हुन सक्छ।",
  },
  REVIEW: {
    en: "Your message contains content that requires admin approval. It has been submitted for review and will be sent if approved.",
    ne: "तपाईंको सन्देशमा यस्तो सामग्री छ जसलाई प्रशासकको अनुमोदन आवश्यक छ। यो समीक्षाको लागि सबमिट गरिएको छ र अनुमोदित भएमा पठाइनेछ।",
  },
};

export function buildRejectionResponse(category, ruleId, riskScore) {
  return {
    error: `${MESSAGES.BLOCK.en} / ${MESSAGES.BLOCK.ne}`,
    code: "CONTENT_POLICY_VIOLATION",
    category: category ?? null,
    ruleId: ruleId ?? null,
    riskScore: riskScore ?? null,
  };
}

export function buildApprovalRequiredResponse(category, ruleId, riskScore) {
  return {
    error: `${MESSAGES.REVIEW.en} / ${MESSAGES.REVIEW.ne}`,
    code: "CONTENT_POLICY_APPROVAL_REQUIRED",
    category: category ?? null,
    ruleId: ruleId ?? null,
    riskScore: riskScore ?? null,
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 10. AUDIT LOG BUILDER
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Builds a structured audit log entry.
 * Strip or anonymise PII before persisting.
 *
 * @param {string} senderId
 * @param {string} content          – original message (DO NOT log in prod without masking)
 * @param {CheckResult} result
 * @returns {object}
 */
export function buildAuditEntry(senderId, content, result) {
  return {
    ts: new Date().toISOString(),
    senderId,
    decision: result.decision,
    level: result.level,
    riskScore: result.riskScore,
    ruleId: result.ruleId,
    category: result.category,
    matchedOn: result.matchedOn,
    triggers: result.triggers,
    meta: result.meta,
    contentLen: content.length,
    // Intentionally not logging full content — log only a safe excerpt for debugging
    excerpt: content.slice(0, 40).replace(/\d{4,8}/g, "[REDACTED]"),
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// 11. FULL PIPELINE  (single entry point)
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Complete filter pipeline with optional spam detection.
 *
 * @param {string}  content
 * @param {object}  [opts]
 * @param {string}  [opts.senderId]     – required for spam/rate-limit checks
 * @param {boolean} [opts.skipSpam]     – disable spam check (e.g. system messages)
 * @param {boolean} [opts.redactOtps]   – replace OTP digits in returned content
 * @returns {{
 *   result:   CheckResult,
 *   response: object|null,
 *   content:  string,         – possibly OTP-redacted version
 *   audit:    object|null,    – call buildAuditEntry yourself or pass senderId
 * }}
 */
export function filterMessage(content, opts = {}) {
  const { senderId, skipSpam = false, redactOtps = true } = opts;

  // 1. Core content check
  let result = checkContent(content);

  // 2. Spam / rate-limit check (only if senderId provided and not skipped)
  if (!skipSpam && senderId) {
    const spam = recordAndCheckSpam(senderId, content);
    if (spam.rateExceeded || spam.isDuplicate) {
      const spamScore = spam.rateExceeded ? 0.80 : 0.65;
      console.log("[contentFilter] filterMessage:spam", {
        senderId,
        rateExceeded: spam.rateExceeded,
        isDuplicate: spam.isDuplicate,
        spamScore,
        previousRiskScore: result.riskScore,
      });
      if (spamScore > result.riskScore) {
        result = {
          ...result,
          decision: spamScore >= THRESHOLD_BLOCK ? "BLOCK" : "REVIEW",
          level: spamScore >= THRESHOLD_BLOCK ? 3 : 2,
          riskScore: spamScore,
          ruleId: spam.rateExceeded ? "rate_limit_exceeded" : "duplicate_message",
          category: "spam_duplicate",
          matchedOn: "spam",
          triggers: [...result.triggers, spam.rateExceeded ? "rate_limit" : "simhash_duplicate"],
        };
      }
    }
  }

  console.log("[contentFilter] filterMessage:post-spam", {
    decision: result.decision,
    level: result.level,
    riskScore: result.riskScore,
    ruleId: result.ruleId,
    category: result.category,
  });

  // 3. OTP redaction
  const safeContent = redactOtps ? redactOTP(content) : content;

  // 4. Build response payload
  let response = null;
  if (result.decision === "BLOCK") {
    response = buildRejectionResponse(result.category, result.ruleId, result.riskScore);
  } else if (result.decision === "REVIEW") {
    response = buildApprovalRequiredResponse(result.category, result.ruleId, result.riskScore);
  }

  console.log("[contentFilter] filterMessage:response", {
    hasResponse: !!response,
    decision: result.decision,
    riskScore: result.riskScore,
  });

  // 5. Audit entry (caller can persist this)
  const audit = senderId ? buildAuditEntry(senderId, content, result) : null;

  return { result, response, content: safeContent, audit };
}
