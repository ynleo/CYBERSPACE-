/**
 * AI Threat Analyzer — Core Intelligence Engine
 * Analyzes text, URLs, emails, messages, and code for cyber threats.
 */

/* ---------- Types ---------- */
export type ThreatLevel = "safe" | "suspicious" | "dangerous";
export type AttackType = "phishing" | "social_engineering" | "malware" | "fraud" | "credential_harvesting" | "brand_impersonation" | "none";

export interface ThreatIndicator {
  pattern: string;
  description: string;
  category: AttackType;
  weight: number;
}

export interface ThreatResult {
  level: ThreatLevel;
  score: number;
  attackTypes: AttackType[];
  indicators: ThreatIndicator[];
  explanation: string;
  recommendation: string;
  inputType: string;
}

/* ---------- Input type detection ---------- */
function detectInputType(input: string): string {
  if (/^https?:\/\//i.test(input.trim())) return "URL";
  if (/<script|<iframe|eval\(|document\.|window\./i.test(input)) return "Code Snippet";
  if (/^(from|to|subject|date):/im.test(input) || /@.*\.(com|org|net|io)/i.test(input)) return "Email / Message";
  if (/\b(dear|hello|hi|greetings)\b.*\b(user|customer|account|member)\b/i.test(input)) return "Suspicious Message";
  return "General Text";
}

/* ---------- Threat patterns ---------- */
const THREAT_PATTERNS: { regex: RegExp; description: string; category: AttackType; weight: number }[] = [
  // Phishing
  { regex: /\bverify\s*(your)?\s*(account|identity|email|password)\b/i, description: "Requests account/identity verification — classic phishing", category: "phishing", weight: 4 },
  { regex: /\bconfirm\s*(your)?\s*(identity|payment|details|billing)\b/i, description: "Asks to confirm sensitive details", category: "phishing", weight: 4 },
  { regex: /\bsuspended\b/i, description: "Claims account suspension — pressure tactic", category: "phishing", weight: 3 },
  { regex: /\bunusual\s*(activity|login|sign.?in)\b/i, description: "Mentions unusual activity to create fear", category: "phishing", weight: 3 },
  { regex: /login[\-_.]?verify/i, description: "'login-verify' pattern common in phishing URLs", category: "phishing", weight: 3 },
  { regex: /secure[\-_.]?account/i, description: "'secure-account' — fakes legitimacy", category: "phishing", weight: 3 },
  { regex: /secure[\-_.]?login[\-_.]?bank/i, description: "Impersonates banking login pages", category: "phishing", weight: 5 },

  // Credential harvesting
  { regex: /\bpassword\b/i, description: "References passwords — legitimate services rarely ask via links", category: "credential_harvesting", weight: 2 },
  { regex: /\b(ssn|social\s*security|credit\s*card)\b/i, description: "Requests highly sensitive data (SSN/credit card)", category: "credential_harvesting", weight: 5 },
  { regex: /\bpersonal\s*(info|information|data|details)\b/i, description: "Asks for personal information", category: "credential_harvesting", weight: 3 },
  { regex: /\b(enter|provide|submit|update)\s*(your)?\s*(credentials|password|pin|otp)\b/i, description: "Directly asks for credentials", category: "credential_harvesting", weight: 5 },

  // Urgency / Social engineering
  { regex: /\burgent\b/i, description: "Uses urgency language to pressure action", category: "social_engineering", weight: 3 },
  { regex: /\bact\s*now\b/i, description: "'Act now' — high-pressure manipulation", category: "social_engineering", weight: 3 },
  { regex: /\bimmediately\b/i, description: "Demands immediate action", category: "social_engineering", weight: 2 },
  { regex: /\b(last\s*chance|final\s*warning|account\s*will\s*be)\b/i, description: "Uses deadline pressure tactics", category: "social_engineering", weight: 4 },
  { regex: /\bclick\s*here\b/i, description: "'Click here' — common in phishing emails", category: "social_engineering", weight: 2 },
  { regex: /\b(won|winner|congratulations|selected)\b/i, description: "Uses reward language to lure victims", category: "social_engineering", weight: 3 },

  // Fraud / Scam
  { regex: /free\s*(money|gift|prize|reward|offer|bitcoin)/i, description: "Promises free money/gifts — likely scam", category: "fraud", weight: 4 },
  { regex: /\b(wire\s*transfer|western\s*union|money\s*gram|bitcoin\s*wallet)\b/i, description: "References untraceable payment methods", category: "fraud", weight: 4 },
  { regex: /\b(lottery|inheritance|beneficiary)\b/i, description: "Classic advance-fee fraud keywords", category: "fraud", weight: 4 },
  { regex: /\b(nigerian?\s*prince|foreign\s*account)\b/i, description: "Known scam template language", category: "fraud", weight: 5 },
  { regex: /\b(investment\s*opportunity|guaranteed\s*returns|double\s*your\s*money)\b/i, description: "Investment scam indicators", category: "fraud", weight: 4 },

  // Brand impersonation
  { regex: /paypa[i1l](?!l\.com)/i, description: "Misspelled 'PayPal' — typosquatting", category: "brand_impersonation", weight: 5 },
  { regex: /g[o0]{2}gle|amaz[o0]n|faceb[o0]{2}k|micr[o0]s[o0]ft/i, description: "Misspelled major brand name", category: "brand_impersonation", weight: 5 },
  { regex: /app[l1]e(?!\.com)/i, description: "Misspelled 'Apple' — impersonation attempt", category: "brand_impersonation", weight: 4 },
  { regex: /netf[l1i]ix|tw[i1]tter|1nstagram/i, description: "Misspelled popular service name", category: "brand_impersonation", weight: 4 },

  // Malware indicators
  { regex: /<script[^>]*>/i, description: "Contains <script> tag — potential XSS injection", category: "malware", weight: 5 },
  { regex: /eval\s*\(/i, description: "Uses eval() — code execution risk", category: "malware", weight: 4 },
  { regex: /document\.cookie/i, description: "Accesses cookies — data theft indicator", category: "malware", weight: 5 },
  { regex: /\b(base64_decode|exec|shell_exec|system\s*\()\b/i, description: "Server-side code execution attempt", category: "malware", weight: 5 },
  { regex: /\.(exe|bat|cmd|scr|pif|vbs|js)\b/i, description: "References executable file extensions", category: "malware", weight: 3 },
  { regex: /powershell|cmd\.exe|\/bin\/sh/i, description: "References system shells — possible payload", category: "malware", weight: 4 },

  // URL-based indicators
  { regex: /bit\.ly|tinyurl|t\.co|goo\.gl|is\.gd/i, description: "Uses URL shortener — hides real destination", category: "phishing", weight: 2 },
  { regex: /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/i, description: "Contains raw IP address instead of domain", category: "phishing", weight: 3 },
  { regex: /@.*@/i, description: "Multiple @ symbols — URL obfuscation", category: "phishing", weight: 3 },
  { regex: /https?:\/\/[^\/]*(\.[^\/]*){4,}/i, description: "Excessive subdomains — possible obfuscation", category: "phishing", weight: 3 },
  { regex: /data:text\/html/i, description: "Data URI with HTML — phishing page embedding", category: "malware", weight: 5 },
];

/* ---------- Analyzer ---------- */
export function analyzeThreat(input: string): ThreatResult {
  const trimmed = input.trim();
  if (!trimmed) {
    return { level: "safe", score: 0, attackTypes: ["none"], indicators: [], explanation: "", recommendation: "", inputType: "General Text" };
  }

  const inputType = detectInputType(trimmed);
  const indicators: ThreatIndicator[] = [];
  let totalWeight = 0;

  for (const p of THREAT_PATTERNS) {
    const match = trimmed.match(p.regex);
    if (match) {
      indicators.push({ pattern: match[0], description: p.description, category: p.category, weight: p.weight });
      totalWeight += p.weight;
    }
  }

  // Determine attack types
  const attackTypeSet = new Set<AttackType>(indicators.map(i => i.category));
  const attackTypes: AttackType[] = attackTypeSet.size > 0 ? Array.from(attackTypeSet) : ["none"];

  // Calculate score
  const score = Math.min(100, totalWeight * 10);

  // Determine level
  let level: ThreatLevel;
  if (totalWeight === 0) level = "safe";
  else if (totalWeight <= 4) level = "suspicious";
  else level = "dangerous";

  // Build explanation
  let explanation: string;
  let recommendation: string;

  if (level === "safe") {
    explanation = "No threat indicators detected. The input appears clean with no signs of phishing, malware, social engineering, or fraud.";
    recommendation = "No action required. Continue practicing safe browsing habits.";
  } else if (level === "suspicious") {
    const flagged = indicators.map(m => `"${m.pattern}"`).join(", ");
    explanation = `Suspicious patterns detected: ${flagged}. These could indicate a ${attackTypes.filter(a => a !== "none").join(" / ")} attempt. The content uses language or patterns commonly found in cyber attacks.`;
    recommendation = "Do NOT click any links or provide personal information. Verify the sender through an independent channel. Report if received via email.";
  } else {
    const flagged = indicators.map(m => `"${m.pattern}"`).join(", ");
    explanation = `CRITICAL THREAT DETECTED. Multiple high-severity indicators found: ${flagged}. This content exhibits strong signs of ${attackTypes.filter(a => a !== "none").join(", ")} with intent to steal data, credentials, or money.`;
    recommendation = "IMMEDIATELY: Do NOT interact with this content. Do not click links, download files, or respond. Block the sender, report as phishing/spam, and alert your IT security team.";
  }

  return { level, score, attackTypes, indicators, explanation, recommendation, inputType };
}

/* ---------- Attack type labels ---------- */
export const ATTACK_TYPE_LABELS: Record<AttackType, string> = {
  phishing: "Phishing",
  social_engineering: "Social Engineering",
  malware: "Malware Attempt",
  fraud: "Fraud / Scam",
  credential_harvesting: "Credential Harvesting",
  brand_impersonation: "Brand Impersonation",
  none: "None Detected",
};
