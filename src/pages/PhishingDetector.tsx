/**
 * PhishingDetector — Analyzes URLs and text for phishing indicators.
 *
 * Risk levels:
 *   Safe:       No suspicious patterns detected
 *   Suspicious: Some warning signs found
 *   Dangerous:  Multiple strong phishing indicators
 */
import { useState } from "react";
import { ShieldAlert, ShieldCheck, ShieldX, AlertTriangle, Search, Lightbulb } from "lucide-react";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";

/* ---------- Types ---------- */
type RiskLevel = "safe" | "suspicious" | "dangerous";

interface DetectionResult {
  level: RiskLevel;
  score: number;
  matches: { pattern: string; description: string }[];
  explanation: string;
  tips: string[];
}

/* ---------- Suspicious patterns ---------- */
const PATTERNS: { regex: RegExp; description: string; weight: number }[] = [
  { regex: /login[\-_.]?verify/i, description: "Contains 'login-verify' pattern — common in phishing URLs", weight: 3 },
  { regex: /secure[\-_.]?account/i, description: "Contains 'secure-account' — often used to fake legitimacy", weight: 3 },
  { regex: /secure[\-_.]?login[\-_.]?bank/i, description: "Contains 'secure-login-bank' — impersonates banking sites", weight: 4 },
  { regex: /\burgent\b/i, description: "Uses urgency language ('urgent') to pressure action", weight: 2 },
  { regex: /\bact\s*now\b/i, description: "Uses 'act now' — high-pressure phishing tactic", weight: 3 },
  { regex: /\bverify\s*(your)?\s*(account|identity|email)\b/i, description: "Asks to 'verify your account' — classic phishing tactic", weight: 3 },
  { regex: /free\s*(money|gift|prize|reward|offer)/i, description: "Promises 'free money/gift' — likely a scam", weight: 3 },
  { regex: /\bpassword\b/i, description: "References 'password' — legitimate services rarely ask via links", weight: 2 },
  { regex: /\blogin\b/i, description: "Contains 'login' keyword", weight: 1 },
  { regex: /\bclick\s*here\b/i, description: "Uses 'click here' — common in phishing emails", weight: 1 },
  { regex: /\bsuspended\b/i, description: "Claims account is 'suspended' — pressure tactic", weight: 2 },
  { regex: /\bunusual\s*activity\b/i, description: "Mentions 'unusual activity' to create fear", weight: 2 },
  { regex: /\bconfirm\s*(your)?\s*(identity|payment|details)\b/i, description: "Requests to 'confirm identity/payment' — phishing indicator", weight: 3 },
  { regex: /\bbank\b/i, description: "References 'bank' — may impersonate financial institutions", weight: 1 },
  { regex: /\bpersonal\s*(info|information|data|details)\b/i, description: "Asks for personal information — strong phishing signal", weight: 3 },
  { regex: /\b(ssn|social\s*security|credit\s*card)\b/i, description: "Asks for highly sensitive data (SSN/credit card)", weight: 4 },
  { regex: /bit\.ly|tinyurl|t\.co|goo\.gl/i, description: "Uses URL shortener — may hide the real destination", weight: 2 },
  { regex: /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/i, description: "Contains raw IP address — legitimate sites use domain names", weight: 3 },
  { regex: /@.*@/i, description: "Contains multiple @ symbols — URL obfuscation technique", weight: 3 },
  { regex: /https?:\/\/[^\/]*[A-Za-z]\d{3,}/i, description: "Domain has suspicious alphanumeric pattern", weight: 1 },
  { regex: /https?:\/\/[^\/]*(\.[^\/]*){4,}/i, description: "URL has too many subdomains — possible obfuscation", weight: 2 },
  { regex: /paypa[i1l](?!l\.com)/i, description: "Misspelled domain resembling 'paypal' — typosquatting", weight: 4 },
  { regex: /g[o0]{2}gle|amaz[o0]n|faceb[o0]{2}k/i, description: "Misspelled brand name — typosquatting attempt", weight: 4 },
];

/* ---------- Education tips ---------- */
const EDUCATION_TIPS = [
  "Never click unknown or shortened links in emails or messages.",
  "Always check the official domain name before entering credentials.",
  "Do not enter passwords on suspicious or unfamiliar pages.",
  "Hover over links to preview the actual URL before clicking.",
  "Legitimate companies will never ask for your password via email.",
  "Watch for misspellings and unusual characters in domain names.",
];

/* ---------- Analysis logic ---------- */
function analyzeInput(input: string): DetectionResult {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    return { level: "safe", score: 0, matches: [], explanation: "", tips: [] };
  }

  const matches: { pattern: string; description: string }[] = [];
  let totalWeight = 0;

  for (const p of PATTERNS) {
    const match = trimmed.match(p.regex);
    if (match) {
      matches.push({ pattern: match[0], description: p.description });
      totalWeight += p.weight;
    }
  }

  let level: RiskLevel;
  let explanation: string;

  if (totalWeight === 0) {
    level = "safe";
    explanation = "This content appears safe because it does not contain suspicious keywords, urgent language, or misleading links. Always stay cautious with unfamiliar sources.";
  } else if (totalWeight <= 3) {
    level = "suspicious";
    const flagged = matches.map(m => `"${m.pattern}"`).join(", ");
    explanation = `This content is suspicious because it includes ${flagged}, which is common in phishing attempts. Proceed with caution and verify the source independently.`;
  } else {
    level = "dangerous";
    const flagged = matches.map(m => `"${m.pattern}"`).join(", ");
    explanation = `This content is dangerous because it contains multiple phishing indicators including ${flagged}. It uses tactics like urgency, impersonation, or requests for sensitive information. Do NOT click any links or provide personal data.`;
  }

  const score = Math.min(100, totalWeight * 15);

  // Select relevant tips
  const tips = EDUCATION_TIPS.slice(0, level === "safe" ? 2 : level === "suspicious" ? 4 : 6);

  return { level, score, matches, explanation, tips };
}

/* ---------- Style config ---------- */
const riskConfig = {
  safe: {
    label: "Safe",
    color: "text-cyber-green",
    bgColor: "bg-cyber-green/10 border-cyber-green/30",
    barColor: "bg-cyber-green",
    icon: ShieldCheck,
  },
  suspicious: {
    label: "Suspicious",
    color: "text-cyber-amber",
    bgColor: "bg-cyber-amber/10 border-cyber-amber/30",
    barColor: "bg-cyber-amber",
    icon: AlertTriangle,
  },
  dangerous: {
    label: "Dangerous",
    color: "text-cyber-red",
    bgColor: "bg-cyber-red/10 border-cyber-red/30",
    barColor: "bg-cyber-red",
    icon: ShieldX,
  },
};

/* ---------- Component ---------- */
const PhishingDetector = () => {
  const [input, setInput] = useState("");
  const [result, setResult] = useState<DetectionResult | null>(null);

  const handleScan = () => {
    setResult(analyzeInput(input));
  };

  const config = result ? riskConfig[result.level] : null;
  const Icon = config?.icon ?? ShieldCheck;

  return (
    <div className="space-y-6 max-w-2xl">
      {/* Header */}
      <div className="space-y-1">
        <h1 className="text-2xl font-bold flex items-center gap-3 text-foreground">
          <ShieldAlert className="h-6 w-6 text-primary" />
          Phishing Detector
        </h1>
        <p className="text-muted-foreground text-sm">
          Paste a suspicious URL or message to check for phishing indicators.
        </p>
      </div>

      {/* Input area */}
      <div className="rounded-lg border border-border bg-card p-5 space-y-4">
        <label htmlFor="phishing-input" className="text-sm font-medium text-foreground">
          URL or Message
        </label>

        <Textarea
          id="phishing-input"
          placeholder="Paste a URL or email text here…"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          maxLength={2000}
          rows={4}
          className="font-mono text-sm bg-muted border-border resize-none"
        />

        <Button onClick={handleScan} disabled={input.trim().length === 0} className="gap-2">
          <Search className="h-4 w-4" />
          Scan for Threats
        </Button>
      </div>

      {/* Results */}
      {result && result.explanation && config && (
        <div className="space-y-4 animate-in fade-in slide-in-from-top-2 duration-300">
          {/* Risk level badge + explanation */}
          <div className={`rounded-lg border p-4 space-y-2 ${config.bgColor}`}>
            <div className="flex items-center gap-3">
              <Icon className={`h-6 w-6 ${config.color}`} />
              <p className={`font-semibold ${config.color}`}>{config.label}</p>
            </div>
            <p className="text-sm text-foreground">{result.explanation}</p>
          </div>

          {/* Threat bar */}
          {result.score > 0 && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs text-muted-foreground uppercase tracking-wider font-semibold">
                  Threat Level
                </span>
                <span className="text-xs text-muted-foreground font-mono">{result.score}%</span>
              </div>
              <div className="h-2 w-full rounded-full bg-muted overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-500 ease-out ${config.barColor}`}
                  style={{ width: `${result.score}%` }}
                />
              </div>
            </div>
          )}

          {/* Matched patterns */}
          {result.matches.length > 0 && (
            <div className="rounded-md border border-border bg-muted/50 p-4 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Breakdown Analysis ({result.matches.length} pattern{result.matches.length > 1 ? "s" : ""})
              </h3>
              <ul className="space-y-2">
                {result.matches.map((m, i) => (
                  <li key={i} className="text-sm flex items-start gap-2">
                    <span className="text-cyber-red mt-0.5 shrink-0">⚠</span>
                    <div>
                      <span className="font-mono text-primary">"{m.pattern}"</span>
                      <span className="text-muted-foreground"> — {m.description}</span>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Education tips */}
          <div className="rounded-md border border-border bg-muted/50 p-4 space-y-3">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
              <Lightbulb className="h-3.5 w-3.5" />
              Safety Tips
            </h3>
            <ul className="space-y-1">
              {result.tips.map((tip, i) => (
                <li key={i} className="text-sm text-foreground flex items-start gap-2">
                  <span className="text-cyber-green mt-0.5">✓</span>
                  {tip}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
};

export default PhishingDetector;
