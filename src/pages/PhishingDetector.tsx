/**
 * PhishingDetector — Analyzes URLs and text for phishing indicators.
 *
 * Risk levels:
 *   Safe:       No suspicious patterns detected
 *   Suspicious: Some warning signs found
 *   Dangerous:  Multiple strong phishing indicators
 */
import { useState } from "react";
import { ShieldAlert, ShieldCheck, ShieldX, AlertTriangle, Search } from "lucide-react";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";

/* ---------- Types ---------- */
type RiskLevel = "safe" | "suspicious" | "dangerous";

interface DetectionResult {
  level: RiskLevel;
  score: number;
  matches: { pattern: string; description: string }[];
  summary: string;
}

/* ---------- Suspicious patterns ---------- */
const PATTERNS: { regex: RegExp; description: string; weight: number }[] = [
  { regex: /login[\-_.]?verify/i, description: "Contains 'login-verify' pattern — common in phishing URLs", weight: 3 },
  { regex: /secure[\-_.]?account/i, description: "Contains 'secure-account' — often used to fake legitimacy", weight: 3 },
  { regex: /\burgent\b/i, description: "Uses urgency language ('urgent') to pressure action", weight: 2 },
  { regex: /\bverify\s*(your)?\s*(account|identity|email)\b/i, description: "Asks to 'verify your account' — classic phishing tactic", weight: 3 },
  { regex: /free\s*(money|gift|prize|reward|offer)/i, description: "Promises 'free money/gift' — likely a scam", weight: 3 },
  { regex: /\bpassword\b/i, description: "References 'password' — legitimate services rarely ask via links", weight: 2 },
  { regex: /\blogin\b/i, description: "Contains 'login' keyword", weight: 1 },
  { regex: /\bclick\s*here\b/i, description: "Uses 'click here' — common in phishing emails", weight: 1 },
  { regex: /\bsuspended\b/i, description: "Claims account is 'suspended' — pressure tactic", weight: 2 },
  { regex: /\bunusual\s*activity\b/i, description: "Mentions 'unusual activity' to create fear", weight: 2 },
  { regex: /\bconfirm\s*(your)?\s*(identity|payment|details)\b/i, description: "Requests to 'confirm identity/payment' — phishing indicator", weight: 3 },
  { regex: /bit\.ly|tinyurl|t\.co|goo\.gl/i, description: "Uses URL shortener — may hide the real destination", weight: 2 },
  { regex: /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/i, description: "Contains raw IP address — legitimate sites use domain names", weight: 3 },
  { regex: /@.*@/i, description: "Contains multiple @ symbols — URL obfuscation technique", weight: 3 },
  { regex: /https?:\/\/[^\/]*[A-Za-z]\d{3,}/i, description: "Domain has suspicious alphanumeric pattern", weight: 1 },
];

/* ---------- Analysis logic ---------- */
function analyzeInput(input: string): DetectionResult {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    return { level: "safe", score: 0, matches: [], summary: "" };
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
  let summary: string;

  if (totalWeight === 0) {
    level = "safe";
    summary = "No known phishing indicators were detected. The input appears safe, but always stay cautious.";
  } else if (totalWeight <= 3) {
    level = "suspicious";
    summary = `Found ${matches.length} warning sign${matches.length > 1 ? "s" : ""}. This could be a phishing attempt — proceed with caution.`;
  } else {
    level = "dangerous";
    summary = `Found ${matches.length} strong phishing indicator${matches.length > 1 ? "s" : ""}. This is very likely a phishing or scam attempt. Do NOT click any links or provide personal information.`;
  }

  const score = Math.min(100, totalWeight * 15);

  return { level, score, matches, summary };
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
      {result && result.matches.length >= 0 && config && (
        <div className="space-y-4 animate-in fade-in slide-in-from-top-2 duration-300">
          {/* Risk level badge */}
          <div className={`rounded-lg border p-4 ${config.bgColor}`}>
            <div className="flex items-center gap-3">
              <Icon className={`h-6 w-6 ${config.color}`} />
              <div>
                <p className={`font-semibold ${config.color}`}>{config.label}</p>
                <p className="text-sm text-foreground mt-0.5">{result.summary}</p>
              </div>
            </div>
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
                Detected Patterns ({result.matches.length})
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
        </div>
      )}
    </div>
  );
};

export default PhishingDetector;
