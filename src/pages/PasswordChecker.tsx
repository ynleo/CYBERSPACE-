/**
 * PasswordChecker — Analyzes password strength with visual feedback.
 *
 * Strength rules:
 *   Weak:   < 8 characters
 *   Medium: 8+ chars but missing symbols or numbers
 *   Strong: 12+ chars with uppercase + numbers + symbols
 */
import { useState } from "react";
import { KeyRound, Eye, EyeOff, ShieldCheck, ShieldAlert, ShieldX } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";

/* ---------- Types ---------- */
type Strength = "none" | "weak" | "medium" | "strong";

interface AnalysisResult {
  strength: Strength;
  score: number;        // 0-100 for the bar
  reasons: string[];    // Why it got this rating
  tips: string[];       // How to improve
}

/* ---------- Analysis logic ---------- */
function analyzePassword(password: string): AnalysisResult {
  if (password.length === 0) {
    return { strength: "none", score: 0, reasons: [], tips: [] };
  }

  const hasUppercase = /[A-Z]/.test(password);
  const hasLowercase = /[a-z]/.test(password);
  const hasNumbers = /[0-9]/.test(password);
  const hasSymbols = /[^A-Za-z0-9]/.test(password);
  const length = password.length;

  const reasons: string[] = [];
  const tips: string[] = [];
  let score = 0;

  // --- Length scoring ---
  if (length < 8) {
    reasons.push(`Only ${length} characters — minimum 8 recommended`);
    tips.push("Use at least 8 characters");
    score += length * 5; // max 35
  } else if (length < 12) {
    reasons.push(`${length} characters — good, but 12+ is ideal`);
    tips.push("Extend to 12+ characters for maximum strength");
    score += 40 + (length - 8) * 5; // 40-60
  } else {
    reasons.push(`${length} characters — excellent length`);
    score += 60;
  }

  // --- Character variety scoring ---
  if (hasUppercase) {
    reasons.push("Contains uppercase letters ✓");
    score += 10;
  } else {
    tips.push("Add uppercase letters (A-Z)");
  }

  if (hasLowercase) {
    score += 5;
  } else {
    tips.push("Add lowercase letters (a-z)");
  }

  if (hasNumbers) {
    reasons.push("Contains numbers ✓");
    score += 10;
  } else {
    reasons.push("Missing numbers");
    tips.push("Add numbers (0-9)");
  }

  if (hasSymbols) {
    reasons.push("Contains special symbols ✓");
    score += 15;
  } else {
    reasons.push("Missing special symbols");
    tips.push("Add symbols (!@#$%^&*)");
  }

  // Clamp score
  score = Math.min(100, Math.max(0, score));

  // --- Determine strength level ---
  let strength: Strength;

  if (length < 8) {
    strength = "weak";
  } else if (length >= 12 && hasUppercase && hasNumbers && hasSymbols) {
    strength = "strong";
  } else {
    strength = "medium";
  }

  return { strength, score, reasons, tips };
}

/* ---------- Style helpers ---------- */
const strengthConfig = {
  none: { label: "", color: "", barColor: "", icon: ShieldCheck },
  weak: {
    label: "Weak",
    color: "text-cyber-red",
    barColor: "bg-cyber-red",
    icon: ShieldX,
  },
  medium: {
    label: "Medium",
    color: "text-cyber-amber",
    barColor: "bg-cyber-amber",
    icon: ShieldAlert,
  },
  strong: {
    label: "Strong",
    color: "text-cyber-green",
    barColor: "bg-cyber-green",
    icon: ShieldCheck,
  },
};

/* ---------- Component ---------- */
const PasswordChecker = () => {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);

  const handleAnalyze = () => {
    setResult(analyzePassword(password));
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "Enter") handleAnalyze();
  };

  const config = result ? strengthConfig[result.strength] : null;
  const Icon = config?.icon ?? ShieldCheck;

  return (
    <div className="space-y-6 max-w-2xl">
      {/* Header */}
      <div className="space-y-1">
        <h1 className="text-2xl font-bold flex items-center gap-3 text-foreground">
          <KeyRound className="h-6 w-6 text-primary" />
          Password Strength Checker
        </h1>
        <p className="text-muted-foreground text-sm">
          Enter a password to evaluate its strength and get improvement tips.
        </p>
      </div>

      {/* Input area */}
      <div className="rounded-lg border border-border bg-card p-5 space-y-4">
        <label htmlFor="password-input" className="text-sm font-medium text-foreground">
          Password
        </label>

        <div className="flex gap-2">
          <div className="relative flex-1">
            <Input
              id="password-input"
              type={showPassword ? "text" : "password"}
              placeholder="Enter password to check…"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              onKeyDown={handleKeyDown}
              maxLength={128}
              className="pr-10 font-mono bg-muted border-border"
            />
            {/* Toggle visibility */}
            <button
              type="button"
              onClick={() => setShowPassword(!showPassword)}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground transition-colors"
              aria-label={showPassword ? "Hide password" : "Show password"}
            >
              {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>

          <Button onClick={handleAnalyze} disabled={password.length === 0}>
            Analyze
          </Button>
        </div>

        {/* Strength bar */}
        {result && result.strength !== "none" && config && (
          <div className="space-y-3 animate-in fade-in slide-in-from-top-2 duration-300">
            {/* Bar */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className={`text-sm font-semibold flex items-center gap-1.5 ${config.color}`}>
                  <Icon className="h-4 w-4" />
                  {config.label}
                </span>
                <span className="text-xs text-muted-foreground font-mono">{result.score}/100</span>
              </div>
              <div className="h-2 w-full rounded-full bg-muted overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-500 ease-out ${config.barColor}`}
                  style={{ width: `${result.score}%` }}
                />
              </div>
            </div>

            {/* Analysis details */}
            <div className="grid gap-3 sm:grid-cols-2">
              {/* Reasons */}
              <div className="rounded-md border border-border bg-muted/50 p-3 space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Analysis
                </h3>
                <ul className="space-y-1">
                  {result.reasons.map((r, i) => (
                    <li key={i} className="text-sm text-foreground flex items-start gap-2">
                      <span className="text-primary mt-0.5">›</span>
                      {r}
                    </li>
                  ))}
                </ul>
              </div>

              {/* Tips */}
              {result.tips.length > 0 && (
                <div className="rounded-md border border-border bg-muted/50 p-3 space-y-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                    Tips to Improve
                  </h3>
                  <ul className="space-y-1">
                    {result.tips.map((t, i) => (
                      <li key={i} className="text-sm text-foreground flex items-start gap-2">
                        <span className="text-cyber-amber mt-0.5">→</span>
                        {t}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default PasswordChecker;
