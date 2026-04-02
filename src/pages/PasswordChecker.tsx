/**
 * PasswordChecker — Analyzes password strength with visual feedback.
 *
 * Strength rules (updated):
 *   Weak:   < 8 chars OR no numbers OR no symbols
 *   Medium: 8+ chars with letters+numbers, but missing symbols OR uppercase
 *   Strong: 12+ chars with uppercase + lowercase + numbers + symbols
 */
import { useState } from "react";
import { KeyRound, Eye, EyeOff, ShieldCheck, ShieldAlert, ShieldX, Lightbulb } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";

/* ---------- Types ---------- */
type Strength = "none" | "weak" | "medium" | "strong";

interface AnalysisResult {
  strength: Strength;
  score: number;
  explanation: string;
  suggestions: string[];
  details: string[];
}

/* ---------- Analysis logic ---------- */
function analyzePassword(password: string): AnalysisResult {
  if (password.length === 0) {
    return { strength: "none", score: 0, explanation: "", suggestions: [], details: [] };
  }

  const hasUppercase = /[A-Z]/.test(password);
  const hasLowercase = /[a-z]/.test(password);
  const hasNumbers = /[0-9]/.test(password);
  const hasSymbols = /[^A-Za-z0-9]/.test(password);
  const length = password.length;

  const details: string[] = [];
  const suggestions: string[] = [];
  let score = 0;

  // Length scoring
  if (length < 8) {
    details.push(`Only ${length} characters — minimum 8 recommended`);
    suggestions.push("Increase length to at least 8 characters");
    score += length * 5;
  } else if (length < 12) {
    details.push(`${length} characters — good, but 12+ is ideal`);
    suggestions.push("Extend to 12+ characters for maximum strength");
    score += 40 + (length - 8) * 5;
  } else {
    details.push(`${length} characters — excellent length`);
    score += 60;
  }

  // Character variety
  if (hasUppercase) {
    details.push("Contains uppercase letters ✓");
    score += 10;
  } else {
    details.push("Missing uppercase letters");
    suggestions.push("Add uppercase letters (A-Z)");
  }

  if (hasLowercase) {
    score += 5;
  } else {
    suggestions.push("Add lowercase letters (a-z)");
  }

  if (hasNumbers) {
    details.push("Contains numbers ✓");
    score += 10;
  } else {
    details.push("Missing numbers");
    suggestions.push("Add numbers (0-9)");
  }

  if (hasSymbols) {
    details.push("Contains special symbols ✓");
    score += 15;
  } else {
    details.push("Missing special symbols");
    suggestions.push("Add symbols like @, #, !, $, %, &");
  }

  score = Math.min(100, Math.max(0, score));

  // Determine strength
  let strength: Strength;

  if (length < 8 || !hasNumbers || !hasSymbols) {
    strength = "weak";
  } else if (length >= 12 && hasUppercase && hasLowercase && hasNumbers && hasSymbols) {
    strength = "strong";
  } else {
    strength = "medium";
  }

  // Build natural-language explanation
  let explanation: string;
  if (strength === "weak") {
    const reasons: string[] = [];
    if (length < 8) reasons.push("it is too short");
    if (!hasNumbers) reasons.push("it does not contain numbers");
    if (!hasSymbols) reasons.push("it does not contain special characters");
    if (!hasUppercase) reasons.push("it lacks uppercase letters");
    explanation = `Your password is weak because ${reasons.join(" and ")}.`;
  } else if (strength === "medium") {
    const missing: string[] = [];
    if (!hasSymbols) missing.push("special symbols");
    if (!hasUppercase) missing.push("uppercase letters");
    if (length < 12) missing.push("sufficient length (12+ characters)");
    explanation = `Your password is medium because it has ${length >= 8 ? "enough length" : ""}${hasNumbers ? " and numbers" : ""}, but it lacks ${missing.join(" and ")}.`;
  } else {
    explanation = "Your password is strong because it has sufficient length and includes uppercase letters, lowercase letters, numbers, and special characters.";
  }

  return { strength, score, explanation, suggestions, details };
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

        {/* Results */}
        {result && result.strength !== "none" && config && (
          <div className="space-y-4 animate-in fade-in slide-in-from-top-2 duration-300">
            {/* Strength bar */}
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

            {/* Explanation */}
            <div className={`rounded-lg border p-4 ${
              result.strength === "weak" ? "bg-cyber-red/10 border-cyber-red/30" :
              result.strength === "medium" ? "bg-cyber-amber/10 border-cyber-amber/30" :
              "bg-cyber-green/10 border-cyber-green/30"
            }`}>
              <p className="text-sm text-foreground">{result.explanation}</p>
            </div>

            {/* Details & Suggestions grid */}
            <div className="grid gap-3 sm:grid-cols-2">
              {/* Analysis details */}
              <div className="rounded-md border border-border bg-muted/50 p-3 space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                  Analysis
                </h3>
                <ul className="space-y-1">
                  {result.details.map((r, i) => (
                    <li key={i} className="text-sm text-foreground flex items-start gap-2">
                      <span className="text-primary mt-0.5">›</span>
                      {r}
                    </li>
                  ))}
                </ul>
              </div>

              {/* Suggestions */}
              {result.suggestions.length > 0 && (
                <div className="rounded-md border border-border bg-muted/50 p-3 space-y-2">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                    <Lightbulb className="h-3.5 w-3.5" />
                    Suggestions
                  </h3>
                  <ul className="space-y-1">
                    {result.suggestions.map((t, i) => (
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
