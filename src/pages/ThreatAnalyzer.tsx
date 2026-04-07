/**
 * AI Threat Analyzer — Core Intelligence Engine UI
 * Analyzes any input for cyber threats with animated results.
 */
import { useState, useEffect } from "react";
import {
  ShieldCheck, ShieldX, AlertTriangle, Search, Crosshair, Zap,
  FileWarning, UserX, Globe, Bug, Terminal,
} from "lucide-react";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { analyzeThreat, ATTACK_TYPE_LABELS, type ThreatResult, type AttackType } from "@/lib/threat-analyzer";

/* ---------- Style config ---------- */
const levelConfig = {
  safe: { label: "SAFE", color: "text-cyber-green", bg: "bg-cyber-green/10 border-cyber-green/30", bar: "bg-cyber-green", icon: ShieldCheck },
  suspicious: { label: "SUSPICIOUS", color: "text-cyber-amber", bg: "bg-cyber-amber/10 border-cyber-amber/30", bar: "bg-cyber-amber", icon: AlertTriangle },
  dangerous: { label: "DANGEROUS", color: "text-cyber-red", bg: "bg-cyber-red/10 border-cyber-red/30", bar: "bg-cyber-red", icon: ShieldX },
};

const attackIcons: Partial<Record<AttackType, typeof Crosshair>> = {
  phishing: Crosshair,
  social_engineering: UserX,
  malware: Bug,
  fraud: FileWarning,
  credential_harvesting: Zap,
  brand_impersonation: Globe,
};

/* ---------- Animated risk meter ---------- */
const RiskMeter = ({ score, barClass }: { score: number; barClass: string }) => {
  const [animatedScore, setAnimatedScore] = useState(0);
  useEffect(() => {
    setAnimatedScore(0);
    const timer = setTimeout(() => setAnimatedScore(score), 50);
    return () => clearTimeout(timer);
  }, [score]);

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <span className="text-xs text-muted-foreground uppercase tracking-wider font-semibold">Risk Score</span>
        <span className="text-sm font-mono font-bold text-foreground">{animatedScore}%</span>
      </div>
      <div className="h-3 w-full rounded-full bg-muted overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-1000 ease-out ${barClass}`}
          style={{ width: `${animatedScore}%` }}
        />
      </div>
    </div>
  );
};

/* ---------- Scan terminal effect ---------- */
const ScanTerminal = ({ onComplete }: { onComplete: () => void }) => {
  const [lines, setLines] = useState<string[]>([]);
  const scanLines = [
    "Initializing AI Threat Engine...",
    "Loading pattern database (40+ signatures)...",
    "Analyzing input type...",
    "Scanning for phishing indicators...",
    "Checking for credential harvesting...",
    "Detecting social engineering tactics...",
    "Running malware pattern analysis...",
    "Checking brand impersonation...",
    "Evaluating fraud indicators...",
    "Calculating threat score...",
    "SCAN COMPLETE ✓",
  ];

  useEffect(() => {
    let i = 0;
    const interval = setInterval(() => {
      if (i < scanLines.length) {
        setLines(prev => [...prev, scanLines[i]]);
        i++;
      } else {
        clearInterval(interval);
        setTimeout(onComplete, 400);
      }
    }, 120);
    return () => clearInterval(interval);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="rounded-lg border border-border bg-background p-4 font-mono text-xs space-y-1">
      <div className="flex items-center gap-2 mb-2">
        <Terminal className="h-3.5 w-3.5 text-primary" />
        <span className="text-primary font-semibold">THREAT SCAN</span>
        <span className="animate-pulse text-cyber-green">●</span>
      </div>
      {lines.map((line, i) => (
        <div key={i} className={`${i === lines.length - 1 && line.includes("COMPLETE") ? "text-cyber-green font-bold" : "text-muted-foreground"}`}>
          <span className="text-primary mr-2">{">"}</span>{line}
        </div>
      ))}
    </div>
  );
};

/* ---------- Component ---------- */
const ThreatAnalyzer = () => {
  const [input, setInput] = useState("");
  const [result, setResult] = useState<ThreatResult | null>(null);
  const [scanning, setScanning] = useState(false);

  const handleScan = () => {
    setResult(null);
    setScanning(true);
  };

  const handleScanComplete = () => {
    setScanning(false);
    setResult(analyzeThreat(input));
  };

  const config = result ? levelConfig[result.level] : null;
  const Icon = config?.icon ?? ShieldCheck;

  return (
    <div className="space-y-6 max-w-3xl">
      {/* Header */}
      <div className="space-y-1">
        <h1 className="text-2xl font-bold flex items-center gap-3 text-foreground">
          <Crosshair className="h-6 w-6 text-primary" />
          AI Threat Analyzer
        </h1>
        <p className="text-muted-foreground text-sm">
          Paste any text, URL, email, message, or code snippet to scan for cyber threats.
        </p>
      </div>

      {/* Input */}
      <div className="rounded-lg border border-border bg-card p-5 space-y-4">
        <label htmlFor="threat-input" className="text-sm font-medium text-foreground">
          Input to Analyze
        </label>
        <Textarea
          id="threat-input"
          placeholder="Paste a URL, email, message, or code snippet here…"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          maxLength={5000}
          rows={5}
          className="font-mono text-sm bg-muted border-border resize-none"
        />
        <div className="flex items-center gap-3">
          <Button onClick={handleScan} disabled={input.trim().length === 0 || scanning} className="gap-2">
            <Search className="h-4 w-4" />
            Analyze Threats
          </Button>
          {input.trim() && !scanning && !result && (
            <span className="text-xs text-muted-foreground">Ready to scan</span>
          )}
        </div>
      </div>

      {/* Scanning animation */}
      {scanning && <ScanTerminal onComplete={handleScanComplete} />}

      {/* Results */}
      {result && config && (
        <div className="space-y-4 animate-in fade-in slide-in-from-top-2 duration-300">
          {/* Threat Level */}
          <div className={`rounded-lg border p-5 space-y-3 ${config.bg}`}>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <Icon className={`h-7 w-7 ${config.color}`} />
                <div>
                  <p className={`font-bold text-lg ${config.color}`}>{config.label}</p>
                  <p className="text-xs text-muted-foreground">Input Type: {result.inputType}</p>
                </div>
              </div>
              <div className={`text-3xl font-mono font-bold ${config.color}`}>{result.score}%</div>
            </div>
          </div>

          {/* Risk Meter */}
          <div className="rounded-lg border border-border bg-card p-4">
            <RiskMeter score={result.score} barClass={config.bar} />
          </div>

          {/* Attack Classification */}
          {result.attackTypes.filter(a => a !== "none").length > 0 && (
            <div className="rounded-lg border border-border bg-card p-4 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Attack Classification
              </h3>
              <div className="flex flex-wrap gap-2">
                {result.attackTypes.filter(a => a !== "none").map(type => {
                  const TypeIcon = attackIcons[type] ?? Crosshair;
                  return (
                    <Badge key={type} variant="outline" className="gap-1.5 py-1.5 px-3 border-primary/30 text-foreground">
                      <TypeIcon className="h-3.5 w-3.5 text-primary" />
                      {ATTACK_TYPE_LABELS[type]}
                    </Badge>
                  );
                })}
              </div>
            </div>
          )}

          {/* Explanation */}
          <div className="rounded-lg border border-border bg-card p-4 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Analysis Breakdown
            </h3>
            <p className="text-sm text-foreground">{result.explanation}</p>
          </div>

          {/* Indicators */}
          {result.indicators.length > 0 && (
            <div className="rounded-md border border-border bg-muted/50 p-4 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                Detected Indicators ({result.indicators.length})
              </h3>
              <ul className="space-y-2">
                {result.indicators.map((ind, i) => (
                  <li key={i} className="text-sm flex items-start gap-2">
                    <span className="text-cyber-red mt-0.5 shrink-0">⚠</span>
                    <div>
                      <span className="font-mono text-primary">"{ind.pattern}"</span>
                      <span className="text-muted-foreground"> — {ind.description}</span>
                      <Badge variant="outline" className="ml-2 text-[10px] py-0 px-1.5">
                        {ATTACK_TYPE_LABELS[ind.category]}
                      </Badge>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Recommendation */}
          <div className={`rounded-lg border p-4 space-y-2 ${result.level === "safe" ? "border-cyber-green/30 bg-cyber-green/5" : result.level === "suspicious" ? "border-cyber-amber/30 bg-cyber-amber/5" : "border-cyber-red/30 bg-cyber-red/5"}`}>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Recommended Action
            </h3>
            <p className="text-sm text-foreground font-medium">{result.recommendation}</p>
          </div>
        </div>
      )}
    </div>
  );
};

export default ThreatAnalyzer;
