import { useState } from "react";
import { ScanSearch, ShieldCheck, ShieldAlert, ShieldX, Globe, Lock, Unlock, AlertTriangle } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";

const SUSPICIOUS_KEYWORDS = [
  "login", "verify", "bank", "account", "password",
  "free-money", "prize", "update", "secure-login",
];
const SHORT_DOMAINS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly"];

interface CheckResult {
  isHttps: boolean;
  foundKeywords: string[];
  isSuspiciousDomain: boolean;
  score: number;
  verdict: "safe" | "medium" | "dangerous";
  warnings: string[];
}

// HTTPS means the website is encrypted and safer.
// HTTP means data is not protected.
// Suspicious words may indicate phishing or fake login pages.
// We calculate a score from 0–100 to show safety level.
function checkWebsite(rawUrl: string): CheckResult {
  const normalized = rawUrl.trim().toLowerCase();
  const isHttps = normalized.startsWith("https://");
  const isHttp = normalized.startsWith("http://");
  const domain = normalized.replace(/^https?:\/\//, "").split("/")[0].split("?")[0];

  const foundKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => normalized.includes(kw));

  const isSuspiciousDomain =
    SHORT_DOMAINS.some((sd) => domain === sd || domain.endsWith("." + sd)) ||
    (domain.replace(/\./g, "").length <= 5 && !domain.includes("google") && !domain.includes("github")) ||
    /^[a-z0-9]{2,4}\.[a-z]{2,3}$/.test(domain);

  let score = 100;
  if (!isHttps) score -= 40;
  score -= Math.min(foundKeywords.length * 30, 60);
  if (isSuspiciousDomain) score -= 20;
  score = Math.max(0, Math.min(100, score));

  const warnings: string[] = [];
  if (!isHttps && !isHttp) warnings.push("URL does not specify a protocol — assuming insecure (HTTP).");
  if (!isHttps) warnings.push("⚠ This website does not use HTTPS. Your data is not encrypted.");
  if (foundKeywords.length > 0) warnings.push("⚠ Suspicious keywords detected in URL — may indicate phishing.");
  if (isSuspiciousDomain) warnings.push("⚠ Possible shortened or suspicious domain detected.");
  if (score < 50) warnings.push("⚠ Do not enter personal information on this website.");
  if (score >= 80) warnings.push("✔ This site appears secure based on basic checks.");

  const verdict: CheckResult["verdict"] = score >= 80 ? "safe" : score >= 50 ? "medium" : "dangerous";
  return { isHttps, foundKeywords, isSuspiciousDomain, score, verdict, warnings };
}

const verdictConfig = {
  safe: { label: "Safe Website", color: "text-cyber-green", barColor: "bg-cyber-green", bgColor: "bg-cyber-green/10 border-cyber-green/30", Icon: ShieldCheck },
  medium: { label: "Medium Risk", color: "text-cyber-amber", barColor: "bg-cyber-amber", bgColor: "bg-cyber-amber/10 border-cyber-amber/30", Icon: ShieldAlert },
  dangerous: { label: "Dangerous Website", color: "text-cyber-red", barColor: "bg-cyber-red", bgColor: "bg-cyber-red/10 border-cyber-red/30", Icon: ShieldX },
};

const SecurityCheck = () => {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState<CheckResult | null>(null);

  const handleCheck = () => setResult(checkWebsite(url));
  const handleKeyDown = (e: React.KeyboardEvent) => { if (e.key === "Enter" && url.trim()) handleCheck(); };
  const cfg = result ? verdictConfig[result.verdict] : null;

  return (
    <div className="space-y-6 max-w-2xl">
      <div className="space-y-1">
        <h1 className="text-2xl font-bold flex items-center gap-3 text-foreground">
          <ScanSearch className="h-6 w-6 text-primary" />
          Website Security Checker
        </h1>
        <p className="text-muted-foreground text-sm">
          Enter a website URL to analyze its safety based on protocol, keywords, and domain patterns.
        </p>
      </div>

      <div className="rounded-lg border border-border bg-card p-5 space-y-4">
        <div className="space-y-2">
          <Label htmlFor="url-input">Enter Website URL</Label>
          <div className="flex gap-2">
            <Input id="url-input" placeholder="e.g. https://example.com" value={url} onChange={(e) => setUrl(e.target.value)} onKeyDown={handleKeyDown} className="font-mono bg-muted border-border flex-1" />
            <Button onClick={handleCheck} disabled={!url.trim()}>Check Website Safety</Button>
          </div>
        </div>

        {result && cfg && (
          <div className="space-y-4 animate-in fade-in slide-in-from-top-2 duration-300">
            {/* Score bar */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className={`text-sm font-semibold flex items-center gap-1.5 ${cfg.color}`}>
                  <cfg.Icon className="h-4 w-4" /> {cfg.label}
                </span>
                <span className="text-xs text-muted-foreground font-mono">{result.score}/100</span>
              </div>
              <div className="h-2 w-full rounded-full bg-muted overflow-hidden">
                <div className={`h-full rounded-full transition-all duration-500 ease-out ${cfg.barColor}`} style={{ width: `${result.score}%` }} />
              </div>
            </div>

            {/* HTTPS & Domain cards */}
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="rounded-md border border-border bg-muted/50 p-3 flex items-center gap-3">
                {result.isHttps ? <Lock className="h-5 w-5 text-cyber-green shrink-0" /> : <Unlock className="h-5 w-5 text-cyber-red shrink-0" />}
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">HTTPS</p>
                  <p className={`text-sm font-medium ${result.isHttps ? "text-cyber-green" : "text-cyber-red"}`}>
                    {result.isHttps ? "Secure connection ✔" : "Not secure ✘"}
                  </p>
                </div>
              </div>
              <div className="rounded-md border border-border bg-muted/50 p-3 flex items-center gap-3">
                <Globe className={`h-5 w-5 shrink-0 ${result.isSuspiciousDomain ? "text-cyber-amber" : "text-cyber-green"}`} />
                <div>
                  <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Domain</p>
                  <p className={`text-sm font-medium ${result.isSuspiciousDomain ? "text-cyber-amber" : "text-cyber-green"}`}>
                    {result.isSuspiciousDomain ? "Suspicious domain ⚠" : "Looks normal ✔"}
                  </p>
                </div>
              </div>
            </div>

            {/* Keywords */}
            {result.foundKeywords.length > 0 && (
              <div className="rounded-md border border-border bg-muted/50 p-3 space-y-2">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1.5">
                  <AlertTriangle className="h-3.5 w-3.5 text-cyber-amber" /> Suspicious Keywords Found
                </h3>
                <div className="flex flex-wrap gap-2">
                  {result.foundKeywords.map((kw) => (
                    <span key={kw} className="rounded bg-cyber-red/15 border border-cyber-red/30 px-2 py-0.5 text-xs font-mono text-cyber-red">{kw}</span>
                  ))}
                </div>
              </div>
            )}

            {/* Warnings */}
            <div className={`rounded-lg border p-4 space-y-1.5 ${cfg.bgColor}`}>
              {result.warnings.map((w, i) => (
                <p key={i} className="text-sm text-foreground">{w}</p>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

export default SecurityCheck;
