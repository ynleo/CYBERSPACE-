/**
 * Dashboard — Main overview page.
 * Currently a placeholder; tools will be added in later phases.
 */
import { useState, useEffect } from "react";
import { Shield, KeyRound, ShieldAlert, Lock, ScanSearch, Bot, Lightbulb } from "lucide-react";
import { useNavigate } from "react-router-dom";

/* Quick-access cards for each tool */
const tools = [
  {
    title: "Password Checker",
    description: "Test the strength of your passwords",
    icon: KeyRound,
    route: "/password-checker",
  },
  {
    title: "Phishing Detector",
    description: "Analyze suspicious links & emails",
    icon: ShieldAlert,
    route: "/phishing-detector",
  },
  {
    title: "Encryption Tool",
    description: "Encrypt and decrypt your data",
    icon: Lock,
    route: "/encryption-tool",
  },
  {
    title: "Security Check",
    description: "Scan your system for vulnerabilities",
    icon: ScanSearch,
    route: "/security-check",
  },
  {
    title: "AI Assistant",
    description: "Chat with your cybersecurity analyst",
    icon: Bot,
    route: "/ai-assistant",
  },
];

const cyberTips = [
  "Never reuse passwords across accounts — one breach exposes everything.",
  "Avoid clicking unknown links in emails or messages.",
  "Enable two-factor authentication on all critical accounts.",
  "Always check for HTTPS before entering sensitive data.",
  "Keep your software and operating system updated.",
  "Use a password manager to generate and store strong passwords.",
  "Be cautious of emails with urgent language or too-good-to-be-true offers.",
  "Regularly back up important data to an offline location.",
];

const Index = () => {
  const navigate = useNavigate();
  const [tipIndex, setTipIndex] = useState(0);

  useEffect(() => {
    const interval = setInterval(() => {
      setTipIndex((prev) => (prev + 1) % cyberTips.length);
    }, 6000);
    return () => clearInterval(interval);
  }, []);

  return (
    <div className="space-y-8">
      {/* Page header */}
      <div className="space-y-2">
        <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-foreground flex items-center gap-3">
          <Shield className="h-7 w-7 text-primary" />
          Dashboard
        </h1>
        <p className="text-muted-foreground">
          Welcome to CyberGuard. Select a tool to get started.
        </p>
      </div>

      {/* Tool cards grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {tools.map((tool) => (
          <button
            key={tool.title}
            onClick={() => navigate(tool.route)}
            className="group relative rounded-lg border border-border bg-card p-5 text-left transition-all hover:border-primary/40 hover:cyber-glow focus:outline-none focus:ring-2 focus:ring-ring"
          >
            {/* Icon */}
            <tool.icon className="h-8 w-8 text-primary mb-3 transition-transform group-hover:scale-110" />

            {/* Text */}
            <h3 className="font-semibold text-foreground mb-1">{tool.title}</h3>
            <p className="text-sm text-muted-foreground">{tool.description}</p>

            {/* Decorative corner accent */}
            <span className="absolute top-0 right-0 h-8 w-8 border-t-2 border-r-2 border-primary/20 rounded-tr-lg transition-colors group-hover:border-primary/60" />
          </button>
        ))}
      </div>

      {/* Rotating cybersecurity tips */}
      <div className="rounded-lg border border-border bg-card p-6">
        <div className="flex items-start gap-3">
          <Lightbulb className="h-5 w-5 text-cyber-amber shrink-0 mt-0.5" />
          <div>
            <p className="text-xs font-mono uppercase tracking-wider text-muted-foreground mb-2">Security Tip</p>
            <p className="text-foreground transition-opacity duration-500">{cyberTips[tipIndex]}</p>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Index;
