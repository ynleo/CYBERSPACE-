/**
 * AI Cybersecurity Assistant — Rule-based chat interface
 * Simulates AI behavior using keyword matching and pattern detection.
 * No real ML/API — uses if-statements + keyword logic to mimic intelligence.
 */
import { useState, useRef, useEffect } from "react";
import { Bot, Send, User, ShieldAlert, Info } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ScrollArea } from "@/components/ui/scroll-area";

interface Message {
  role: "user" | "assistant";
  content: string;
}

/* ── Rule-based AI response engine ── */
function generateResponse(input: string): string {
  const q = input.toLowerCase().trim();

  // Link safety analysis
  if (q.includes("is this link safe") || q.includes("check this link") || q.includes("is this url safe")) {
    return `🔍 **Based on security analysis…**

To evaluate a link's safety, I check for:

1. **HTTPS protocol** — Secure sites use \`https://\`. If a link starts with \`http://\`, data is transmitted unencrypted.
2. **Suspicious keywords** — Words like "login", "verify", "free-money", or "prize" in URLs often indicate phishing.
3. **Domain reputation** — Shortened URLs (bit.ly, tinyurl) can mask malicious destinations.

**Recommendation from security system:** Paste the full URL into our **Website Security Checker** tool for a detailed 0–100 safety score.`;
  }

  // Phishing explanation
  if (q.includes("what is phishing") || q.includes("phishing")) {
    return `🎣 **Threat briefing: Phishing**

Phishing is a social-engineering attack where an adversary impersonates a trusted entity to steal credentials, financial data, or install malware.

**Common vectors:**
- 📧 Fake emails mimicking banks or services
- 🔗 Spoofed login pages that capture passwords
- 📱 SMS phishing ("smishing") with urgent links

**Detection indicators:**
- Urgency language ("Act now!", "Account suspended")
- Mismatched sender domains
- Generic greetings instead of your name

**Recommendation:** Use our **Phishing Detector** tool to analyze suspicious messages in real time.`;
  }

  // Password protection
  if (q.includes("protect my password") || q.includes("strong password") || q.includes("password tips") || q.includes("password safety")) {
    return `🔐 **Security advisory: Password hygiene**

**Expert recommendations:**

1. **Use 12+ characters** — Mix uppercase, lowercase, numbers, and symbols
2. **Never reuse passwords** — One breach exposes all accounts
3. **Enable 2FA** — Time-based one-time passwords (TOTP) add a critical second layer
4. **Use a password manager** — KeePass, Bitwarden, or 1Password
5. **Avoid dictionary words** — "P@ssw0rd" is still easily cracked

**Threat level detected:** Password reuse is the #1 cause of account takeovers.

Test your passwords with our **Password Checker** tool.`;
  }

  // Scam / suspicious email
  if (q.includes("scam") || q.includes("suspicious email") || q.includes("fake email") || q.includes("is this email")) {
    return `⚠️ **Threat analysis: Potential scam detected**

**Red flags in suspicious emails:**
- Sender address doesn't match the claimed organization
- Contains urgent demands ("Verify immediately", "Account locked")
- Requests personal info, passwords, or payment
- Has unexpected attachments or shortened links

**Recommendation from security system:**
1. Do NOT click any links
2. Do NOT download attachments
3. Verify the sender through official channels
4. Report as phishing in your email client

Use our **Phishing Detector** for automated analysis.`;
  }

  // Encryption
  if (q.includes("encryption") || q.includes("encrypt") || q.includes("caesar") || q.includes("aes") || q.includes("rsa")) {
    return `🔒 **Security briefing: Encryption**

Encryption converts readable data into unreadable ciphertext using an algorithm and key.

**Types:**
- **Caesar Cipher** — Simple letter-shifting (educational, not secure)
- **AES-256** — Industry-standard symmetric encryption used by governments
- **RSA** — Asymmetric encryption for secure key exchange

**Why it matters:** Without encryption, anyone intercepting your data (Wi-Fi sniffers, MITM attacks) can read it in plaintext.

Try our **Encryption Tool** to see Caesar cipher in action.`;
  }

  // VPN
  if (q.includes("vpn") || q.includes("virtual private network")) {
    return `🌐 **Security advisory: VPN usage**

A VPN encrypts your internet traffic and masks your IP address.

**When to use a VPN:**
- Public Wi-Fi networks (cafes, airports)
- Accessing sensitive accounts remotely
- Preventing ISP tracking

**Limitations:**
- A VPN does NOT make you anonymous
- It won't protect against phishing or malware
- Choose reputable providers (avoid free VPNs that sell data)`;
  }

  // 2FA / MFA
  if (q.includes("2fa") || q.includes("two factor") || q.includes("two-factor") || q.includes("mfa") || q.includes("multi-factor")) {
    return `🔑 **Security recommendation: Two-Factor Authentication**

2FA adds a second verification step beyond your password.

**Methods (strongest → weakest):**
1. 🔐 Hardware keys (YubiKey) — Phishing-resistant
2. 📱 Authenticator apps (Google Authenticator, Authy) — Time-based codes
3. 📧 Email codes — Acceptable but vulnerable to email compromise
4. 📱 SMS codes — Better than nothing, but susceptible to SIM-swap attacks

**Recommendation:** Enable 2FA on ALL critical accounts (email, banking, social media).`;
  }

  // Malware
  if (q.includes("malware") || q.includes("virus") || q.includes("ransomware") || q.includes("trojan")) {
    return `🦠 **Threat briefing: Malware**

Malware is malicious software designed to damage, disrupt, or gain unauthorized access.

**Common types:**
- 🔒 **Ransomware** — Encrypts your files, demands payment
- 🐴 **Trojans** — Disguised as legitimate software
- 🪱 **Worms** — Self-replicating across networks
- 👁️ **Spyware** — Silently monitors your activity

**Prevention:**
- Keep software updated
- Don't download from untrusted sources
- Use reputable antivirus software
- Back up data regularly`;
  }

  // General greeting
  if (q.includes("hello") || q.includes("hi") || q === "hey" || q.includes("help")) {
    return `👋 **Welcome to CyberGuard AI Assistant**

I'm your rule-based security analyst. I can help with:

- 🔗 **Link safety** — "Is this link safe?"
- 🎣 **Phishing** — "What is phishing?"
- 🔐 **Passwords** — "How do I protect my password?"
- 📧 **Scams** — "Is this email a scam?"
- 🔒 **Encryption** — "What is encryption?"
- 🔑 **2FA** — "What is two-factor authentication?"
- 🦠 **Malware** — "What is ransomware?"

Ask me anything about cybersecurity!`;
  }

  // Fallback
  return `🧠 **Based on security analysis…**

I don't have a specific briefing for that query yet, but here are general security recommendations:

1. Keep all software and systems updated
2. Use strong, unique passwords with a password manager
3. Enable two-factor authentication everywhere
4. Be cautious of unsolicited links and attachments
5. Regularly back up important data

Try asking about **phishing**, **passwords**, **encryption**, **VPNs**, or **malware** for detailed analysis.`;
}

const AiAssistant = () => {
  const [messages, setMessages] = useState<Message[]>([
    {
      role: "assistant",
      content: `🔐 **CyberGuard AI Assistant Online**\n\nBased on security analysis, all systems are operational. I'm ready to assist with cybersecurity queries.\n\nTry asking:\n- "What is phishing?"\n- "How do I protect my password?"\n- "Is this link safe?"\n- "What is encryption?"`,
    },
  ]);
  const [input, setInput] = useState("");
  const [isTyping, setIsTyping] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, isTyping]);

  const handleSend = () => {
    const text = input.trim();
    if (!text || isTyping) return;

    const userMsg: Message = { role: "user", content: text };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");
    setIsTyping(true);

    // Simulate typing delay for realism
    setTimeout(() => {
      const response = generateResponse(text);
      setMessages((prev) => [...prev, { role: "assistant", content: response }]);
      setIsTyping(false);
    }, 800 + Math.random() * 700);
  };

  const quickQuestions = [
    "What is phishing?",
    "How do I protect my password?",
    "What is encryption?",
    "Is this email a scam?",
  ];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="space-y-2">
        <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-foreground flex items-center gap-3">
          <Bot className="h-7 w-7 text-primary" />
          AI Cybersecurity Assistant
        </h1>
        <p className="text-muted-foreground">
          Rule-based security analyst — ask about threats, protection, and best practices.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Chat panel */}
        <Card className="lg:col-span-2 flex flex-col" style={{ height: "calc(100vh - 260px)", minHeight: 400 }}>
          <CardHeader className="pb-3 border-b border-border">
            <CardTitle className="text-base flex items-center gap-2 font-mono">
              <span className="relative flex h-2.5 w-2.5">
                <span className="animate-pulse-glow absolute inline-flex h-full w-full rounded-full bg-cyber-green opacity-75" />
                <span className="relative inline-flex h-2.5 w-2.5 rounded-full bg-cyber-green" />
              </span>
              Secure Channel — Active
            </CardTitle>
          </CardHeader>

          <CardContent className="flex-1 flex flex-col p-0 min-h-0">
            {/* Messages */}
            <ScrollArea className="flex-1 p-4" ref={scrollRef}>
              <div className="space-y-4">
                {messages.map((msg, i) => (
                  <div key={i} className={`flex gap-3 ${msg.role === "user" ? "justify-end" : "justify-start"}`}>
                    {msg.role === "assistant" && (
                      <div className="shrink-0 w-8 h-8 rounded-full bg-primary/20 flex items-center justify-center">
                        <Bot className="h-4 w-4 text-primary" />
                      </div>
                    )}
                    <div
                      className={`max-w-[80%] rounded-lg px-4 py-3 text-sm whitespace-pre-line ${
                        msg.role === "user"
                          ? "bg-primary text-primary-foreground"
                          : "bg-muted text-foreground"
                      }`}
                    >
                      {msg.content}
                    </div>
                    {msg.role === "user" && (
                      <div className="shrink-0 w-8 h-8 rounded-full bg-secondary flex items-center justify-center">
                        <User className="h-4 w-4 text-muted-foreground" />
                      </div>
                    )}
                  </div>
                ))}

                {isTyping && (
                  <div className="flex gap-3">
                    <div className="shrink-0 w-8 h-8 rounded-full bg-primary/20 flex items-center justify-center">
                      <Bot className="h-4 w-4 text-primary" />
                    </div>
                    <div className="bg-muted rounded-lg px-4 py-3 text-sm text-muted-foreground">
                      <span className="inline-flex gap-1">
                        <span className="w-2 h-2 bg-primary/60 rounded-full animate-bounce" style={{ animationDelay: "0ms" }} />
                        <span className="w-2 h-2 bg-primary/60 rounded-full animate-bounce" style={{ animationDelay: "150ms" }} />
                        <span className="w-2 h-2 bg-primary/60 rounded-full animate-bounce" style={{ animationDelay: "300ms" }} />
                      </span>
                    </div>
                  </div>
                )}
              </div>
            </ScrollArea>

            {/* Quick questions */}
            <div className="px-4 py-2 border-t border-border flex gap-2 flex-wrap">
              {quickQuestions.map((q) => (
                <button
                  key={q}
                  onClick={() => {
                    setInput(q);
                    inputRef.current?.focus();
                  }}
                  className="text-xs px-3 py-1.5 rounded-full border border-border bg-secondary/50 text-muted-foreground hover:text-foreground hover:border-primary/40 transition-colors"
                >
                  {q}
                </button>
              ))}
            </div>

            {/* Input */}
            <div className="p-4 border-t border-border flex gap-2">
              <Input
                ref={inputRef}
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && handleSend()}
                placeholder="Ask a cybersecurity question…"
                className="flex-1"
              />
              <Button onClick={handleSend} disabled={!input.trim() || isTyping} size="icon">
                <Send className="h-4 w-4" />
              </Button>
            </div>
          </CardContent>
        </Card>

        {/* Side panels */}
        <div className="space-y-6">
          {/* How it works */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <Info className="h-4 w-4 text-primary" />
                How It Works
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 text-sm text-muted-foreground">
              <div>
                <p className="font-medium text-foreground mb-1">🧠 AI Simulation</p>
                <p>This assistant uses rule-based keyword matching — no real ML model. It detects patterns in your questions and returns expert-curated responses.</p>
              </div>
              <div>
                <p className="font-medium text-foreground mb-1">🚀 Upgrade Path</p>
                <p>To add real AI: integrate OpenAI API for chat, TensorFlow.js for threat detection, and a Node.js backend for processing.</p>
              </div>
              <div>
                <p className="font-medium text-foreground mb-1">💼 SaaS Potential</p>
                <p>This architecture supports subscription models, enterprise dashboards, and real-time threat monitoring.</p>
              </div>
            </CardContent>
          </Card>

          {/* Topics */}
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="text-base flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-primary" />
                Topics I Cover
              </CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="space-y-2 text-sm">
                {[
                  "Phishing & social engineering",
                  "Password security & 2FA",
                  "Encryption methods",
                  "Malware & ransomware",
                  "VPN & network safety",
                  "Link & email analysis",
                ].map((topic) => (
                  <li key={topic} className="flex items-center gap-2 text-muted-foreground">
                    <span className="h-1.5 w-1.5 rounded-full bg-primary shrink-0" />
                    {topic}
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
};

export default AiAssistant;
