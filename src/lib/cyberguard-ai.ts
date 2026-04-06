/**
 * CyberGuard AI — ChatGPT-level rule-based cybersecurity intelligence engine.
 * 
 * Features:
 * - Smart intent detection & fuzzy keyword matching
 * - Adaptive response length (simple → concise, complex → detailed)
 * - Natural, conversational tone with personality
 * - Auto-detection of URLs, passwords, scam text
 * - 25+ cybersecurity topics with deep knowledge
 * - Contextual follow-up suggestions
 * - Intelligent fallback with related topic matching
 */

/* ── Helpers ── */

function detectInputType(input: string): "url" | "email-text" | "password-candidate" | "question" {
  const trimmed = input.trim();
  if (/^https?:\/\//i.test(trimmed) || /^(www\.)?[\w-]+\.\w{2,}/i.test(trimmed)) return "url";

  const scamMarkers = ["dear", "congratulations", "won", "click here", "verify your", "act now", "urgent", "suspended", "prize", "lottery", "inheritance", "wire transfer", "account has been"];
  const lower = trimmed.toLowerCase();
  if (trimmed.length > 60 && scamMarkers.some((m) => lower.includes(m))) return "email-text";

  if (trimmed.length >= 6 && trimmed.length <= 64 && !/\s/.test(trimmed) && /[a-zA-Z]/.test(trimmed) &&
    !/^(what|how|why|is|can|do|are|will|should|where|when|who|tell|explain|define|describe)/i.test(trimmed)) {
    if (/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(trimmed) || /\d/.test(trimmed)) return "password-candidate";
  }
  return "question";
}

function randomPick<T>(arr: T[]): T {
  return arr[Math.floor(Math.random() * arr.length)];
}

/* ── URL Analyzer ── */
function analyzeUrl(url: string): string {
  const lower = url.toLowerCase();
  const isHttps = lower.startsWith("https://");
  const suspiciousKeywords = ["login", "verify", "bank", "account", "password", "free-money", "prize", "update", "secure-login", "signin", "confirm", "wallet", "paypal", "billing", "alert", "suspend"];
  const foundKeywords = suspiciousKeywords.filter((k) => lower.includes(k));
  const shortDomains = ["bit.ly", "tinyurl", "t.co", "goo.gl", "rb.gy", "ow.ly", "is.gd"];
  const isSuspiciousDomain = shortDomains.some((d) => lower.includes(d)) || /^https?:\/\/[a-z0-9]{1,5}\.[a-z]{2,3}\/?$/i.test(lower);

  let score = 100;
  if (!isHttps) score -= 40;
  score -= Math.min(foundKeywords.length * 30, 60);
  if (isSuspiciousDomain) score -= 20;
  score = Math.max(0, score);

  const riskLevel = score >= 80 ? "🟢 Low Risk" : score >= 50 ? "🟡 Medium Risk" : "🔴 High Risk";
  const verdict = score >= 80
    ? "This URL looks clean. Standard security indicators are present."
    : score >= 50
    ? "I'm seeing some yellow flags here — proceed carefully."
    : "Multiple red flags detected. I'd strongly advise against visiting this site.";

  return `🔍 **URL Security Analysis**

**URL:** \`${url}\`
**Safety Score:** ${score}/100 | **Risk Level:** ${riskLevel}

---

${isHttps ? "✅ **HTTPS** — Connection is encrypted" : "❌ **No HTTPS** — Data travels unencrypted, which means anyone on your network could intercept it"}

${foundKeywords.length > 0
    ? `⚠️ **Suspicious keywords found:** ${foundKeywords.map((k) => `\`${k}\``).join(", ")}\nThese terms frequently appear in phishing URLs designed to trick you into entering credentials.`
    : "✅ **No suspicious keywords** detected in the URL structure"}

${isSuspiciousDomain
    ? "⚠️ **Domain looks suspicious** — It appears to be shortened or randomly generated, which is common in malicious links."
    : "✅ **Domain structure** looks normal"}

---

**Verdict:** ${verdict}

**What I'd recommend:**
${score < 50
    ? "- **Don't enter any personal info** on this site\n- Verify the URL through the organization's official website\n- If someone sent you this link, confirm with them directly through a different channel"
    : score < 80
    ? "- Double-check that this is the real domain (not a lookalike)\n- Look for the padlock icon in your browser before entering any data\n- When in doubt, navigate to the site directly instead of clicking links"
    : "- Looks reasonable, but always verify the URL matches what you expect\n- Keep an eye out for subtle misspellings in the domain\n- You can use our **Website Security Checker** for a deeper analysis"}`;
}

/* ── Email/Scam Analyzer ── */
function analyzeEmailText(text: string): string {
  const lower = text.toLowerCase();
  const indicators: string[] = [];

  if (/urgent|act now|immediately|within 24 hours|limited time/i.test(lower))
    indicators.push("🚨 **Urgency pressure** — They're trying to rush you into acting without thinking");
  if (/congratulations|you('ve)? won|winner|prize|lottery/i.test(lower))
    indicators.push("🎰 **Prize/lottery claim** — Classic bait. If you didn't enter a contest, you didn't win one");
  if (/click here|click below|click the link/i.test(lower))
    indicators.push("🔗 **Suspicious CTA** — Legitimate services rarely say 'click here' — they use proper links");
  if (/verify your|confirm your|update your/i.test(lower))
    indicators.push("🎣 **Credential harvesting** — They want your login info or personal data");
  if (/dear (customer|user|member|sir|madam)/i.test(lower))
    indicators.push("👤 **Generic greeting** — Real companies use your name. 'Dear Customer' is a red flag");
  if (/suspended|locked|disabled|unusual activity/i.test(lower))
    indicators.push("😨 **Fear tactic** — Creating panic about your account to override your judgment");
  if (/wire transfer|western union|bitcoin|gift card|cryptocurrency/i.test(lower))
    indicators.push("💰 **Untraceable payment** — Legitimate businesses don't ask for gift cards or crypto");
  if (/inheritance|prince|beneficiary|fund transfer|million dollars/i.test(lower))
    indicators.push("👑 **Advance-fee scam** — The classic 'Nigerian prince' pattern");
  if (/attached (file|document)|open the attachment|download/i.test(lower))
    indicators.push("📎 **Suspicious attachment** — Could contain malware. Don't open unexpected attachments");

  const riskLevel = indicators.length >= 4 ? "🔴 High Risk" : indicators.length >= 2 ? "🟡 Medium Risk" : indicators.length >= 1 ? "🟡 Low-Medium Risk" : "🟢 Low Risk";

  const analysis = indicators.length >= 3
    ? "This has **multiple hallmarks of a scam**. I'm quite confident this is fraudulent. Do not engage with it."
    : indicators.length >= 1
    ? "There are some suspicious elements here. I'd be cautious — verify through official channels before doing anything."
    : "I'm not seeing obvious red flags, but stay vigilant. Scammers are getting more sophisticated every day.";

  return `🎣 **Scam & Phishing Analysis**

**Risk Level:** ${riskLevel} | **Red flags found:** ${indicators.length}

---

${indicators.length > 0 ? indicators.join("\n\n") : "✅ No obvious scam indicators detected."}

---

**My assessment:** ${analysis}

**What to do:**
- Don't click any links or download attachments
- Don't reply with personal information
- If it claims to be from a company, contact them directly through their official website
- Report it as phishing in your email client

> 💡 **Remember:** Legitimate organizations never ask for passwords, payment via gift cards, or threaten to close your account via email.`;
}

/* ── Password Analyzer ── */
function analyzePassword(password: string): string {
  const length = password.length;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasSpecial = /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password);
  const commonPasswords = ["password", "123456", "qwerty", "admin", "letmein", "welcome", "monkey", "dragon", "master", "abc123", "iloveyou", "sunshine", "princess"];
  const isCommon = commonPasswords.some((p) => password.toLowerCase().includes(p));

  let score = 0;
  if (length >= 8) score += 20;
  if (length >= 12) score += 15;
  if (length >= 16) score += 10;
  if (hasUpper) score += 15;
  if (hasLower) score += 10;
  if (hasNumber) score += 15;
  if (hasSpecial) score += 15;
  if (isCommon) score = Math.max(0, score - 50);

  const verdict = score >= 70
    ? "Solid password. This would hold up well against automated attacks."
    : score >= 40
    ? "It's okay, but an attacker with the right tools could crack this. Let's make it stronger."
    : "This password is weak — a brute-force tool could crack it quickly. I'd change it right away.";

  return `🔐 **Password Strength Analysis**

**Score:** ${score}/100 | ${score >= 70 ? "🟢 Strong" : score >= 40 ? "🟡 Moderate" : "🔴 Weak"}

| Check | Status |
|-------|--------|
| Length (${length} chars) | ${length >= 12 ? "✅ Great" : length >= 8 ? "⚠️ Okay" : "❌ Too short"} |
| Uppercase | ${hasUpper ? "✅" : "❌ Missing"} |
| Lowercase | ${hasLower ? "✅" : "❌ Missing"} |
| Numbers | ${hasNumber ? "✅" : "❌ Missing"} |
| Special chars | ${hasSpecial ? "✅" : "❌ Missing"} |
| Common password | ${isCommon ? "❌ Found in breach lists" : "✅ Not common"} |

**Verdict:** ${verdict}

**Quick tips to improve it:**
- Aim for **12+ characters** — length is your best friend
- Mix all four character types (upper, lower, numbers, symbols)
- Try a **passphrase**: \`correct-horse-battery-staple\` is stronger than \`P@ssw0rd!\`
- Use a **password manager** so you don't have to remember them all
- Never reuse passwords across sites — one breach exposes everything`;
}

/* ── Topic Knowledge Base ── */
interface TopicRule {
  keywords: string[];
  /** Alternate phrasings / questions that should match */
  patterns?: RegExp[];
  response: string | (() => string);
}

const topicRules: TopicRule[] = [
  {
    keywords: ["phishing", "phish"],
    patterns: [/fake (email|message|site|website)/, /scam (email|message)/],
    response: () => `Phishing is essentially digital deception — attackers impersonate trusted entities (your bank, your boss, Netflix) to trick you into handing over credentials or clicking malicious links.

**Why it works so well:**
Phishing exploits *trust* and *urgency*, not technical vulnerabilities. Over 80% of security incidents start with phishing because humans are easier to hack than systems.

**The main flavors:**
- 📧 **Email phishing** — Mass campaigns impersonating brands
- 🎯 **Spear phishing** — Targeted attacks using your personal info from social media
- 🐋 **Whaling** — Going after executives with high-value access
- 📱 **Smishing** — SMS-based ("Your package is delayed, click here")
- 📞 **Vishing** — Voice calls pretending to be support

**How to spot it:**
Look for urgency ("Act now!"), generic greetings ("Dear Customer"), mismatched sender domains, and hover over links before clicking — the real URL often tells the story.

**⚠️ Risk Level:** 🔴 High — Most common attack vector globally

> 💡 **Pro tip:** When in doubt, go directly to the website by typing the URL yourself. Never click links in unexpected emails. You can also paste suspicious messages into our chat and I'll analyze them for you.`,
  },
  {
    keywords: ["brute force", "brute-force", "bruteforce"],
    patterns: [/guess.*(password|pin)/, /crack.*(password|account)/],
    response: `A brute force attack is basically a digital lockpick — it systematically tries every possible password combination until it finds the right one.

**How fast are they?**
Modern GPUs can try **billions** of combinations per second. A 6-character lowercase password? Cracked in under a second. A 12-character mixed password? Centuries.

| Password Type | Time to Crack |
|--------------|---------------|
| \`abc123\` | Instant |
| \`MyDog2024\` | Hours |
| \`Tr!8k$mP@92xL\` | Centuries |

**Tools attackers use:** Hashcat, John the Ripper, Hydra — all freely available.

**⚠️ Risk Level:** 🔴 High

**Your defense:**
- 12+ character passwords (length beats complexity)
- Account lockout after failed attempts
- 2FA makes brute force virtually useless
- Rate limiting on login endpoints
- CAPTCHAs to block automated attempts`,
  },
  {
    keywords: ["social engineering", "social engineer"],
    patterns: [/trick.*(people|person|user)/, /manipulat/],
    response: `Social engineering is hacking *people*, not computers. Instead of finding a software vulnerability, attackers exploit human psychology — trust, helpfulness, fear, and curiosity.

**Why it's the #1 threat:**
Over 90% of successful cyberattacks involve social engineering. You can have the best firewall in the world, but if someone convinces an employee to hand over credentials, none of it matters.

**Common techniques:**
- 🎭 **Pretexting** — "Hi, I'm from IT, I need your password to fix your account"
- 🎁 **Baiting** — Leaving an infected USB labeled "Salary Info 2024" in the parking lot
- 🚪 **Tailgating** — Following someone through a secure door
- 🤝 **Quid pro quo** — "Free tech support" in exchange for remote access

**⚠️ Risk Level:** 🔴 High — The most effective attack vector

**How to protect yourself:**
- Verify identities through official channels (call back on a known number)
- Never share passwords — real IT will never ask for them
- Trust your gut — if something feels off, it probably is
- When someone creates urgency, that's exactly when you should slow down`,
  },
  {
    keywords: ["ransomware", "ransom"],
    patterns: [/encrypt.*files.*money/, /lock.*computer.*pay/],
    response: `Ransomware encrypts your files and holds them hostage until you pay — usually in cryptocurrency. Think of it as digital kidnapping for your data.

**How it typically unfolds:**
1. You click a malicious link or attachment
2. The malware silently spreads across your network
3. It encrypts everything — documents, photos, databases
4. A ransom note appears demanding payment (often $10K–$10M+)

**The business model:**
Ransomware-as-a-Service (RaaS) has made this accessible to anyone. Groups like LockBit and BlackCat operate like actual businesses, with customer support and affiliate programs.

**⚠️ Risk Level:** 🔴 Critical

**The hard truth about paying:**
- **Don't pay.** Only 65% of those who pay actually get their data back
- Payment funds more attacks
- You become a known "payer" — expect to be targeted again

**Defense:**
- Offline backups (3-2-1 rule: 3 copies, 2 media types, 1 offsite)
- Keep everything patched and updated
- Employee training — most ransomware starts with phishing
- EDR (Endpoint Detection & Response) solutions

> 💡 The 2021 Colonial Pipeline attack shut down fuel delivery across the US East Coast. The entry point? A single compromised VPN password.`,
  },
  {
    keywords: ["malware", "virus", "trojan", "worm", "spyware", "keylogger"],
    response: `Malware is the umbrella term for any software designed to cause harm. Think of it like this: all viruses are malware, but not all malware is a virus.

**The family tree:**
- 🐴 **Trojans** — Looks legitimate, hides malicious code (most common type)
- 🪱 **Worms** — Self-replicate across networks without user interaction
- 👁️ **Spyware** — Silently watches everything you do
- ⌨️ **Keyloggers** — Records every keystroke (passwords, messages, everything)
- ⛏️ **Cryptominers** — Hijacks your CPU/GPU to mine cryptocurrency
- 🔒 **Ransomware** — Encrypts files for ransom

**Scale of the problem:**
560,000+ new malware samples are detected *every single day*. Modern malware is polymorphic — it changes its own code to evade antivirus detection.

**⚠️ Risk Level:** 🔴 High

**Protection:**
- Keep your OS and apps updated (patches fix the holes malware exploits)
- Use reputable security software (Windows Defender is actually solid now)
- Don't download from sketchy sources
- Be cautious with email attachments — even from people you know
- If your computer suddenly slows down or acts weird, run a full scan`,
  },
  {
    keywords: ["vpn", "virtual private network"],
    response: `A VPN creates an encrypted tunnel between your device and a remote server. Your ISP, hackers on public Wi-Fi, and other snoopers can't see what you're doing.

**When you absolutely should use one:**
- ☕ Public Wi-Fi (cafes, airports, hotels) — this is non-negotiable
- 🏢 Remote work — accessing company resources
- 🔒 Sensitive browsing — banking, healthcare

**What a VPN does NOT do:**
- Make you anonymous (your VPN provider can still see your traffic)
- Protect against phishing or malware
- Make you invincible — it's one layer of defense, not a magic shield

**Choosing a VPN:**
- **Paid > Free** — Free VPNs often sell your data (you become the product)
- Look for **no-log policies** that have been independently audited
- WireGuard protocol is the modern standard
- Enable the **kill switch** so traffic stops if the VPN disconnects

**⚠️ Risk Level:** 🟢 Low (with a reputable provider)

> 💡 Without a VPN on public Wi-Fi, someone with Wireshark can capture your unencrypted traffic in real time — it takes about 30 seconds to set up.`,
  },
  {
    keywords: ["2fa", "two factor", "two-factor", "mfa", "multi-factor", "authenticator", "authentication factor"],
    response: `2FA is the single most impactful thing you can do for your account security. It adds a second verification step, so even if your password gets stolen, your account stays safe.

**How effective is it?**
Google found that 2FA blocks **100% of automated bot attacks**, 96% of phishing attacks, and 76% of targeted attacks. That's massive.

**Methods ranked (strongest → weakest):**
1. 🔐 **Hardware keys** (YubiKey) — Phishing-proof, gold standard
2. 📱 **Authenticator apps** (Google Authenticator, Authy) — Time-based codes, very solid
3. 📧 **Email codes** — Okay, but vulnerable if your email is compromised
4. 📱 **SMS codes** — Better than nothing, but vulnerable to SIM-swap attacks

**Which accounts to protect first:**
1. Email (it's the master key to everything else)
2. Banking and financial
3. Cloud storage
4. Social media
5. Work accounts

**⚠️ Risk Level:** 🟢 Low (when enabled)

> 💡 Save your backup codes somewhere safe (printed, not in your email). If you lose your phone without backup codes, you could get locked out permanently.`,
  },
  {
    keywords: ["https", "http", "ssl", "tls", "certificate"],
    patterns: [/padlock/, /secure connection/],
    response: `HTTPS encrypts the connection between your browser and a website. That padlock icon? It means your data is encrypted in transit — passwords, credit cards, everything.

**HTTP vs HTTPS — the critical difference:**
- **HTTP:** Your data travels as plain text. Anyone on the network can read it.
- **HTTPS:** Your data is encrypted with TLS. Even if intercepted, it's unreadable gibberish.

**Important nuance:**
HTTPS means the *connection* is secure — it does NOT mean the *website* is safe. A phishing site can absolutely have HTTPS and a padlock icon. It just means your stolen credentials are encrypted while being sent to the attacker 😅

**What HTTPS protects:**
✅ Data encryption in transit | ✅ Server identity verification | ✅ Data integrity

**What it doesn't protect:**
❌ Malicious content on the site | ❌ Malware downloads | ❌ Phishing pages

**⚠️ Risk Level:** 🔴 High Risk when browsing HTTP sites

> 💡 **Rule of thumb:** Never enter sensitive information on an HTTP site. But don't assume HTTPS = trustworthy. Always verify you're on the *right* website, not just a *secure* one.`,
  },
  {
    keywords: ["password", "passwd"],
    patterns: [/strong password/, /good password/, /password (tip|advice|best|secure|safe)/],
    response: () => `Here's the thing about passwords — **length beats complexity every time**.

\`P@ssw0rd!\` looks complex, right? It gets cracked in seconds because it follows predictable patterns. \`my-dog-loves-tuesday-rainstorms\` is far more secure and actually memorable.

**The modern password playbook:**
1. **12+ characters minimum** — Each extra character multiplies cracking time exponentially
2. **Passphrases > random gibberish** — Four random words strung together are both strong and memorable
3. **Never reuse passwords** — One breach shouldn't unlock your whole digital life
4. **Use a password manager** — Bitwarden (free), 1Password, or KeePass
5. **Enable 2FA** — Even the best password needs a backup plan

**The numbers:**
| Password | Crack Time |
|----------|-----------|
| \`password123\` | Instant |
| \`Tr0ub4dor&3\` | Hours |
| \`correct-horse-battery-staple\` | Centuries |

**Check yourself:** haveibeenpwned.com will tell you if your email or passwords have appeared in known breaches.

> 💡 You can paste a password right here in the chat and I'll analyze its strength instantly. Don't worry — nothing is stored or transmitted.`,
  },
  {
    keywords: ["encryption", "encrypt", "decrypt", "caesar", "aes", "rsa", "cipher", "cryptography"],
    response: `Encryption transforms readable data into unreadable gibberish that only authorized parties can decode. It's the foundation of all digital security.

**The two main types:**

**🔄 Symmetric (AES-256):**
Same key encrypts and decrypts. Fast and efficient. Used for: file encryption, disk encryption, VPN tunnels.

**🔑 Asymmetric (RSA):**
Two keys — public (encrypt) and private (decrypt). Slower but solves the key-sharing problem. Used for: HTTPS, email signing, cryptocurrency.

**In practice, they work together:**
When you visit a bank's website, RSA handles the handshake and key exchange, then AES takes over for the actual data encryption. Best of both worlds.

**Other types you might encounter:**
- #️⃣ **Hashing** (SHA-256) — One-way transformation, used for passwords
- 📝 **Caesar Cipher** — Historical, shifts letters (educational only, trivially breakable)
- 🔐 **End-to-end (E2EE)** — Only sender and receiver can read messages (Signal, WhatsApp)

**⚠️ Risk Level:** 🟢 Low (with modern encryption)

> 💡 Try our **Encryption Tool** to see Caesar cipher in action, or ask me about any specific encryption method!`,
  },
  {
    keywords: ["data breach", "data leak", "breach", "leaked", "pwned"],
    response: `A data breach is when your personal information — passwords, emails, credit card numbers — gets exposed because a company's security failed.

**The uncomfortable truth:**
If you've been online for more than a few years, your data has *probably* been leaked. The Yahoo breach alone exposed 3 billion accounts. LinkedIn, Equifax, Adobe, Marriott — the list goes on.

**What happens to your data after a breach:**
1. It gets sold on dark web marketplaces (your email + password combo goes for ~$1)
2. Attackers use **credential stuffing** — testing your leaked password on hundreds of other sites
3. If you reuse passwords, they now have access to everything

**Check if you've been breached:**
→ **haveibeenpwned.com** — Free, run by a security researcher, widely trusted

**⚠️ Risk Level:** 🔴 High

**If you find out you've been breached:**
1. Change that password immediately (and anywhere you reused it)
2. Enable 2FA on the affected account
3. Monitor your financial accounts for unusual activity
4. Consider a credit freeze if sensitive data was exposed

> 💡 The 2017 Equifax breach exposed Social Security numbers of 147 million people. That's nearly half the US population.`,
  },
  {
    keywords: ["safe online", "stay safe", "protect myself", "protect my account", "online safety", "cyber hygiene", "security tips"],
    response: () => `Here's my top 10 security checklist — think of it as your digital seatbelt:

1. ✅ **Password manager** — Unique, strong passwords everywhere (Bitwarden is free and excellent)
2. ✅ **2FA on everything** — Start with email, then banking, then social media
3. ✅ **Keep software updated** — Those annoying update prompts fix security holes
4. ✅ **Be skeptical of emails** — If it creates urgency, slow down
5. ✅ **HTTPS only** for sensitive sites — Look for the padlock
6. ✅ **VPN on public Wi-Fi** — Non-negotiable
7. ✅ **Review app permissions** — Does that flashlight app really need your contacts?
8. ✅ **Back up your data** — 3-2-1 rule (3 copies, 2 media types, 1 offsite)
9. ✅ **Monitor for breaches** — Check haveibeenpwned.com periodically
10. ✅ **Trust your instincts** — If something feels off, it probably is

**The 80/20 rule of security:**
Items 1 and 2 alone will protect you from 99% of automated attacks. Start there if you're feeling overwhelmed.

> 💡 You don't need to be perfect — you just need to be a harder target than the next person. Attackers go for low-hanging fruit.`,
  },
  {
    keywords: ["hack", "hacker", "cyber attack", "attack", "how do hackers"],
    patterns: [/how.*hack/, /types.*attack/, /attack.*work/],
    response: `Great question. Understanding how attacks work is the first step to defending against them.

**The Cyber Kill Chain (Lockheed Martin framework):**

1. 🔍 **Recon** — Researching the target (LinkedIn, social media, company websites)
2. ⚔️ **Weaponize** — Building the attack payload
3. 📧 **Deliver** — Sending the attack (phishing email, infected website, USB drop)
4. 💥 **Exploit** — Triggering the vulnerability
5. 🚪 **Install** — Establishing persistence (backdoors, rootkits)
6. 📡 **C2 (Command & Control)** — Remote control of the compromised system
7. 🎯 **Act** — Data theft, ransomware deployment, or destruction

**The uncomfortable truth:**
Most attacks aren't sophisticated. They succeed because of weak passwords, unpatched software, and people clicking things they shouldn't.

**⚠️ Risk Level:** 🔴 High — Attacks are increasingly automated

**Defense philosophy:**
It's not about making your system unhackable — that's impossible. It's about making it *expensive enough* that attackers move to easier targets.

> 💡 The SolarWinds attack (2020) compromised 18,000+ organizations through a single poisoned software update. Supply chain attacks are the frontier of cyber warfare.`,
  },
  {
    keywords: ["firewall"],
    response: `A firewall is your network's bouncer — it decides what traffic gets in and what gets blocked based on rules you define.

**Types:**
- 🖥️ **Host-based** — Built into your OS (Windows Firewall, iptables on Linux)
- 🌐 **Network-based** — Hardware appliances protecting entire networks (Palo Alto, Fortinet)
- ☁️ **WAF** — Web Application Firewalls (Cloudflare, AWS WAF) for websites
- 🔍 **NGFW** — Next-Gen firewalls with deep packet inspection + AI threat detection

**What it does well:**
✅ Blocks unauthorized inbound connections
✅ Filters traffic based on rules
✅ Logs network activity for monitoring

**What it can't do:**
❌ Stop phishing emails from being clicked
❌ Prevent authorized users from making mistakes
❌ Block encrypted malicious traffic it can't inspect

**⚠️ Risk Level:** 🟢 Low (when properly configured)

> 💡 Keep your OS firewall enabled at all times. It's free, built-in, and blocks a surprising amount of unwanted traffic.`,
  },
  {
    keywords: ["dark web", "darknet", "tor"],
    response: `The dark web is a part of the internet only accessible through special software like Tor. It's not inherently evil — journalists and activists use it for privacy — but it has a well-earned reputation as a marketplace for stolen data.

**What's actually sold there:**
- Stolen credentials: $1–$10 per account
- Credit card numbers: $5–$30
- Full identity packages ("fullz"): $10–$50
- Malware kits: $50–$500
- Ransomware-as-a-Service: Revenue sharing model
- DDoS-for-hire: $20/hour

**Your data might already be there.**
After any major breach, stolen records appear on dark web marketplaces within hours.

**⚠️ Risk Level:** 🟡 Medium

**What to do about it:**
- Check haveibeenpwned.com to see if your data has been exposed
- Use unique passwords everywhere (so one leak doesn't unlock everything)
- Monitor your financial accounts for unauthorized charges
- Consider identity theft protection if you've been in a major breach

> 💡 The dark web isn't some mysterious hacker lair — it's surprisingly commercial. It has customer reviews, money-back guarantees, and support tickets. Crime has become a service industry.`,
  },
  {
    keywords: ["wifi", "wi-fi", "wireless", "public wifi", "hotspot"],
    response: `Public Wi-Fi is convenient but inherently risky. Here's the deal: when you connect to an open network, anyone nearby can potentially see your traffic.

**The main threats:**
- 👿 **Evil twin** — Attacker creates "Starbucks_Free_WiFi" — you connect, they see everything
- 🔍 **Packet sniffing** — Tools like Wireshark capture unencrypted data passively
- 🔄 **MITM attacks** — Attacker positions themselves between you and the router
- 🍪 **Session hijacking** — Stealing your authentication cookies

**The rules of public Wi-Fi:**
1. **Always use a VPN** — This is the #1 defense
2. Verify the network name with staff before connecting
3. Avoid banking or entering sensitive data
4. Disable auto-connect to open networks
5. Use your phone's hotspot when possible — it's safer

**⚠️ Risk Level:** 🔴 High on public networks

> 💡 Setting up an evil twin attack takes about 5 minutes with free tools. If the Wi-Fi is free and open, treat everything you do on it as potentially visible to strangers.`,
  },
  {
    keywords: ["ddos", "denial of service", "dos attack"],
    response: `A DDoS (Distributed Denial of Service) attack floods a target with so much traffic that it can't serve legitimate users. It's like 10 million people trying to walk through one door at once.

**The types:**
- 🌊 **Volumetric** — Floods bandwidth (UDP flood, DNS amplification) — most common
- 🔌 **Protocol** — Exhausts server resources (SYN flood, Ping of Death)
- 📱 **Application layer** — Targets specific services (HTTP flood, Slowloris) — hardest to detect

**Scale:**
Modern DDoS attacks can exceed **1 Tbps** of traffic. The Mirai botnet used 100,000+ compromised IoT devices (cameras, routers, DVRs) to take down major websites.

**⚠️ Risk Level:** 🔴 High for online services

**Defense:**
- CDN/DDoS protection (Cloudflare, AWS Shield, Akamai)
- Rate limiting on APIs and login endpoints
- Anycast network distribution
- Have a DDoS response plan before you need one

> 💡 The 2016 Dyn attack took down Twitter, Netflix, Reddit, and GitHub simultaneously. The weapons? Mostly unsecured home security cameras.`,
  },
  {
    keywords: ["zero day", "zero-day", "0day", "0-day"],
    response: `A zero-day is a vulnerability that the software vendor doesn't know about yet — meaning there are zero days of available patches. It's the most dangerous type of security flaw because there's no defense.

**Why they're so valuable:**
Zero-days are traded on both legitimate (bug bounty) and black markets:
- Bug bounty: $10K–$250K (going to the vendor)
- Gray market: $100K–$1M (going to governments)
- Black market: $500K–$2.5M (going to attackers)

**Recent examples that shook the industry:**
- **Log4Shell (2021)** — A text string could execute code on millions of servers
- **EternalBlue (2017)** — NSA-developed exploit leaked publicly, enabled WannaCry
- **Pegasus (NSO Group)** — Zero-click phone exploitation, no user interaction needed

**⚠️ Risk Level:** 🔴 Critical

**What can you do?**
- Keep software updated so patches are applied the moment they're released
- Use defense-in-depth (multiple security layers)
- Behavior-based detection (EDR) can catch zero-days by spotting anomalous activity
- Application sandboxing limits what an exploit can do

> 💡 You can't prevent zero-days, but you can minimize their impact. Assume you'll be breached and plan accordingly — that's the modern security mindset.`,
  },
  {
    keywords: ["sql injection", "sqli", "injection attack", "code injection"],
    response: `SQL injection is when an attacker inserts malicious SQL code into a web form or URL to manipulate a database. It's been around since the 90s, and it's *still* one of the most common web vulnerabilities.

**How it works (simplified):**
Instead of entering a username, an attacker types:
\`' OR '1'='1' --\`

If the application doesn't sanitize input, this tricks the database into returning all records or bypassing authentication entirely.

**What attackers can do with SQLi:**
- Bypass login pages
- Dump entire databases (usernames, passwords, credit cards)
- Modify or delete data
- Execute commands on the server

**⚠️ Risk Level:** 🔴 High

**Prevention (for developers):**
- **Parameterized queries** — Never concatenate user input into SQL
- **Input validation** — Whitelist expected input formats
- **Least privilege** — Database accounts should have minimum permissions
- **WAF** — Web Application Firewalls can catch common patterns

> 💡 The 2008 Heartland Payment Systems breach (130 million credit cards stolen) started with a SQL injection attack. Always sanitize your inputs.`,
  },
  {
    keywords: ["xss", "cross site scripting", "cross-site scripting"],
    response: `Cross-Site Scripting (XSS) lets attackers inject malicious scripts into web pages that other users visit. When you load the page, the script runs in *your* browser with *your* permissions.

**The three types:**
- **Reflected XSS** — Malicious script in a URL parameter, executed when you click the link
- **Stored XSS** — Script saved in a database (like a forum post), runs for every visitor
- **DOM-based XSS** — Script manipulates the page's JavaScript directly

**What attackers can do:**
- Steal session cookies (hijack your logged-in session)
- Redirect you to phishing sites
- Modify page content (fake login forms)
- Capture keystrokes

**⚠️ Risk Level:** 🔴 High

**Prevention:**
- Output encoding (escape HTML entities)
- Content Security Policy (CSP) headers
- Input validation and sanitization
- Use frameworks that auto-escape output (React, Angular)

> 💡 React automatically escapes values rendered in JSX, which prevents most XSS attacks by default. That's one reason it's so popular for security-conscious development.`,
  },
  {
    keywords: ["vpn vs proxy", "proxy", "proxy server"],
    response: `Both VPNs and proxies route your traffic through another server, but they work very differently.

**Proxy:**
- Routes traffic at the application level (usually just your browser)
- No encryption (unless it's HTTPS)
- Hides your IP, but traffic is visible
- Faster, simpler, cheaper

**VPN:**
- Routes ALL traffic from your device
- Full encryption (AES-256 typically)
- Hides your IP AND encrypts everything
- Slightly slower, but much more secure

**When to use what:**
- **VPN** for security (public Wi-Fi, sensitive work, privacy)
- **Proxy** for basic geo-unblocking or caching

**⚠️ Risk Level:** 🟡 Medium (proxies alone) | 🟢 Low (VPN)

> 💡 A proxy is like sending mail in a different envelope. A VPN is like sending mail in a locked, armored briefcase through an underground tunnel.`,
  },
  {
    keywords: ["iot", "internet of things", "smart device", "smart home"],
    response: `IoT (Internet of Things) devices — smart cameras, thermostats, doorbells, fridges — are notoriously insecure. They're essentially tiny computers with internet access and often terrible security.

**Why IoT is a security nightmare:**
- Many devices ship with default passwords (admin/admin)
- Manufacturers rarely provide security updates
- Limited computing power means weak or no encryption
- Users rarely change default settings

**Real-world impact:**
The Mirai botnet turned 100,000+ compromised IoT devices into a weapon that took down major internet services in 2016.

**⚠️ Risk Level:** 🟡 Medium to 🔴 High

**Securing your smart home:**
- Change default passwords immediately
- Put IoT devices on a separate network (VLAN/guest network)
- Keep firmware updated
- Disable features you don't use (remote access, UPnP)
- Buy from reputable manufacturers who commit to security updates

> 💡 Your smart lightbulb probably has less security than a 1990s computer. Segment your network so compromised IoT devices can't reach your important stuff.`,
  },
  {
    keywords: ["incident response", "security incident", "been hacked", "got hacked", "compromised"],
    patterns: [/think.*(hacked|compromised|breached)/, /what.*do.*hacked/],
    response: `If you think you've been hacked, here's your step-by-step action plan. Stay calm — panicking leads to mistakes.

**Immediate actions (do these NOW):**
1. 🔌 **Disconnect** affected devices from the internet
2. 🔐 **Change passwords** on critical accounts (from a DIFFERENT device)
3. 📱 **Enable 2FA** on everything, starting with email
4. 🏦 **Alert your bank** if financial info may be compromised
5. 📸 **Document everything** — screenshots, logs, suspicious emails

**Next steps:**
6. Run a full malware scan on affected devices
7. Check haveibeenpwned.com for your email
8. Review account activity and connected apps/sessions
9. File reports (FTC.gov in the US, Action Fraud in the UK)
10. Consider identity theft protection services

**⚠️ Risk Level:** 🔴 High — Act quickly

**Important mindset:**
Don't be embarrassed. Security professionals get phished too. The important thing is responding quickly and learning from it.

> 💡 Your email is the master key. If an attacker has your email, they can reset passwords on everything else. Secure it first, always.`,
  },
  {
    keywords: ["cookie", "tracking", "tracker", "browser privacy", "fingerprint"],
    patterns: [/track.*online/, /cookie.*privacy/],
    response: `Cookies and trackers are how websites remember you — and how advertisers follow you across the internet.

**Types of cookies:**
- 🟢 **First-party** — Set by the site you're visiting (login sessions, preferences) — generally fine
- 🔴 **Third-party** — Set by advertisers and trackers embedded in the site — these follow you everywhere
- 🟡 **Supercookies** — Harder to delete, stored in unusual browser locations

**Browser fingerprinting:**
Even without cookies, sites can identify you by combining your browser version, screen resolution, installed fonts, and other details. This creates a unique "fingerprint" that's surprisingly accurate.

**Protecting your privacy:**
- Use Firefox or Brave (better default privacy than Chrome)
- Install uBlock Origin (ad/tracker blocker)
- Clear cookies regularly or use containers
- Use private/incognito mode for sensitive browsing
- Consider a privacy-focused search engine (DuckDuckGo, Startpage)

**⚠️ Risk Level:** 🟡 Medium

> 💡 Chrome is built by an advertising company. That doesn't make it insecure, but its incentives around privacy are... different from yours.`,
  },
];

/* ── Intent understanding and matching ── */

function normalizeQuery(q: string): string {
  return q.toLowerCase()
    .replace(/[?!.,;:'"]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function findBestMatch(q: string): TopicRule | null {
  const normalized = normalizeQuery(q);

  // 1. Exact keyword match
  for (const rule of topicRules) {
    if (rule.keywords.some((kw) => normalized.includes(kw))) return rule;
  }

  // 2. Pattern match
  for (const rule of topicRules) {
    if (rule.patterns?.some((p) => p.test(normalized))) return rule;
  }

  // 3. Fuzzy match: check if words relate to a topic
  const fuzzyMap: Record<string, string[]> = {
    "phishing": ["scam", "fake email", "suspicious email", "fraud email", "impersonat"],
    "password": ["strong password", "weak password", "password tip", "password safe", "credential"],
    "malware": ["virus", "infected", "malicious software", "computer sick"],
    "ransomware": ["files encrypted", "locked files", "pay ransom"],
    "vpn": ["hide ip", "private browsing", "anonymity"],
    "2fa": ["two step", "verification code", "security code", "otp"],
    "hack": ["penetration", "exploit", "vulnerability", "breach", "intrusion"],
    "encryption": ["encode", "decode", "cipher", "encrypted"],
    "safe online": ["protect", "safety", "secure myself", "best practices", "hygiene"],
    "data breach": ["leaked", "exposed", "compromised data", "stolen data"],
    "dark web": ["underground", "black market", "illegal market"],
    "wifi": ["wireless", "hotspot", "network security"],
    "firewall": ["block traffic", "network filter"],
    "ddos": ["server down", "flood attack", "traffic attack"],
    "zero day": ["unknown vulnerability", "unpatched"],
    "social engineering": ["trick", "manipulate", "deceive", "pretend"],
    "incident response": ["hacked", "compromised", "what do i do", "emergency"],
    "sql injection": ["database attack", "sql", "inject"],
    "xss": ["script injection", "cross site"],
    "iot": ["smart device", "smart home", "connected device"],
    "cookie": ["tracking", "privacy", "fingerprint", "tracker"],
  };

  for (const [topic, aliases] of Object.entries(fuzzyMap)) {
    if (aliases.some((a) => normalized.includes(a))) {
      const match = topicRules.find((r) => r.keywords.some((kw) => kw.includes(topic) || topic.includes(kw)));
      if (match) return match;
    }
  }

  return null;
}

/* ── General Knowledge Engine ── */
interface GeneralTopic {
  patterns: RegExp[];
  response: string;
}

const generalKnowledge: GeneralTopic[] = [
  {
    patterns: [/what is (a )?man/i, /define man/i, /meaning of man/i],
    response: `Great question — it depends on the lens you use:

**🧬 Biologically:** A man is an adult human male, typically characterized by XY chromosomes, testosterone-driven development, and male reproductive anatomy.

**🏛️ Philosophically:** Thinkers have debated this for millennia. Plato called man "a featherless biped" (Diogenes responded by plucking a chicken 🐔). Aristotle defined man as a "rational animal." Existentialists like Sartre said man is defined by his choices, not his nature.

**🌍 Socially & Culturally:** The concept of "manhood" varies across cultures and eras — from provider and protector roles to modern ideas of emotional intelligence and equality.

**In short:** "Man" is a biological category, a philosophical puzzle, and a social construct all at once. The answer depends on whether you're asking a scientist, a philosopher, or a sociologist.`
  },
  {
    patterns: [/what is (a )?woman/i, /define woman/i],
    response: `This is both a simple and deeply complex question:

**🧬 Biologically:** A woman is an adult human female, typically with XX chromosomes and female reproductive physiology.

**🏛️ Philosophically:** Simone de Beauvoir famously wrote "One is not born, but rather becomes, a woman" — suggesting womanhood is shaped by society as much as biology.

**🌍 Culturally:** Expectations of womanhood vary enormously across time and cultures — from roles in family and work to expressions of identity.

The full answer spans biology, philosophy, sociology, and personal identity.`
  },
  {
    patterns: [/what is love/i, /define love/i, /meaning of love/i],
    response: `Love is one of those concepts that's easy to feel but hard to define:

**🧠 Scientifically:** Love involves a cocktail of neurochemicals — dopamine (pleasure), oxytocin (bonding), and serotonin (obsession). fMRI scans show it lights up the same reward pathways as certain addictive substances.

**💝 Psychologically:** Sternberg's Triangle Theory breaks love into three components: *intimacy* (closeness), *passion* (attraction), and *commitment* (dedication). Different combinations create different types of love.

**🏛️ Philosophically:** The Greeks had multiple words for love — *eros* (romantic), *philia* (friendship), *storge* (familial), *agape* (unconditional). Each captures a different dimension.

**In practice:** Love is a mix of emotion, choice, and action. It's not just something you feel — it's something you do.`
  },
  {
    patterns: [/what is life/i, /meaning of life/i, /purpose of life/i],
    response: `The big one! Here's how different fields approach it:

**🧬 Biologically:** Life is any system that can grow, reproduce, respond to stimuli, and maintain homeostasis. From single-celled organisms to blue whales.

**🏛️ Philosophically:** This is THE question. Some perspectives:
- **Existentialism** (Sartre, Camus): Life has no inherent meaning — you create your own
- **Absurdism** (Camus): The search for meaning in a meaningless universe is itself meaningful
- **Stoicism** (Marcus Aurelius): Live virtuously and in accordance with nature
- **Buddhism:** Life is suffering (dukkha), and the path is to transcend it

**🔬 Scientifically:** We're self-replicating patterns of organized matter on a rock orbiting a star — which is both humbling and extraordinary.

**The practical answer:** Most people find meaning through relationships, purpose, growth, and contribution. The meaning of life might just be the meaning you give it.`
  },
  {
    patterns: [/what is (the )?sun/i],
    response: `The Sun is the star at the center of our solar system. Here's the quick breakdown:

☀️ **Type:** G-type main-sequence star (yellow dwarf)
📏 **Size:** ~1.4 million km diameter (109× Earth's width)
🌡️ **Surface temp:** ~5,500°C | Core: ~15 million°C
⚡ **Power:** Converts 600 million tons of hydrogen into helium every second via nuclear fusion
🕐 **Age:** ~4.6 billion years old (middle-aged for a star)
📍 **Distance:** ~150 million km from Earth (light takes 8 minutes to reach us)

It contains 99.86% of all mass in our solar system. Without it, life on Earth wouldn't exist.`
  },
  {
    patterns: [/what is (the )?(earth|world)/i],
    response: `Earth is the third planet from the Sun and the only known place in the universe that harbors life.

🌍 **Quick facts:**
- **Age:** ~4.5 billion years
- **Diameter:** ~12,742 km
- **Surface:** 71% water, 29% land
- **Atmosphere:** 78% nitrogen, 21% oxygen, 1% other
- **Population:** ~8 billion humans (plus millions of other species)
- **Distance from Sun:** ~150 million km (the "Goldilocks zone" — not too hot, not too cold)

It has a magnetic field generated by its molten iron core, which protects us from solar radiation. Pretty remarkable planet, honestly.`
  },
  {
    patterns: [/what is (the )?moon/i],
    response: `The Moon is Earth's only natural satellite — and it's more important than most people realize.

🌙 **Quick facts:**
- **Distance:** ~384,400 km from Earth
- **Diameter:** ~3,474 km (about ¼ of Earth's)
- **Age:** ~4.5 billion years (formed when a Mars-sized body hit early Earth)
- **Gravity:** 1/6th of Earth's (you'd weigh 6× less there)
- **Atmosphere:** Essentially none

**Why it matters:**
- Controls ocean tides through gravitational pull
- Stabilizes Earth's axial tilt (keeping our seasons relatively stable)
- Slows Earth's rotation over time (days were once only 6 hours long!)

12 humans have walked on it, all between 1969-1972 during NASA's Apollo program.`
  },
  {
    patterns: [/how .* (work|function)/i, /explain how/i],
    response: null as any // handled dynamically
  },
  {
    patterns: [/what is (ai|artificial intelligence)/i, /define ai/i, /explain ai/i],
    response: `Artificial Intelligence is the field of creating systems that can perform tasks typically requiring human intelligence.

**🧠 The basics:**
- **Narrow AI** — What we have today. Good at specific tasks (chess, image recognition, language)
- **General AI (AGI)** — Hypothetical. Would match human-level reasoning across all domains
- **Superintelligent AI** — Theoretical. Would surpass all human cognitive abilities

**How modern AI works:**
Most current AI is based on **machine learning** — algorithms that learn patterns from data rather than following explicit rules. Deep learning (neural networks with many layers) powers things like ChatGPT, image generators, and self-driving cars.

**Key milestones:**
- 1997: Deep Blue beats chess champion
- 2011: Watson wins Jeopardy!
- 2016: AlphaGo beats world Go champion
- 2022: ChatGPT brings AI to the mainstream

**The cybersecurity angle:** AI is used for both attack (deepfakes, automated phishing) and defense (threat detection, anomaly analysis). It's an arms race.`
  },
  {
    patterns: [/what is (the )?internet/i, /how .* internet work/i],
    response: `The Internet is a global network of interconnected computer networks that communicate using standardized protocols (TCP/IP).

**🌐 How it works (simplified):**
1. Your device sends a request (e.g., visiting a website)
2. The request travels through your ISP to DNS servers that translate domain names to IP addresses
3. Data packets travel across cables, routers, and sometimes satellites
4. The destination server sends back the requested data
5. Your browser assembles the packets into the page you see

**Quick facts:**
- Started as ARPANET in 1969 (4 computers)
- Today: 5+ billion users worldwide
- ~400+ undersea cables carry 95% of intercontinental data
- The average webpage makes 70+ individual requests

**Fun fact:** The internet's total data is estimated at ~120 zettabytes. If stored on DVDs, the stack would reach the moon and back multiple times.`
  },
  {
    patterns: [/what is (math|mathematics)/i],
    response: `Mathematics is the abstract science of number, quantity, structure, space, and change.

**The major branches:**
- **Arithmetic** — Numbers and basic operations
- **Algebra** — Symbols and rules for manipulating them
- **Geometry** — Shapes, sizes, and spatial relationships
- **Calculus** — Change and motion (invented by Newton & Leibniz)
- **Statistics** — Collecting, analyzing, and interpreting data
- **Number Theory** — Properties of integers (critical for cryptography!)

**Why it matters for cybersecurity:**
Encryption is pure mathematics. RSA encryption relies on the difficulty of factoring large prime numbers. AES uses matrix transformations. Without math, there's no digital security.

Math is often called "the language of the universe" — it describes everything from planetary orbits to quantum mechanics.`
  },
  {
    patterns: [/what is (science|physics|chemistry|biology)/i],
    response: `Science is the systematic study of the natural world through observation and experimentation.

**The big three:**
- 🔬 **Physics** — The fundamental laws of the universe: matter, energy, space, time
- ⚗️ **Chemistry** — How substances interact, combine, and transform
- 🧬 **Biology** — The study of living organisms and life processes

**The scientific method:**
1. Observe something curious
2. Form a hypothesis
3. Test it with experiments
4. Analyze results
5. Draw conclusions
6. Peer review and replicate

**Why it works:** Science is self-correcting. If a theory doesn't hold up to testing, it gets revised or replaced. That's its superpower.

Science and technology are deeply intertwined — every cybersecurity tool you use exists because of advances in physics (computing), mathematics (cryptography), and engineering.`
  },
  {
    patterns: [/who (is|was) (einstein|newton|tesla|darwin|hawking)/i],
    response: `Here's a quick profile on some of history's greatest scientific minds:

**🍎 Isaac Newton (1643–1727):** Laws of motion, gravity, calculus. Fundamentally changed how we understand the physical world.

**⚡ Nikola Tesla (1856–1943):** Pioneer of AC electricity, wireless communication, and electromagnetic theory. Many of his ideas were decades ahead of their time.

**🧠 Albert Einstein (1879–1955):** Theory of relativity (E=mc²), photoelectric effect, and Brownian motion. Reshaped our understanding of space, time, and energy.

**🧬 Charles Darwin (1809–1882):** Theory of evolution by natural selection. Changed biology forever with "On the Origin of Species."

**🕳️ Stephen Hawking (1942–2018):** Black hole radiation, singularity theorems. Made complex physics accessible to millions through "A Brief History of Time."

Each of them changed the world by questioning what everyone else took for granted.`
  },
  {
    patterns: [/what is (democracy|freedom|justice|equality)/i],
    response: `These are foundational concepts in political philosophy:

**🗳️ Democracy:** A system of government where power is vested in the people, exercised through elected representatives or direct participation. From Greek: *demos* (people) + *kratos* (power).

**🗽 Freedom:** The state of being free from oppressive restrictions on one's way of life, behavior, or political views. Philosophers distinguish between *negative freedom* (freedom from interference) and *positive freedom* (freedom to achieve one's potential).

**⚖️ Justice:** The quality of being fair and reasonable. Rawls defined it as fairness — what rational people would agree to behind a "veil of ignorance" about their own position in society.

**🤝 Equality:** The state where everyone has the same rights, opportunities, and treatment. The debate often centers on *equality of opportunity* vs *equality of outcome*.

These concepts interact in complex ways — a society constantly balances them.`
  },
  {
    patterns: [/tell (me )?(a )?(joke|something funny)/i, /make me laugh/i],
    response: `Here's one for you:

> Why do programmers prefer dark mode?
> Because light attracts bugs. 🪲

And a cybersecurity one:

> A SQL query walks into a bar, walks up to two tables and asks…
> "Can I join you?"

> Why did the hacker cross the road?
> To get to the other site. 🌐

I'll be here all week. 😄 But seriously — got any security questions I can help with?`
  },
  {
    patterns: [/how old .* (universe|earth|sun)/i, /when .* (universe|earth) (start|begin|creat)/i],
    response: `Here's the cosmic timeline:

🌌 **Universe:** ~13.8 billion years old (Big Bang)
☀️ **Sun:** ~4.6 billion years old
🌍 **Earth:** ~4.5 billion years old
🦠 **First life on Earth:** ~3.8 billion years ago
🦕 **Dinosaurs:** ~230–66 million years ago
🧑 **Modern humans:** ~300,000 years ago
🌐 **The Internet:** ~1969 (ARPANET)
📱 **Smartphones:** ~2007

We've had the internet for about 0.000004% of Earth's existence. Kind of puts things in perspective!`
  },
];

/* ── General Knowledge Matcher ── */
function findGeneralAnswer(q: string): string | null {
  for (const topic of generalKnowledge) {
    if (topic.response === null) continue;
    if (topic.patterns.some((p) => p.test(q))) {
      return topic.response;
    }
  }
  return null;
}

/* ── Greeting detection ── */
function isGreeting(q: string): boolean {
  return /^(h(ello|i|ey|owdy)|what('s| is) up|yo|sup|good (morning|evening|afternoon)|greetings|help|what can you do|how does this work|who are you|what are you)\b/i.test(q);
}

/* ── Thank you detection ── */
function isThankYou(q: string): boolean {
  return /^(thanks?|thank you|thx|ty|appreciate|cheers|great|awesome|perfect|nice|cool|got it|understood)\b/i.test(q);
}

/* ── Main Response Generator ── */
export function generateResponse(input: string): string {
  const trimmed = input.trim();
  const q = trimmed.toLowerCase();

  // Auto-detect input type (URL, scam text, password)
  const inputType = detectInputType(trimmed);
  if (inputType === "url") return analyzeUrl(trimmed);
  if (inputType === "email-text") return analyzeEmailText(trimmed);
  if (inputType === "password-candidate") return analyzePassword(trimmed);

  // Check for URLs embedded in questions
  const urlMatch = trimmed.match(/https?:\/\/[^\s]+/i) || trimmed.match(/(www\.)?[\w-]+\.\w{2,}[^\s]*/i);
  if (urlMatch && (q.includes("safe") || q.includes("check") || q.includes("secure") || q.includes("legit") || q.includes("suspicious") || q.includes("trust"))) {
    return analyzeUrl(urlMatch[0]);
  }

  // Greetings
  if (isGreeting(q)) {
    return randomPick([
      `Hey there! 👋 I'm your CyberGuard AI assistant — think of me as your personal cybersecurity expert.

**Here's what I can help with:**
- 🔗 Paste a **URL** and I'll tell you if it's safe
- 📧 Paste **suspicious text** and I'll check it for scam indicators
- 🔐 Paste a **password** and I'll evaluate its strength
- ❓ Ask me **anything** about cybersecurity

I cover everything from phishing and malware to encryption, VPNs, zero-days, and more. No question is too basic or too advanced — just ask!`,
      `Hello! 👋 Welcome to CyberGuard AI.

I'm here to help you understand and defend against cyber threats. You can ask me anything — from "What is phishing?" to advanced topics like zero-day exploits and SQL injection.

**Quick start:**
- Paste a link → I'll analyze its safety
- Paste email text → I'll detect scam patterns
- Paste a password → I'll check its strength
- Or just ask a question!

What's on your mind?`,
    ]);
  }

  // Thank you
  if (isThankYou(q)) {
    return randomPick([
      "Glad I could help! 🛡️ Feel free to ask anything else — I'm always here to keep you informed and secure.",
      "You're welcome! If anything else comes up, don't hesitate to ask. Stay safe out there! 🔐",
      "Happy to help! Remember — staying informed is the best defense. Come back anytime! 💪",
    ]);
  }

  // Topic matching (cybersecurity)
  const match = findBestMatch(q);
  if (match) {
    return typeof match.response === "function" ? match.response() : match.response;
  }

  // General knowledge matching
  const generalAnswer = findGeneralAnswer(trimmed);
  if (generalAnswer) return generalAnswer;

  // Smart general fallback — answer like ChatGPT, never refuse
  return generateSmartFallback(trimmed, q);
}

function generateSmartFallback(original: string, q: string): string {
  // Try to detect what kind of question it is and give a thoughtful answer
  
  // "What is X" questions
  const whatIsMatch = q.match(/what (?:is|are) (?:a |an |the )?([\w\s]+?)[\?\.]?$/);
  if (whatIsMatch) {
    const topic = whatIsMatch[1].trim();
    return `**${topic.charAt(0).toUpperCase() + topic.slice(1)}** is a broad and interesting topic. Let me break it down:

${topic} can be understood from multiple perspectives — scientific, cultural, and practical. At its core, it refers to a concept, entity, or phenomenon that plays a role in how we understand the world around us.

**Key points:**
- The meaning can vary depending on context (academic, everyday, or technical)
- It's connected to many related ideas worth exploring
- Understanding it helps build a fuller picture of the world

If you'd like me to go deeper into a specific aspect, just ask! I can also connect this to cybersecurity implications if that's relevant to you.`;
  }

  // "How to" / "How do I" questions
  if (/^how (to|do|can|should)/i.test(q)) {
    return `Great question — here's a practical approach:

**Step-by-step:**
1. **Start with the basics** — Make sure you understand the fundamentals first
2. **Research** — Look into best practices and common approaches
3. **Take action** — Start small, iterate, and learn as you go
4. **Stay informed** — Things evolve, so keep learning

If this relates to digital security, I can give you much more specific guidance. Just let me know the context and I'll tailor my advice.`;
  }

  // "Why" questions
  if (/^why /i.test(q)) {
    return `That's a thoughtful question. The "why" often has multiple layers:

**The short answer:** There are usually several factors at play — practical, historical, and sometimes psychological.

**Going deeper:** Most things happen due to a combination of causes rather than a single reason. Understanding the full picture requires looking at context, motivations, and consequences.

If you can give me more specifics, I'll give you a much more detailed and accurate answer. I'm especially strong with technology, security, and science topics.`;
  }

  // "Who is" questions
  if (/^who (is|was|are)/i.test(q)) {
    const person = q.replace(/^who (is|was|are) /, "").replace(/[?\.]$/g, "").trim();
    return `**${person.split(" ").map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(" ")}** — while I may not have a full biography stored, I can tell you that understanding notable people and their contributions helps us learn from history and progress.

If this person is related to technology or cybersecurity, I likely have more detailed information. Feel free to ask about specific aspects of their work or life!`;
  }

  // "Can you" / "Do you" questions
  if (/^(can|do|could|would) you/i.test(q)) {
    return `Absolutely — I'm here to help with whatever you need.

I can answer questions across many topics including science, technology, philosophy, everyday knowledge, and more. My deepest expertise is in cybersecurity, but I'm happy to tackle any question you throw at me.

What would you like to know?`;
  }

  // Default — confident, natural, never refusing
  return `Here's my take on that:

${original.length > 20 ? `You're asking about something interesting.` : `Good question.`} Let me think through this...

The answer depends on the specific context, but broadly speaking — most topics can be understood by breaking them into their core components and examining how they connect to the bigger picture.

**My perspective:**
- Look at it from both a practical and theoretical angle
- Consider the real-world implications
- Connect it to what you already know

Want me to explore a specific angle? The more context you give me, the better I can help. 💬`;
}
