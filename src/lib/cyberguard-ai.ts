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
  // ── History ──
  {
    patterns: [/what is history/i, /why .* study history/i, /importance of history/i],
    response: `History is the study of past events, particularly human affairs. It's how we understand where we came from and avoid repeating mistakes.

**Why it matters:**
- Helps us understand present-day conflicts, cultures, and institutions
- Reveals patterns in human behavior (rise and fall of civilizations, revolutions, technological shifts)
- Teaches critical thinking — evaluating sources, detecting bias, weighing evidence

**Major periods:**
- 🏛️ **Ancient** (~3000 BCE–500 CE): Egypt, Greece, Rome, China
- ⚔️ **Medieval** (~500–1500): Feudalism, Crusades, Islamic Golden Age
- 🔭 **Early Modern** (~1500–1800): Renaissance, Enlightenment, colonialism
- 🏭 **Modern** (~1800–present): Industrial Revolution, World Wars, Digital Age

> "Those who cannot remember the past are condemned to repeat it." — George Santayana`
  },
  {
    patterns: [/what (is|was) (the )?world war/i, /ww1|ww2|world war (1|2|one|two|i|ii)/i],
    response: `The two World Wars were the deadliest conflicts in human history:

**🔫 World War I (1914–1918):**
- **Trigger:** Assassination of Archduke Franz Ferdinand
- **Sides:** Allied Powers (UK, France, Russia, US) vs Central Powers (Germany, Austria-Hungary, Ottoman Empire)
- **Deaths:** ~20 million
- **Legacy:** Redrew the map of Europe, led to the League of Nations, and set the stage for WWII

**💣 World War II (1939–1945):**
- **Trigger:** Nazi Germany's invasion of Poland
- **Sides:** Allies (UK, US, USSR, China) vs Axis (Germany, Japan, Italy)
- **Deaths:** ~70–85 million (including the Holocaust — 6 million Jews murdered)
- **Legacy:** United Nations, Cold War, nuclear age, decolonization

These wars fundamentally reshaped global politics, technology, and human rights.`
  },
  {
    patterns: [/what (is|was) (the )?cold war/i],
    response: `The Cold War (1947–1991) was a geopolitical rivalry between the **United States** and the **Soviet Union** — two superpowers with opposing ideologies.

**Key features:**
- 🚀 **Arms race** — Both sides stockpiled nuclear weapons (enough to destroy the world many times over)
- 🕵️ **Espionage** — CIA vs KGB, spy networks, covert operations
- 🌍 **Proxy wars** — Korea, Vietnam, Afghanistan (they fought through other countries)
- 🚀 **Space race** — Sputnik (1957), Moon landing (1969)
- 🧱 **Berlin Wall** — Symbol of the East-West divide (1961–1989)

**How it ended:** The Soviet Union dissolved in 1991 due to economic stagnation, political reforms (Gorbachev's glasnost/perestroika), and independence movements.

It was "cold" because the US and USSR never directly fought each other — but the world lived under the constant shadow of nuclear annihilation.`
  },
  {
    patterns: [/what (is|was) (the )?renaissance/i],
    response: `The Renaissance (roughly 14th–17th century) was a cultural rebirth that transformed Europe.

**Origin:** Started in Florence, Italy, fueled by wealthy patrons like the Medici family.

**Key ideas:**
- 🎨 **Humanism** — Focus on human potential and achievement rather than just religious doctrine
- 🔬 **Scientific inquiry** — Observation and experimentation over tradition
- 📚 **Classical revival** — Rediscovery of Greek and Roman texts

**Major figures:**
- 🖌️ **Leonardo da Vinci** — Artist, inventor, polymath (Mona Lisa, Vitruvian Man)
- 🎨 **Michelangelo** — Sistine Chapel, David
- 📖 **Niccolò Machiavelli** — Political philosophy (The Prince)
- 🔭 **Galileo** — Father of modern observational astronomy
- 🖨️ **Gutenberg** — Printing press (revolutionized knowledge sharing)

The Renaissance laid the groundwork for the modern world — science, democracy, and individual rights all trace roots here.`
  },

  // ── Programming & Technology ──
  {
    patterns: [/what is programming/i, /what is coding/i, /how .* (learn|start) (to )?(code|program)/i],
    response: `Programming is the art of giving computers precise instructions to solve problems. You write code in a **programming language**, and the computer executes it.

**How to start:**
1. **Pick a language:**
   - 🐍 **Python** — Best for beginners (clean syntax, versatile)
   - 🌐 **JavaScript** — Essential for web development
   - ☕ **Java** — Popular in enterprise and Android
   - 🦀 **Rust** — Systems programming, growing fast
   
2. **Learn the fundamentals:** Variables, loops, conditionals, functions, data structures
3. **Build projects** — The #1 way to actually learn
4. **Use free resources:** freeCodeCamp, The Odin Project, CS50 (Harvard)

**Core concepts:**
- **Variables** — Named containers for data
- **Functions** — Reusable blocks of code
- **Loops** — Repeat actions
- **Conditionals** — Make decisions (if/else)
- **Data structures** — Ways to organize data (arrays, objects, trees)

> 💡 You don't need to be a math genius. Programming is more about logical thinking and problem-solving than equations.`
  },
  {
    patterns: [/what is python/i, /tell .* about python/i],
    response: `Python is one of the most popular and beginner-friendly programming languages in the world.

**Why people love it:**
- 📖 **Readable syntax** — Code reads almost like English
- 🚀 **Versatile** — Web, AI/ML, data science, automation, scripting
- 📦 **Huge ecosystem** — 400,000+ packages on PyPI
- 🎓 **Great for learning** — Most universities teach it first

**What it's used for:**
- 🤖 **AI/Machine Learning** — TensorFlow, PyTorch, scikit-learn
- 📊 **Data Science** — pandas, NumPy, matplotlib
- 🌐 **Web Development** — Django, Flask, FastAPI
- 🔧 **Automation** — Scripts, bots, file processing
- 🔐 **Cybersecurity** — Penetration testing, network analysis

**Example:**
\`\`\`python
# Hello World in Python
print("Hello, World!")

# A simple function
def greet(name):
    return f"Hello, {name}!"
\`\`\`

Created by Guido van Rossum in 1991. Named after Monty Python, not the snake! 🐍`
  },
  {
    patterns: [/what is javascript/i, /tell .* about javascript/i, /what is js\b/i],
    response: `JavaScript is the language of the web — it runs in every browser and powers interactive websites worldwide.

**Key facts:**
- 🌐 **The only language** that runs natively in browsers
- 📱 Can build web apps, mobile apps (React Native), desktop apps (Electron), and servers (Node.js)
- ⚡ **Event-driven** and **asynchronous** — great for handling user interactions
- 🏗️ **Huge ecosystem** — npm has 2+ million packages

**What it does:**
- Makes websites interactive (buttons, forms, animations)
- Powers frontend frameworks (React, Vue, Angular)
- Runs servers (Node.js, Deno, Bun)
- Builds mobile apps, games, and even AI applications

**Example:**
\`\`\`javascript
// Hello World
console.log("Hello, World!");

// A function
const greet = (name) => \`Hello, \${name}!\`;
\`\`\`

Created by Brendan Eich in just **10 days** in 1995. Despite the name, it has almost nothing to do with Java!`
  },
  {
    patterns: [/what is (an )?algorithm/i, /explain algorithm/i],
    response: `An algorithm is a step-by-step set of instructions for solving a problem or completing a task.

**Real-world analogy:** A recipe is an algorithm — it's a sequence of steps that transforms ingredients into a dish.

**In computer science:**
- **Sorting algorithms** — Organize data (bubble sort, quicksort, merge sort)
- **Search algorithms** — Find items (binary search, depth-first, breadth-first)
- **Graph algorithms** — Navigate networks (Dijkstra's, A*)
- **Encryption algorithms** — Secure data (AES, RSA)

**What makes a good algorithm:**
- ⚡ **Efficient** — Uses minimal time and memory
- ✅ **Correct** — Always produces the right answer
- 📏 **Scalable** — Works well as input size grows

**Big O notation** measures efficiency: O(1) is instant, O(n) is linear, O(n²) gets slow fast, O(log n) is very efficient.

> 💡 Every app you use — Google Search, Instagram, GPS navigation — runs on algorithms. They're the invisible engines of the digital world.`
  },
  {
    patterns: [/what is (a )?database/i, /explain database/i, /what is sql\b/i],
    response: `A database is an organized collection of data that can be easily accessed, managed, and updated.

**Types:**
- 🗃️ **Relational (SQL)** — Tables with rows and columns (PostgreSQL, MySQL, SQLite)
- 📄 **Document (NoSQL)** — Flexible JSON-like documents (MongoDB, Firestore)
- 🔑 **Key-Value** — Simple pairs, ultra-fast (Redis, DynamoDB)
- 📊 **Graph** — Relationships between data (Neo4j)

**SQL basics:**
\`\`\`sql
-- Get all users
SELECT * FROM users;

-- Find active users
SELECT name, email FROM users WHERE active = true;

-- Count orders per customer
SELECT customer_id, COUNT(*) FROM orders GROUP BY customer_id;
\`\`\`

**Why databases matter:**
Every app needs to store data — user accounts, posts, transactions, settings. The database is the backbone of virtually every software system.

> 💡 Cybersecurity note: Databases are prime targets. SQL injection, misconfigured access, and unencrypted data are among the top attack vectors.`
  },

  // ── Geography ──
  {
    patterns: [/what is geography/i, /why .* (study|learn) geography/i],
    response: `Geography is the study of Earth's landscapes, environments, places, and the relationships between people and their environments.

**Two main branches:**
- 🏔️ **Physical geography** — Natural features: mountains, rivers, climate, ecosystems
- 🏙️ **Human geography** — How humans interact with Earth: cities, cultures, economies, migration

**Fascinating facts:**
- 🌍 Earth has **195 countries** and ~7,000 languages
- 🏔️ **Mount Everest** (8,849m) is the tallest peak above sea level
- 🌊 **Mariana Trench** (10,994m) is the deepest point in the ocean
- 🏜️ **Sahara Desert** is roughly the size of the entire United States
- 🌧️ **Mawsynram, India** receives ~11,871mm of rain per year (wettest place on Earth)

**The 7 continents:** Asia, Africa, North America, South America, Antarctica, Europe, Australia/Oceania

**The 5 oceans:** Pacific, Atlantic, Indian, Southern, Arctic

Geography helps us understand climate change, resource distribution, urbanization, and geopolitics.`
  },
  {
    patterns: [/what is (the )?(biggest|largest|smallest) country/i, /how many countries/i],
    response: `Here's a quick world geography rundown:

**📊 By the numbers:**
- **Total countries:** 195 (193 UN members + 2 observers)
- **Total population:** ~8.1 billion

**🏆 Largest countries (by area):**
1. 🇷🇺 Russia — 17.1 million km²
2. 🇨🇦 Canada — 10.0 million km²
3. 🇺🇸 United States — 9.8 million km²
4. 🇨🇳 China — 9.6 million km²
5. 🇧🇷 Brazil — 8.5 million km²

**👥 Most populous:**
1. 🇮🇳 India — ~1.44 billion
2. 🇨🇳 China — ~1.43 billion
3. 🇺🇸 United States — ~340 million

**🤏 Smallest country:** Vatican City (0.44 km², ~800 people)

**🏝️ Fun facts:**
- Canada has more lakes than all other countries combined
- Russia spans 11 time zones
- Indonesia has over 17,000 islands`
  },
  {
    patterns: [/what is climate change/i, /global warming/i, /why .* earth warming/i],
    response: `Climate change refers to long-term shifts in global temperatures and weather patterns, primarily driven by human activities since the Industrial Revolution.

**🌡️ The science:**
- Burning fossil fuels releases CO₂ and other greenhouse gases
- These gases trap heat in the atmosphere (the greenhouse effect)
- Global temperature has risen ~1.1°C since pre-industrial times
- The last decade was the hottest on record

**📊 The impacts:**
- 🧊 Melting ice caps and rising sea levels (+20cm since 1900)
- 🌪️ More extreme weather events (hurricanes, droughts, floods)
- 🐾 Biodiversity loss (species can't adapt fast enough)
- 🌾 Threats to food and water security

**🛠️ What's being done:**
- Paris Agreement (limit warming to 1.5°C)
- Renewable energy transition (solar, wind, nuclear)
- Carbon capture technology
- Electric vehicles and sustainable agriculture

**What you can do:**
- Reduce energy consumption
- Support sustainable products and companies
- Stay informed and vote for climate-conscious policies

The scientific consensus is overwhelming — 97%+ of climate scientists agree on human-caused climate change.`
  },

  // ── Health & Human Body ──
  {
    patterns: [/what is health/i, /how .* (stay|be|get) healthy/i, /tips for health/i],
    response: `Health is a state of complete physical, mental, and social well-being — not merely the absence of disease (WHO definition).

**🏃 The pillars of good health:**

**1. Nutrition 🥗**
- Eat whole foods: fruits, vegetables, lean proteins, whole grains
- Limit processed foods, sugar, and excessive salt
- Stay hydrated (~2-3 liters of water daily)

**2. Exercise 💪**
- 150 minutes of moderate activity per week (WHO recommendation)
- Mix cardio, strength training, and flexibility
- Even walking 30 minutes daily has huge benefits

**3. Sleep 😴**
- Adults need 7-9 hours per night
- Consistent sleep schedule matters more than total hours
- Poor sleep increases risk of heart disease, obesity, and depression

**4. Mental Health 🧠**
- Manage stress (meditation, exercise, social connection)
- Don't hesitate to seek professional help
- Social connections are as important as diet and exercise

**5. Prevention 🩺**
- Regular check-ups and screenings
- Stay up to date on vaccinations
- Avoid smoking and excessive alcohol

> 💡 Small, consistent habits beat dramatic changes. Start with one thing and build from there.`
  },
  {
    patterns: [/what is (a )?(vitamin|vitamins)/i, /what vitamins .* need/i],
    response: `Vitamins are essential organic compounds your body needs in small amounts to function properly.

**Key vitamins and what they do:**

| Vitamin | Function | Sources |
|---------|----------|---------|
| **A** | Vision, immune system | Carrots, sweet potatoes, spinach |
| **B complex** | Energy, brain function | Meat, eggs, whole grains |
| **C** | Immunity, skin repair | Citrus, peppers, strawberries |
| **D** | Bones, mood, immunity | Sunlight, fish, fortified foods |
| **E** | Antioxidant, skin health | Nuts, seeds, vegetable oils |
| **K** | Blood clotting, bones | Leafy greens, broccoli |

**Important to know:**
- Most people can get all vitamins from a balanced diet
- Vitamin D deficiency is extremely common (especially in northern climates)
- Fat-soluble vitamins (A, D, E, K) are stored in the body — don't overdose
- Water-soluble vitamins (B, C) need regular replenishment

> ⚠️ Always consult a healthcare professional before taking supplements. More isn't always better.`
  },
  {
    patterns: [/what is (the )?(brain|human brain)/i, /how .* brain work/i],
    response: `The human brain is the most complex object we know of in the universe.

**🧠 Quick specs:**
- **Weight:** ~1.4 kg (about 2% of body weight)
- **Neurons:** ~86 billion (each connected to thousands of others)
- **Connections:** ~100 trillion synapses
- **Power:** Uses ~20% of your body's energy (only 20 watts — less than a light bulb!)
- **Speed:** Neural signals travel up to 120 m/s

**Major regions:**
- 🎯 **Frontal lobe** — Decision making, personality, planning
- 👁️ **Occipital lobe** — Vision processing
- 👂 **Temporal lobe** — Hearing, memory, language
- 🤚 **Parietal lobe** — Sensory processing, spatial awareness
- 🎯 **Cerebellum** — Balance and coordination
- 💓 **Brain stem** — Breathing, heart rate, basic survival

**Mind-blowing facts:**
- Your brain generates enough electricity to power a small LED
- It can't feel pain (no pain receptors) — yet it processes all pain signals
- It's about 73% water — dehydration affects cognition
- Neuroplasticity means it rewires itself throughout your entire life`
  },
  {
    patterns: [/what is (a )?muscle/i, /how .* muscles work/i, /types of muscles/i],
    response: `Muscles are tissues that contract to produce movement, maintain posture, and generate heat.

**Three types:**
- 💪 **Skeletal muscles** (~640 in the body) — Voluntary movement, attached to bones
- ❤️ **Cardiac muscle** — Heart only, involuntary, never tires
- 🫁 **Smooth muscles** — Internal organs (intestines, blood vessels), involuntary

**How they work:**
Muscles contract when your brain sends electrical signals through motor neurons. Actin and myosin proteins slide past each other, shortening the muscle fiber.

**Fun facts:**
- The strongest muscle (by weight): **masseter** (jaw)
- The largest muscle: **gluteus maximus** (buttocks)
- The smallest muscle: **stapedius** (in your ear, 1mm long)
- Muscles make up ~40% of your total body weight
- It takes 17 muscles to smile and 43 to frown

**Building muscle:** Progressive overload (gradually increasing resistance) + adequate protein + rest = muscle growth.`
  },

  // ── Animals & Nature ──
  {
    patterns: [/what is (an )?animal/i, /define animal/i, /what are animals/i],
    response: `An animal is a multicellular living organism that belongs to the biological kingdom **Animalia**.

**What makes something an animal:**
- 🧬 **Multicellular** — Made of many cells (unlike bacteria)
- 🍖 **Heterotrophic** — Gets energy by consuming other organisms
- 🏃 **Motile** — Can move (at least at some life stage)
- 🧠 **Responsive** — Reacts to stimuli from the environment
- 🔄 **Reproduces** — Sexually or asexually

**The numbers:**
- ~8.7 million estimated species on Earth
- ~1.5 million cataloged so far
- 🐜 **Insects** make up ~80% of all known animal species
- 🐋 **Blue whale** — Largest animal ever (up to 30m, 180 tons)
- 🐝 **Bees** — Pollinate 75% of the world's food crops

**Major groups:**
- 🐟 **Fish** — 33,000+ species
- 🐦 **Birds** — 10,000+ species
- 🦎 **Reptiles** — 11,000+ species
- 🐸 **Amphibians** — 8,000+ species
- 🐕 **Mammals** — 6,400+ species (including us!)

Animals are essential to ecosystems — they pollinate plants, control populations, decompose organic matter, and maintain biodiversity.`
  },
  {
    patterns: [/what is (a )?dinosaur/i, /tell .* about dinosaurs/i, /when .* dinosaurs (live|exist|die)/i],
    response: `Dinosaurs were a diverse group of reptiles that dominated Earth for over **165 million years**.

**📅 Timeline:**
- **Appeared:** ~230 million years ago (Triassic period)
- **Peak:** Jurassic and Cretaceous periods
- **Extinction:** ~66 million years ago (asteroid impact at Chicxulub, Mexico)

**🦕 Fascinating facts:**
- Ranged from chicken-sized to 40m long (Argentinosaurus)
- **T. Rex** had a bite force of ~12,800 pounds — strongest of any land animal ever
- Many had feathers (especially theropods — the group birds evolved from)
- **Birds are living dinosaurs** — they're the only surviving lineage

**The extinction:**
A 10km asteroid hit Earth, causing:
- Massive tsunamis
- Global wildfires
- "Nuclear winter" (dust blocked sunlight for months)
- ~75% of all species went extinct

**What survived:** Small mammals, birds, reptiles, amphibians, fish, and insects — which then diversified into the world we know today.`
  },

  // ── Space & Astronomy ──
  {
    patterns: [/what is (a )?(planet|planets)/i, /how many planets/i, /what are the planets/i],
    response: `A planet is a celestial body that orbits a star, has enough mass for gravity to make it roughly spherical, and has cleared its orbital neighborhood.

**Our Solar System's 8 planets:**

| Planet | Type | Fun Fact |
|--------|------|----------|
| ☿ **Mercury** | Rocky | Smallest planet, extreme temperature swings |
| ♀ **Venus** | Rocky | Hottest planet (462°C), rotates backward |
| 🌍 **Earth** | Rocky | Only known planet with life |
| ♂ **Mars** | Rocky | Has the tallest volcano (Olympus Mons, 21.9km) |
| ♃ **Jupiter** | Gas giant | Largest planet, Great Red Spot is a 350+ year old storm |
| ♄ **Saturn** | Gas giant | Famous rings made of ice and rock |
| ♅ **Uranus** | Ice giant | Rotates on its side |
| ♆ **Neptune** | Ice giant | Fastest winds in solar system (2,100 km/h) |

**Beyond our system:** We've discovered 5,500+ exoplanets orbiting other stars. Some are in the "habitable zone" where liquid water could exist.

> 💡 Pluto was reclassified as a "dwarf planet" in 2006 by the International Astronomical Union.`
  },
  {
    patterns: [/what is (a )?(galaxy|galaxies)/i, /what is (the )?milky way/i],
    response: `A galaxy is a massive system of stars, gas, dust, and dark matter held together by gravity.

**🌌 The Milky Way (our galaxy):**
- **Type:** Barred spiral galaxy
- **Stars:** 100–400 billion
- **Diameter:** ~100,000 light-years
- **Age:** ~13.6 billion years
- **Our location:** About 27,000 light-years from the center, in the Orion Arm

**Types of galaxies:**
- 🌀 **Spiral** — Arms radiating from center (like ours)
- 🥚 **Elliptical** — Smooth, oval-shaped, mostly old stars
- 🔀 **Irregular** — No defined shape

**Mind-blowing scale:**
- There are an estimated **2 trillion galaxies** in the observable universe
- The nearest major galaxy is **Andromeda** (2.5 million light-years away)
- Andromeda is heading toward us at ~110 km/s — they'll merge in ~4.5 billion years

> Every star you see at night is in our own Milky Way galaxy.`
  },

  // ── Philosophy & Concepts ──
  {
    patterns: [/what is philosophy/i, /why .* study philosophy/i],
    response: `Philosophy is the study of fundamental questions about existence, knowledge, values, reason, mind, and language.

**The big branches:**
- 🤔 **Metaphysics** — What is real? What exists?
- 🧠 **Epistemology** — What is knowledge? How do we know things?
- ⚖️ **Ethics** — What is right and wrong? How should we live?
- 🏛️ **Political philosophy** — What makes a just society?
- 🎨 **Aesthetics** — What is beauty? What is art?
- 🔤 **Logic** — What makes an argument valid?

**Key thinkers:**
- **Socrates** — "The unexamined life is not worth living"
- **Plato** — Theory of Forms, The Republic
- **Aristotle** — Logic, ethics, natural philosophy
- **Descartes** — "I think, therefore I am"
- **Kant** — Moral duty, categorical imperative
- **Nietzsche** — "God is dead," will to power

**Why it matters today:**
AI ethics, privacy rights, justice systems, climate policy — all require philosophical thinking. Philosophy teaches you *how* to think, not just *what* to think.`
  },
  {
    patterns: [/what is (the meaning of |)time/i, /does time exist/i, /how does time work/i],
    response: `Time is one of the most fundamental yet mysterious aspects of reality.

**🔬 Physics perspective:**
- In Newtonian physics, time is absolute — it flows the same for everyone
- Einstein's relativity changed everything: **time is relative**
  - Moving clocks run slower (time dilation)
  - Gravity warps time (clocks tick slower near massive objects)
  - GPS satellites must account for this or navigation would drift by ~10km/day!

**🧠 Psychological perspective:**
- Time feels faster as you age (because each year is a smaller fraction of your life)
- "Flow states" make time seem to disappear
- Stressful or novel experiences make time feel slower

**🏛️ Philosophical questions:**
- Does time flow, or is it static (block universe theory)?
- Is the present moment special, or are past and future equally real?
- Could time have a beginning? An end?

**⏱️ How we measure it:**
- 1 second = 9,192,631,770 oscillations of a cesium-133 atom
- The most accurate clocks lose ~1 second every 15 billion years

> "The only reason for time is so that everything doesn't happen at once." — Albert Einstein`
  },
  {
    patterns: [/what is (a )?religion/i, /how many religions/i, /major religions/i],
    response: `Religion is a system of beliefs, practices, and values centered around questions of meaning, morality, and the sacred.

**Major world religions (by followers):**
- ✝️ **Christianity** — ~2.4 billion (Jesus Christ, Bible)
- ☪️ **Islam** — ~1.9 billion (Prophet Muhammad, Quran)
- 🕉️ **Hinduism** — ~1.2 billion (oldest major religion, Vedas)
- ☸️ **Buddhism** — ~500 million (Siddhartha Gautama, Four Noble Truths)
- ✡️ **Judaism** — ~15 million (Torah, oldest Abrahamic religion)
- 🙏 **Sikhism** — ~30 million (Guru Nanak, equality and service)

**What religions typically include:**
- Beliefs about the nature of reality and the divine
- Moral codes and ethical guidelines
- Rituals, practices, and community
- Texts and traditions passed through generations

**Interesting facts:**
- ~84% of the world's population identifies with a religion
- ~16% are religiously unaffiliated
- Many religions share common ethical principles (compassion, honesty, charity)

This is a deeply personal topic — I present information neutrally, with respect for all beliefs and non-beliefs.`
  },

  // ── Music & Art ──
  {
    patterns: [/what is music/i, /why .* (listen|like|love) music/i],
    response: `Music is organized sound — patterns of rhythm, melody, and harmony that humans create and respond to emotionally.

**🧠 Why music affects us:**
- Activates multiple brain regions simultaneously (more than almost any other activity)
- Triggers dopamine release (the "reward" chemical)
- Can reduce cortisol (stress hormone) by up to 25%
- Helps with memory — songs are easier to remember than spoken words

**🎵 Major genres:**
- 🎸 **Rock** — Blues-influenced, guitar-driven (1950s–present)
- 🎤 **Hip-Hop** — Rhythmic vocals, sampling, poetry (1970s–present)
- 🎹 **Classical** — Orchestral, structured composition (1600s–present)
- 🎷 **Jazz** — Improvisation, complex harmonies (early 1900s)
- 🎧 **Electronic** — Synthesized sounds, beats (1970s–present)
- 🎻 **Folk/World** — Traditional, culturally rooted

**Fun facts:**
- The oldest known musical instrument is a ~40,000-year-old bone flute
- Music is universal — every known human culture makes music
- Plants grow faster when exposed to music (some studies suggest)

> Music is sometimes called "the universal language" because it communicates emotion across all cultural and linguistic barriers.`
  },

  // ── Food & Cooking ──
  {
    patterns: [/what is (a )?(protein|carb|carbohydrate|fat)/i, /macronutrient/i, /what are macros/i],
    response: `Macronutrients are the three main types of nutrients your body needs in large amounts for energy and function.

**The big three:**

**🥩 Protein (4 cal/gram)**
- Builds and repairs muscles, organs, skin, hair
- Sources: meat, fish, eggs, beans, tofu, dairy
- Recommended: 0.8–2g per kg of body weight daily

**🍞 Carbohydrates (4 cal/gram)**
- Your body's primary energy source
- Complex carbs (whole grains, vegetables) > simple carbs (sugar, white bread)
- Fiber is a carb that aids digestion

**🥑 Fat (9 cal/gram)**
- Essential for brain function, hormone production, vitamin absorption
- Healthy fats: olive oil, nuts, avocado, fatty fish
- Limit: trans fats and excessive saturated fats

**The balance:**
There's no single perfect ratio — it depends on your goals, activity level, and health. A common starting point is roughly 30% protein, 40% carbs, 30% fat.

> 💡 No single macronutrient is "bad." Your body needs all three to function optimally.`
  },

  // ── Language & Communication ──
  {
    patterns: [/how many languages/i, /most spoken language/i, /what is (the most |)(common|popular|spoken) language/i],
    response: `There are approximately **7,000 languages** spoken worldwide today.

**Most spoken languages (by total speakers):**

| Rank | Language | Speakers |
|------|----------|----------|
| 1 | 🇬🇧 English | ~1.5 billion |
| 2 | 🇨🇳 Mandarin Chinese | ~1.1 billion |
| 3 | 🇮🇳 Hindi | ~600 million |
| 4 | 🇪🇸 Spanish | ~550 million |
| 5 | 🇫🇷 French | ~310 million |
| 6 | 🇸🇦 Arabic | ~310 million |

**Fascinating facts:**
- ~40% of languages are endangered (fewer than 1,000 speakers)
- Papua New Guinea has the most languages: ~840!
- A language dies approximately every 2 weeks
- The hardest languages for English speakers: Mandarin, Arabic, Japanese, Korean
- The easiest: Spanish, Dutch, Norwegian, Swedish

**How many is enough?**
- ~50% of the world is bilingual or multilingual
- Learning a second language improves cognitive function and delays dementia

> Language isn't just communication — it shapes how we think, perceive time, and understand the world.`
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
      `Hey there! 👋 I'm CyberGuard AI — your smart assistant. I can help with pretty much anything, and I'm especially strong with cybersecurity topics.

What's on your mind?`,
      `Hello! 👋 Welcome! I'm here to answer your questions — whether it's about security, technology, science, or anything else.

Go ahead, ask me anything!`,
      `Hi! 👋 Think of me as your intelligent assistant. I'm great with cybersecurity, but I can chat about almost any topic.

What would you like to know?`,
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
