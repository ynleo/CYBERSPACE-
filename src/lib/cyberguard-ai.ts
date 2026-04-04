/**
 * CyberGuard AI — Advanced rule-based cybersecurity response engine.
 * Handles ANY cybersecurity question using keyword detection,
 * pattern analysis, and smart fallback logic.
 *
 * No real ML/API — uses keyword matching + heuristics to simulate intelligence.
 */

/* ── Helper: detect what kind of input the user pasted ── */
function detectInputType(input: string): "url" | "email-text" | "password-candidate" | "question" {
  const trimmed = input.trim();

  // URL detection
  if (/^https?:\/\//i.test(trimmed) || /^(www\.)?[\w-]+\.\w{2,}/i.test(trimmed)) {
    return "url";
  }

  // Email / scam message detection (long text with typical scam markers)
  const scamMarkers = ["dear", "congratulations", "won", "click here", "verify your", "act now", "urgent", "suspended", "prize", "lottery", "inheritance", "wire transfer", "account has been"];
  const lowerTrimmed = trimmed.toLowerCase();
  if (trimmed.length > 60 && scamMarkers.some((m) => lowerTrimmed.includes(m))) {
    return "email-text";
  }

  // Password candidate (short, no spaces, looks like a password)
  if (trimmed.length >= 4 && trimmed.length <= 64 && !/\s/.test(trimmed) && /[a-zA-Z]/.test(trimmed) && !/^(what|how|why|is|can|do|are|will|should|where|when|who|tell|explain)/i.test(trimmed)) {
    // Only treat as password if it doesn't look like a normal word/question
    const hasSpecial = /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(trimmed);
    const hasNumber = /\d/.test(trimmed);
    if ((hasSpecial || hasNumber) && trimmed.length >= 6) {
      return "password-candidate";
    }
  }

  return "question";
}

/* ── URL analyzer ── */
function analyzeUrl(url: string): string {
  const lower = url.toLowerCase();
  const isHttps = lower.startsWith("https://");
  const suspiciousKeywords = ["login", "verify", "bank", "account", "password", "free-money", "prize", "update", "secure-login", "signin", "confirm", "wallet", "paypal", "billing"];
  const foundKeywords = suspiciousKeywords.filter((k) => lower.includes(k));
  const shortDomains = ["bit.ly", "tinyurl", "t.co", "goo.gl", "rb.gy", "ow.ly", "is.gd"];
  const isSuspiciousDomain = shortDomains.some((d) => lower.includes(d)) || /^https?:\/\/[a-z0-9]{1,5}\.[a-z]{2,3}\/?$/i.test(lower);

  let score = 100;
  if (!isHttps) score -= 40;
  score -= Math.min(foundKeywords.length * 30, 60);
  if (isSuspiciousDomain) score -= 20;
  score = Math.max(0, score);

  const riskLevel = score >= 80 ? "🟢 Low Risk" : score >= 50 ? "🟡 Medium Risk" : "🔴 High Risk";
  const verdict = score >= 80 ? "This URL appears relatively safe." : score >= 50 ? "This URL shows some warning signs. Proceed with caution." : "This URL has multiple red flags. **Do not enter personal information.**";

  return `🔍 **URL Security Analysis**

**URL:** \`${url}\`
**Safety Score:** ${score}/100
**Risk Level:** ${riskLevel}

---

**🔐 HTTPS Check:** ${isHttps ? "✅ Secure connection (HTTPS)" : "❌ Insecure connection (HTTP) — data is transmitted unencrypted"}

**🚨 Suspicious Keywords:** ${foundKeywords.length > 0 ? foundKeywords.map((k) => `\`${k}\``).join(", ") + " — these terms are commonly used in phishing URLs" : "✅ None detected"}

**🌐 Domain Analysis:** ${isSuspiciousDomain ? "⚠️ Shortened or suspicious domain pattern detected" : "✅ Domain structure appears normal"}

---

**⚠️ Verdict:** ${verdict}

**🛡 Recommendation:**
${score < 80 ? "- Do not enter personal information on this site\n- Verify the URL through official channels\n- Use our **Website Security Checker** for a detailed report" : "- Always verify the URL matches the official website\n- Look for the padlock icon in your browser\n- When in doubt, navigate to sites directly rather than clicking links"}

**💡 Example:** Attackers often create URLs like \`secure-banklogin.com\` that look legitimate but redirect to phishing pages designed to steal your credentials.`;
}

/* ── Email/scam text analyzer ── */
function analyzeEmailText(text: string): string {
  const lower = text.toLowerCase();
  const indicators: string[] = [];

  if (/urgent|act now|immediately|within 24 hours/i.test(lower)) indicators.push("⚠️ **Urgency language** — pressuring you to act fast");
  if (/congratulations|you('ve)? won|winner|prize|lottery/i.test(lower)) indicators.push("⚠️ **Prize/lottery claim** — classic advance-fee scam tactic");
  if (/click here|click below|click the link/i.test(lower)) indicators.push("⚠️ **Suspicious call-to-action** — directing you to click unknown links");
  if (/verify your|confirm your|update your/i.test(lower)) indicators.push("⚠️ **Credential harvesting** — attempting to get you to enter personal data");
  if (/dear (customer|user|member|sir|madam)/i.test(lower)) indicators.push("⚠️ **Generic greeting** — legitimate services use your actual name");
  if (/suspended|locked|disabled|unusual activity/i.test(lower)) indicators.push("⚠️ **Account threat** — creating fear to manipulate you");
  if (/wire transfer|western union|bitcoin|gift card/i.test(lower)) indicators.push("⚠️ **Untraceable payment request** — hallmark of financial scams");
  if (/inheritance|prince|beneficiary|fund transfer/i.test(lower)) indicators.push("⚠️ **Advance-fee fraud** — classic Nigerian prince / inheritance scam");

  const riskLevel = indicators.length >= 4 ? "🔴 High Risk" : indicators.length >= 2 ? "🟡 Medium Risk" : indicators.length >= 1 ? "🟡 Low-Medium Risk" : "🟢 Low Risk";

  return `🎣 **Phishing & Scam Analysis**

**Risk Level:** ${riskLevel}
**Indicators Found:** ${indicators.length}

---

${indicators.length > 0 ? indicators.join("\n") : "✅ No obvious scam indicators detected in this text."}

---

**🧠 Analysis:**
${indicators.length >= 3 ? "This message displays **multiple classic scam patterns**. It is almost certainly fraudulent." : indicators.length >= 1 ? "This message shows some suspicious characteristics. Exercise caution and verify through official channels." : "This text doesn't show obvious scam markers, but always stay vigilant."}

**🛡 Recommendation:**
- Do NOT click any links in the message
- Do NOT reply with personal information
- Verify the sender through official channels (call the company directly)
- Report the message as phishing/spam in your email client

**💡 Example:** A legitimate bank will never ask you to "verify your account" via email or threaten to "suspend" your access unless you click a link.`;
}

/* ── Password analyzer ── */
function analyzePassword(password: string): string {
  const length = password.length;
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasSpecial = /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password);
  const commonPasswords = ["password", "123456", "qwerty", "admin", "letmein", "welcome", "monkey", "dragon", "master", "abc123"];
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

  const riskLevel = score >= 70 ? "🟢 Low Risk — Strong password" : score >= 40 ? "🟡 Medium Risk — Could be stronger" : "🔴 High Risk — Weak password";

  return `🔐 **Password Security Analysis**

**Strength Score:** ${score}/100
**Risk Level:** ${riskLevel}

---

**Breakdown:**
- Length (${length} chars): ${length >= 12 ? "✅ Good length" : length >= 8 ? "⚠️ Acceptable but could be longer" : "❌ Too short — use 12+ characters"}
- Uppercase: ${hasUpper ? "✅" : "❌ Missing"}
- Lowercase: ${hasLower ? "✅" : "❌ Missing"}
- Numbers: ${hasNumber ? "✅" : "❌ Missing"}
- Special characters: ${hasSpecial ? "✅" : "❌ Missing"}
- Common password: ${isCommon ? "❌ Contains a commonly breached password" : "✅ Not a common password"}

---

**🧠 Analysis:**
${score >= 70 ? "This password uses a good mix of character types and length. It would resist most automated attacks." : score >= 40 ? "This password has some strengths but is missing key elements. A determined attacker could crack it." : "This password is vulnerable to brute-force and dictionary attacks. It should be changed immediately."}

**🛡 Recommendation:**
- Use at least 12–16 characters
- Mix uppercase, lowercase, numbers, and symbols
- Avoid dictionary words and personal info
- Use a **password manager** (Bitwarden, 1Password, KeePass)
- Enable **2FA** on all important accounts

**💡 Example:** The password \`cat123\` can be cracked in under 1 second, while \`Tr!8k$mP@92xL\` would take centuries with current computing power.`;
}

/* ── Topic-based response database ── */
interface TopicRule {
  keywords: string[];
  response: string;
}

const topicRules: TopicRule[] = [
  {
    keywords: ["brute force", "brute-force", "bruteforce"],
    response: `🔓 **Threat Briefing: Brute Force Attacks**

**🧠 Answer:**
A brute force attack systematically tries every possible password combination until the correct one is found. Modern tools can attempt billions of combinations per second.

**🔍 Analysis:**
Attackers use specialized hardware (GPUs) and software (Hashcat, John the Ripper) to accelerate these attacks. Short, simple passwords are cracked in seconds.

**⚠️ Risk Level:** 🔴 High Risk — One of the most common attack vectors

**🛡 Recommendation:**
- Use passwords with 12+ characters
- Enable account lockout after failed attempts
- Implement CAPTCHA on login forms
- Use 2FA as a second layer of defense
- Rate-limit authentication endpoints

**💡 Example:** A 6-character lowercase password has ~308 million combinations and can be cracked in under 1 second. A 12-character mixed password has ~475 sextillion combinations, taking centuries to crack.`,
  },
  {
    keywords: ["social engineering", "social engineer"],
    response: `🎭 **Threat Briefing: Social Engineering**

**🧠 Answer:**
Social engineering manipulates people into revealing confidential information. Instead of hacking systems, attackers hack *humans* — exploiting trust, fear, and urgency.

**🔍 Analysis:**
Over 90% of successful cyberattacks begin with social engineering. Attackers research targets on social media and craft personalized attacks (spear phishing).

**⚠️ Risk Level:** 🔴 High Risk — The most effective attack vector

**Common techniques:**
- **Pretexting** — Creating a fake scenario ("I'm from IT support")
- **Baiting** — Leaving infected USB drives in public places
- **Tailgating** — Following authorized personnel into restricted areas
- **Quid pro quo** — Offering something in exchange for information

**🛡 Recommendation:**
- Verify identities through official channels before sharing info
- Never share passwords, even with "IT support"
- Be suspicious of unsolicited requests for information
- Report suspicious interactions to your security team

**💡 Example:** An attacker calls pretending to be your bank, creates urgency ("your account is compromised!"), and asks you to "verify" your credentials — handing them directly to the attacker.`,
  },
  {
    keywords: ["data breach", "data leak", "breach"],
    response: `📂 **Threat Briefing: Data Breaches**

**🧠 Answer:**
A data breach occurs when unauthorized individuals gain access to sensitive data — personal information, passwords, financial records, or healthcare data.

**🔍 Analysis:**
Major breaches (Equifax, Yahoo, LinkedIn) have exposed billions of records. Stolen data is sold on the dark web and used for identity theft, credential stuffing, and targeted attacks.

**⚠️ Risk Level:** 🔴 High Risk — Affects individuals and organizations globally

**🛡 Recommendation:**
- Check if your data has been breached at **haveibeenpwned.com**
- Change passwords immediately if compromised
- Use unique passwords for every account
- Enable 2FA on all important services
- Monitor your financial accounts for unauthorized activity
- Consider a credit freeze if sensitive data was exposed

**💡 Example:** The 2017 Equifax breach exposed personal data of 147 million people, including Social Security numbers — enabling widespread identity theft.`,
  },
  {
    keywords: ["ransomware", "ransom"],
    response: `🔒 **Threat Briefing: Ransomware**

**🧠 Answer:**
Ransomware is malware that encrypts your files and demands payment (usually cryptocurrency) for the decryption key. It can paralyze individuals, businesses, and even hospitals.

**🔍 Analysis:**
Ransomware attacks increased 150% in recent years. Groups like LockBit, REvil, and Conti operate as Ransomware-as-a-Service (RaaS), enabling even unskilled attackers to launch devastating attacks.

**⚠️ Risk Level:** 🔴 High Risk — Can cause complete data loss

**Attack chain:**
1. Initial access (phishing email, vulnerable service)
2. Lateral movement across the network
3. Data exfiltration (double extortion)
4. File encryption + ransom note

**🛡 Recommendation:**
- Maintain offline backups (3-2-1 backup rule)
- Keep all software updated and patched
- Use endpoint detection and response (EDR) solutions
- Train employees to recognize phishing emails
- **Never pay the ransom** — it funds criminal operations and doesn't guarantee recovery

**💡 Example:** The 2021 Colonial Pipeline attack shut down fuel delivery across the US East Coast, causing widespread fuel shortages and panic buying.`,
  },
  {
    keywords: ["malware", "virus", "trojan", "worm", "spyware"],
    response: `🦠 **Threat Briefing: Malware**

**🧠 Answer:**
Malware (malicious software) is any program designed to damage, disrupt, or gain unauthorized access to systems. It's the broad umbrella term for all malicious code.

**🔍 Analysis:**
Over 1 billion malware programs exist today, with 560,000+ new samples detected daily. Modern malware is polymorphic — it changes its code to evade detection.

**⚠️ Risk Level:** 🔴 High Risk

**Types of malware:**
- 🐴 **Trojans** — Disguised as legitimate software
- 🪱 **Worms** — Self-replicating across networks without user action
- 👁️ **Spyware** — Silently monitors activity and steals data
- 📋 **Keyloggers** — Records every keystroke
- ⛏️ **Cryptominers** — Hijacks your hardware to mine cryptocurrency
- 🔒 **Ransomware** — Encrypts files for ransom

**🛡 Recommendation:**
- Keep OS and software updated
- Use reputable antivirus/EDR software
- Don't download from untrusted sources
- Scan email attachments before opening
- Use application whitelisting in enterprise environments

**💡 Example:** The Emotet trojan spread through malicious Word documents, installing banking trojans and ransomware — causing over $2.5 billion in damages worldwide.`,
  },
  {
    keywords: ["vpn", "virtual private network"],
    response: `🌐 **Security Advisory: VPN (Virtual Private Network)**

**🧠 Answer:**
A VPN encrypts your internet traffic and routes it through a secure server, masking your IP address and protecting your data from eavesdroppers.

**🔍 Analysis:**
VPNs create an encrypted tunnel between your device and a remote server. This prevents ISPs, hackers on public Wi-Fi, and other third parties from intercepting your traffic.

**⚠️ Risk Level:** 🟢 Low Risk (when using reputable providers)

**When to use:**
- ☕ Public Wi-Fi networks (cafes, airports, hotels)
- 🏢 Accessing sensitive work resources remotely
- 🔒 Preventing ISP tracking and throttling

**Limitations:**
- Does NOT make you fully anonymous
- Won't protect against phishing or malware
- Free VPNs often sell your data — avoid them
- Can slow down your connection speed

**🛡 Recommendation:**
- Choose paid, reputable VPN providers with no-log policies
- Enable the kill switch feature
- Use WireGuard or OpenVPN protocols
- Don't rely on VPN alone — combine with other security practices

**💡 Example:** On public Wi-Fi without a VPN, an attacker using Wireshark can intercept your unencrypted traffic and capture login credentials in real time.`,
  },
  {
    keywords: ["2fa", "two factor", "two-factor", "mfa", "multi-factor", "authenticator"],
    response: `🔑 **Security Advisory: Two-Factor Authentication (2FA)**

**🧠 Answer:**
2FA adds a second verification step beyond your password. Even if an attacker steals your password, they can't access your account without the second factor.

**🔍 Analysis:**
2FA blocks over 99% of automated attacks. It's the single most impactful security measure you can enable on your accounts.

**⚠️ Risk Level:** 🟢 Low Risk (when properly configured)

**Methods (strongest → weakest):**
1. 🔐 **Hardware keys** (YubiKey, Titan) — Phishing-resistant, gold standard
2. 📱 **Authenticator apps** (Google Authenticator, Authy) — Time-based codes
3. 📧 **Email codes** — Acceptable but vulnerable to email compromise
4. 📱 **SMS codes** — Better than nothing, but vulnerable to SIM-swap attacks

**🛡 Recommendation:**
- Enable 2FA on ALL critical accounts (email, banking, social media)
- Prefer authenticator apps over SMS
- Save backup codes in a secure location
- Consider hardware keys for high-value accounts

**💡 Example:** In 2020, Twitter's internal tools were compromised because employees lacked proper 2FA, allowing attackers to hijack high-profile accounts including Elon Musk and Barack Obama.`,
  },
  {
    keywords: ["https", "http", "ssl", "tls", "certificate"],
    response: `🔒 **Security Advisory: HTTPS & SSL/TLS**

**🧠 Answer:**
HTTPS (HTTP Secure) encrypts data between your browser and a website using SSL/TLS protocols. It prevents eavesdroppers from reading your data in transit.

**🔍 Analysis:**
The padlock icon in your browser indicates an HTTPS connection. Without it, any data you send (passwords, credit cards) travels in plaintext and can be intercepted.

**⚠️ Risk Level:** 🔴 High Risk (when browsing HTTP sites)

**What HTTPS protects:**
- ✅ Data encryption in transit
- ✅ Server identity verification
- ✅ Data integrity (prevents tampering)

**What HTTPS does NOT protect:**
- ❌ The website itself being malicious
- ❌ Malware on the server
- ❌ Phishing content on the page

**🛡 Recommendation:**
- Never enter sensitive data on HTTP sites
- Look for the padlock icon before entering credentials
- Use browser extensions like HTTPS Everywhere
- Be aware: phishing sites can also have HTTPS certificates

**💡 Example:** A coffee shop attacker performing a man-in-the-middle attack on HTTP traffic can see your login credentials in plaintext using tools like Wireshark. HTTPS makes this data unreadable.`,
  },
  {
    keywords: ["phishing", "phish"],
    response: `🎣 **Threat Briefing: Phishing**

**🧠 Answer:**
Phishing is a social-engineering attack where adversaries impersonate trusted entities (banks, tech companies, colleagues) to steal credentials, financial data, or install malware.

**🔍 Analysis:**
Phishing is responsible for over 80% of reported security incidents. Attacks have become increasingly sophisticated with AI-generated content and pixel-perfect spoofed websites.

**⚠️ Risk Level:** 🔴 High Risk — Most common attack vector globally

**Types of phishing:**
- 📧 **Email phishing** — Mass campaigns impersonating brands
- 🎯 **Spear phishing** — Targeted attacks using personal information
- 🐋 **Whaling** — Targeting C-level executives
- 📱 **Smishing** — SMS-based phishing
- 📞 **Vishing** — Voice call phishing

**Detection indicators:**
- Urgency language ("Act now!", "Account suspended!")
- Mismatched sender domains
- Generic greetings ("Dear Customer")
- Spelling and grammar errors
- Hover over links to check actual destination

**🛡 Recommendation:**
- Never click links in unexpected emails
- Verify sender identity through official channels
- Use our **Phishing Detector** tool for automated analysis
- Report phishing to your email provider

**💡 Example:** An attacker sends an email that looks exactly like a Microsoft 365 login page. When you enter your credentials, they're sent directly to the attacker's server.`,
  },
  {
    keywords: ["password", "passwd"],
    response: `🔐 **Security Advisory: Password Security**

**🧠 Answer:**
Passwords are the primary authentication method for most systems. Weak passwords are the #1 cause of account compromises, with billions of credentials leaked in data breaches.

**🔍 Analysis:**
Attackers use credential stuffing (trying leaked passwords on other sites), dictionary attacks, and brute force to crack passwords. The average person reuses passwords across 5+ sites.

**⚠️ Risk Level:** 🔴 High Risk — Password reuse is an epidemic

**Best practices:**
1. **12+ characters minimum** — Length matters more than complexity
2. **Use passphrases** — "correct-horse-battery-staple" is stronger than "P@ssw0rd!"
3. **Never reuse passwords** — One breach exposes all accounts
4. **Use a password manager** — Bitwarden, 1Password, KeePass
5. **Enable 2FA** — Second layer of protection
6. **Check for breaches** — haveibeenpwned.com

**🛡 Recommendation:**
- Generate passwords with a password manager
- Use our **Password Checker** tool to test strength
- Change passwords immediately if a service is breached

**💡 Example:** "password123" appears in over 10 million leaked credential databases. If you use it anywhere, attackers already have it.`,
  },
  {
    keywords: ["encryption", "encrypt", "decrypt", "caesar", "aes", "rsa", "cipher"],
    response: `🔒 **Security Briefing: Encryption**

**🧠 Answer:**
Encryption transforms readable data (plaintext) into unreadable ciphertext using mathematical algorithms and keys. Only someone with the correct key can decrypt it.

**🔍 Analysis:**
Encryption is the backbone of digital security — protecting everything from WhatsApp messages to banking transactions. Without it, all digital communication would be readable by anyone intercepting it.

**⚠️ Risk Level:** 🟢 Low Risk (when using modern encryption)

**Types:**
- 🔄 **Symmetric** (AES-256) — Same key for encrypt/decrypt, fast
- 🔑 **Asymmetric** (RSA) — Public/private key pair, used for key exchange
- 📝 **Caesar Cipher** — Historical, shifts letters (educational only)
- #️⃣ **Hashing** (SHA-256) — One-way transformation for passwords

**Modern standards:**
- AES-256 is used by governments and military
- RSA-4096 secures internet communications
- End-to-end encryption protects messaging apps

**🛡 Recommendation:**
- Use encrypted messaging apps (Signal, WhatsApp)
- Enable full-disk encryption on your devices
- Try our **Encryption Tool** to see Caesar cipher in action

**💡 Example:** When you visit a banking website, TLS uses asymmetric encryption to exchange keys, then switches to AES for fast, symmetric encryption of your session data.`,
  },
  {
    keywords: ["safe online", "stay safe", "protect myself", "protect my account", "online safety", "cyber hygiene"],
    response: `🛡 **Security Advisory: Staying Safe Online**

**🧠 Answer:**
Online safety requires a layered defense approach — no single measure is enough. Think of it like a castle: multiple walls, guards, and moats working together.

**🔍 Analysis:**
The average person has 100+ online accounts but uses only 5 unique passwords. Combined with lack of 2FA and poor security awareness, most people are highly vulnerable.

**⚠️ Risk Level:** 🟡 Medium Risk — Depends on your current practices

**Essential cyber hygiene checklist:**
1. ✅ Use unique, strong passwords (12+ chars) with a password manager
2. ✅ Enable 2FA on all important accounts
3. ✅ Keep all software and OS updated
4. ✅ Be skeptical of unsolicited emails and messages
5. ✅ Use HTTPS websites only for sensitive activities
6. ✅ Use a VPN on public Wi-Fi
7. ✅ Regularly review account permissions and connected apps
8. ✅ Back up important data (3-2-1 rule)
9. ✅ Use antivirus/EDR software
10. ✅ Monitor your accounts for suspicious activity

**🛡 Recommendation:**
- Start with passwords and 2FA — they stop 99% of attacks
- Use our dashboard tools to check your security posture

**💡 Example:** Enabling 2FA alone would have prevented the vast majority of account takeovers in the last decade, including high-profile celebrity hacks.`,
  },
  {
    keywords: ["hack", "hacker", "how do hackers", "cyber attack", "attack"],
    response: `⚔️ **Threat Briefing: How Cyber Attacks Work**

**🧠 Answer:**
Cyber attacks follow a structured methodology. Understanding the attacker's playbook helps you defend against them.

**🔍 Analysis:**
The Cyber Kill Chain (developed by Lockheed Martin) outlines the typical attack lifecycle:

**Attack phases:**
1. 🔍 **Reconnaissance** — Gathering info about the target (OSINT, social media)
2. ⚔️ **Weaponization** — Creating malicious payloads (malware, exploits)
3. 📧 **Delivery** — Sending the attack (phishing, watering hole, USB drops)
4. 💥 **Exploitation** — Triggering the vulnerability
5. 🚪 **Installation** — Establishing persistence (backdoors, rootkits)
6. 📡 **Command & Control** — Remote control of compromised systems
7. 🎯 **Actions on Objective** — Data theft, destruction, or ransomware

**⚠️ Risk Level:** 🔴 High Risk — Attacks are increasingly automated

**🛡 Recommendation:**
- Defense-in-depth: multiple security layers
- Regular security assessments and penetration testing
- Employee security awareness training
- Incident response plan ready before an attack happens
- Monitor for indicators of compromise (IoCs)

**💡 Example:** The SolarWinds attack (2020) compromised 18,000+ organizations by inserting malicious code into a trusted software update — demonstrating how supply chain attacks bypass traditional defenses.`,
  },
  {
    keywords: ["firewall"],
    response: `🧱 **Security Advisory: Firewalls**

**🧠 Answer:**
A firewall monitors and controls incoming/outgoing network traffic based on security rules. It acts as a barrier between trusted internal networks and untrusted external networks.

**🔍 Analysis:**
Firewalls are a foundational security control. Modern next-generation firewalls (NGFWs) inspect traffic at the application level, detect malware, and integrate with threat intelligence.

**⚠️ Risk Level:** 🟢 Low Risk (when properly configured)

**Types:**
- 🖥️ **Host-based** — Built into your OS (Windows Firewall, iptables)
- 🌐 **Network-based** — Hardware appliances protecting entire networks
- ☁️ **Cloud firewalls** — WAFs protecting web applications
- 🔍 **NGFW** — Deep packet inspection + threat intelligence

**🛡 Recommendation:**
- Keep your OS firewall enabled at all times
- Configure rules to block unnecessary inbound connections
- Use a web application firewall (WAF) for web services
- Regularly review and update firewall rules

**💡 Example:** A properly configured firewall would have blocked the WannaCry ransomware by closing SMB port 445, preventing the worm from spreading across networks.`,
  },
  {
    keywords: ["dark web", "darknet", "tor"],
    response: `🕶️ **Intelligence Briefing: The Dark Web**

**🧠 Answer:**
The dark web is a portion of the internet only accessible through specialized software like Tor. While it has legitimate uses (privacy, censorship evasion), it's also a marketplace for stolen data and illegal services.

**🔍 Analysis:**
Stolen credentials, credit cards, and personal data from breaches are commonly sold on dark web marketplaces. "Fullz" (complete identity packages) sell for $10–$50.

**⚠️ Risk Level:** 🟡 Medium Risk — Your data may already be there

**What's sold:**
- Stolen credentials and credit cards
- Personal identity packages ("fullz")
- Malware and exploit kits
- Ransomware-as-a-Service (RaaS)
- DDoS-for-hire services

**🛡 Recommendation:**
- Check haveibeenpwned.com for your exposed data
- Use unique passwords — leaked credentials are tested everywhere
- Monitor your financial accounts regularly
- Consider identity theft protection services
- Enable fraud alerts with credit bureaus

**💡 Example:** After a major breach, your email/password combination appears on dark web marketplaces within hours. Attackers buy these in bulk and use credential stuffing to access your other accounts.`,
  },
  {
    keywords: ["wifi", "wi-fi", "wireless", "public wifi", "hotspot"],
    response: `📶 **Security Advisory: Wi-Fi Security**

**🧠 Answer:**
Public Wi-Fi networks are inherently insecure. Attackers can create fake hotspots, intercept unencrypted traffic, and perform man-in-the-middle attacks.

**🔍 Analysis:**
"Evil twin" attacks involve creating a Wi-Fi hotspot with the same name as a legitimate one (e.g., "Starbucks_WiFi"). When you connect, all your traffic passes through the attacker's device.

**⚠️ Risk Level:** 🔴 High Risk on public networks

**Threats:**
- 👿 **Evil twin** — Fake hotspot impersonating legitimate Wi-Fi
- 🔍 **Packet sniffing** — Intercepting unencrypted data
- 🔄 **MITM attacks** — Inserting between you and the server
- 📡 **Session hijacking** — Stealing authentication cookies

**🛡 Recommendation:**
- Use a VPN on public Wi-Fi (always)
- Verify the network name with staff before connecting
- Avoid accessing banking/sensitive sites on public Wi-Fi
- Disable auto-connect to open networks
- Use your mobile hotspot when possible

**💡 Example:** At a coffee shop, an attacker sets up "CoffeeShop_FreeWiFi." You connect and log into your email. Without HTTPS, the attacker captures your credentials using Wireshark in real time.`,
  },
  {
    keywords: ["ddos", "denial of service", "dos attack"],
    response: `🌊 **Threat Briefing: DDoS Attacks**

**🧠 Answer:**
A Distributed Denial of Service (DDoS) attack floods a target with massive traffic, overwhelming its resources and making it unavailable to legitimate users.

**🔍 Analysis:**
Modern DDoS attacks can exceed 1 Tbps of traffic. Botnets of compromised IoT devices (like Mirai) are commonly used to generate this traffic.

**⚠️ Risk Level:** 🔴 High Risk for online services

**Types:**
- 🌊 **Volumetric** — Flood bandwidth (UDP flood, DNS amplification)
- 🔌 **Protocol** — Exhaust server resources (SYN flood, Ping of Death)
- 📱 **Application layer** — Target specific services (HTTP flood, Slowloris)

**🛡 Recommendation:**
- Use CDN/DDoS protection services (Cloudflare, AWS Shield)
- Implement rate limiting on APIs
- Use anycast network distribution
- Have an incident response plan for DDoS events

**💡 Example:** The 2016 Dyn DNS attack used the Mirai botnet (100,000+ IoT devices) to take down major websites including Twitter, Netflix, and Reddit for hours.`,
  },
  {
    keywords: ["zero day", "zero-day", "0day", "0-day"],
    response: `💣 **Threat Briefing: Zero-Day Vulnerabilities**

**🧠 Answer:**
A zero-day vulnerability is a software flaw unknown to the vendor, with no patch available. "Zero day" means developers have had zero days to fix it.

**🔍 Analysis:**
Zero-days are the most dangerous vulnerabilities because no defense exists. They're traded on black markets for $100K–$2.5M depending on the target software.

**⚠️ Risk Level:** 🔴 Critical Risk — No patch available

**🛡 Recommendation:**
- Keep all software updated for when patches are released
- Use defense-in-depth (multiple security layers)
- Employ behavior-based detection (EDR/XDR)
- Follow security advisories from vendors
- Use application sandboxing where possible

**💡 Example:** The Log4Shell zero-day (2021) affected millions of servers worldwide. A simple text string could execute arbitrary code on vulnerable systems, leading to massive exploitation within hours of disclosure.`,
  },
];

/* ── Main response generator ── */
export function generateResponse(input: string): string {
  const trimmed = input.trim();
  const q = trimmed.toLowerCase();

  // Smart input detection: URL, email text, or password
  const inputType = detectInputType(trimmed);

  if (inputType === "url") return analyzeUrl(trimmed);
  if (inputType === "email-text") return analyzeEmailText(trimmed);
  if (inputType === "password-candidate") return analyzePassword(trimmed);

  // Check explicit analysis requests for URLs embedded in questions
  const urlMatch = trimmed.match(/https?:\/\/[^\s]+/i) || trimmed.match(/(www\.)?[\w-]+\.\w{2,}[^\s]*/i);
  if (urlMatch && (q.includes("safe") || q.includes("check") || q.includes("secure") || q.includes("legit"))) {
    return analyzeUrl(urlMatch[0]);
  }

  // Greeting
  if (/^(hello|hi|hey|help|what can you do|how does this work)\b/i.test(q)) {
    return `👋 **Welcome to CyberGuard AI Assistant**

I'm your intelligent cybersecurity analyst. I can analyze threats, explain concepts, and provide security recommendations.

**🧠 What I can do:**

- 🔗 **Analyze URLs** — Paste any link and I'll assess its safety
- 📧 **Detect scams** — Paste suspicious email text for analysis
- 🔐 **Check passwords** — Enter a password to test its strength
- 🎣 **Explain threats** — Ask about phishing, malware, ransomware, etc.
- 🛡 **Security advice** — Get expert recommendations

**💡 Try asking:**
- "What is phishing?"
- "How do hackers crack passwords?"
- "What is a zero-day vulnerability?"
- Or paste a URL, email text, or password for instant analysis!

*Based on rule-based security intelligence — no data is stored or transmitted.*`;
  }

  // Topic matching
  for (const rule of topicRules) {
    if (rule.keywords.some((kw) => q.includes(kw))) {
      return rule.response;
    }
  }

  // Smart fallback — try to give relevant context
  return `🧠 **Security Intelligence Response**

Based on my cybersecurity knowledge, I don't have a specific briefing for "${trimmed.length > 50 ? trimmed.slice(0, 50) + "…" : trimmed}" — but here's what I can share:

**🔍 General Security Guidance:**

From a cybersecurity perspective, the best defense is always layered:

1. **Protect your identity** — Strong passwords + 2FA on all accounts
2. **Protect your data** — Encryption + regular backups
3. **Protect your network** — VPN on public Wi-Fi + firewall enabled
4. **Stay informed** — Follow security advisories and update promptly
5. **Be skeptical** — Verify before clicking, downloading, or sharing info

**💡 Try asking me about:**
- Specific threats: phishing, malware, ransomware, DDoS, zero-day
- Security tools: VPN, 2FA, encryption, firewalls
- Best practices: password security, online safety, Wi-Fi security
- Or **paste a URL, email text, or password** for instant analysis

**🛡 Recommendation:** If you're dealing with a specific security concern, describe it in detail and I'll provide targeted analysis.

*CyberGuard AI — Your intelligent security companion*`;
}
