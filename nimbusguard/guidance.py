"""
nimbusguard/guidance.py -- what to do next (FR-17) and "learn the trick" lessons (FR-18)
Dec 24 2026

Turns a verdict into guidance. It never changes the verdict: detector.py finds things,
scorer.py decides the tier, and this file only explains.

A lesson may contain {found}: the page swaps in the words the tool flagged in the user's own
message, highlighted, so the lesson points at their email and not just a general example.

Format (Billy's design, Dec 24 2026): public = name the trick with examples, what we found in
their message ({found}), why it's a trick, one plain truth, then three steps. pro = the MITRE
technique, why it works, what was flagged, Investigate, then Defend for junior analysts and
engineers (quarantine/review flow), plus reference links. Billy wrote the urgency lesson; the
others follow his format and are drafts for his review.

Two versions of every text (Billy's design):
  "public" -- the general public: plain words, no jargon, short.
  "pro"    -- cyber students and professionals: the same idea with the technical terms,
              MITRE ATT&CK technique and the controls or standards behind it.
"""
import re


# ---------------------------------------------------------------------------
# FR-17: RECOMMENDED ACTIONS, BY RISK TIER
# ---------------------------------------------------------------------------
_DANGER = {
    "public": [
        "Don't click any links, open attachments, reply, or call numbers in the message.",
        "If it claims to be a company or someone you know, contact them a different way: "
        "type the company's real website yourself, or use a number you already trust.",
        "Never send passwords, codes, gift cards, crypto or wire transfers because a message asked.",
        "Report it (Gmail/Outlook: \"Report phishing\"; texts: forward to 7726; "
        "money lost: ReportFraud.ftc.gov or ic3.gov), then delete it.",
        "Already clicked or shared something? Change that password now, turn on two-step "
        "sign-in, and call your bank if money or card details were involved.",
    ],
    "pro": [
        "Treat as malicious: do not detonate links or attachments outside an isolated sandbox.",
        "Verify out of band using a known-good contact; never use contact details from the message.",
        "Preserve the original with full headers (.eml) and record IOCs: sender, reply-to, "
        "domains, URLs, IPs, attachment hashes.",
        "Report through your organisation's phishing process / SOC; external options include "
        "reportphishing@apwg.org and CISA (report.cisa.gov).",
        "If anyone interacted: reset credentials, revoke sessions and tokens, check mailbox "
        "rules and forwarding, and follow the incident response plan (NIST SP 800-61).",
    ],
}
_CAUTION = {
    "public": [
        "Slow down: this message has some warning signs.",
        "Check who really sent it before you do anything it asks.",
        "Don't click links. If you need the account, go to the real website by typing it yourself.",
        "When in doubt, ask someone you trust or contact the company directly.",
    ],
    "pro": [
        "Suspicious: validate before acting. Inspect full headers (SPF/DKIM/DMARC results, "
        "Return-Path, Received chain) and expand any shortened links statically.",
        "Check flagged domains against reputation sources and registration age.",
        "Escalate to the SOC if it targets credentials or payments, or if several users received it.",
    ],
}
_LOW = {
    "public": [
        "Only small warning signs were found.",
        "It's probably fine, but still check the sender if it asks for money, a login or personal details.",
    ],
    "pro": [
        "Low risk: weak indicators only. Normal handling; apply judgement if the context is unexpected.",
    ],
}
_NONE = {
    "public": [
        "No warning signs were found.",
        "That doesn't prove it's safe: a new scam can look normal. If it asks for money, "
        "passwords or personal details, check with the sender another way.",
    ],
    "pro": [
        "No rule or model indicators fired. Absence of indicators is not proof of legitimacy; "
        "sender authentication could not be confirmed from pasted text.",
    ],
}
ACTIONS = {
    "CRITICAL": _DANGER, "HIGH": _DANGER, "MODERATE": _CAUTION,
    "LOW": _LOW, "VERY LOW": _NONE, "NO WARNING SIGNS": _NONE,
}

# ---------------------------------------------------------------------------
# FR-18: "LEARN THE TRICK" LESSONS, BY TACTIC
# ---------------------------------------------------------------------------
TACTICS = {
    "urgency": {
        "title": "Rushing you",
        # Billy's own words (Dec 24 2026). {found} is replaced on the page with the words the
        # tool flagged in the user's own message, highlighted.
        "public": "Scammers try to pressure you with urgency by rushing you, using things like a "
                  "deadline, such as \"act within 24 hours\" or \"your account closes today.\" In the "
                  "message you uploaded, our tool found the following: {found}. This is an attempt to "
                  "make you feel like you have no choice but to act on it. Know that legitimate companies "
                  "like to keep their customers, so they will likely not pressure you this way.\n"
                  "When you're given a deadline, take a moment to:\n"
                  "1. Ask yourself: do I even have an account with this company, or did I already close it?\n"
                  "2. Verify who the sender is.\n"
                  "3. Reach out to the company directly, using a number or email from their official "
                  "website or the back of your card, not anything found in the message.",
        # Billy's design (Dec 24 2026): name the technique and link to it, a VirusTotal lookup,
        # and a "how to defend" part for junior analysts and engineers.
        "pro": "Urgency and scarcity are among the most common social-engineering levers in phishing "
               "(MITRE ATT&CK T1566, Phishing). The pressure suppresses verification: the target acts "
               "before checking. Weak on its own, strong when combined with other indicators. In this "
               "message the tool flagged: {found}.\n"
               "Investigate: look up any links or attachment hashes on VirusTotal. Don't upload the "
               "email itself: uploads are shared with the security community and can expose personal data.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Tag outside mail with an \"External sender\" banner.\n"
               "2. Add a mail-flow rule that flags urgency phrases (\"within 24 hours\", \"account will be "
               "closed\") in subjects and bodies.\n"
               "3. Send flagged mail to a quarantine/review mailbox instead of deleting it. The security "
               "team reviews it: legitimate mail is released to the recipient; for phishing, save the "
               "headers and IOCs, purge copies from every inbox, then block the sender and domain.\n"
               "4. Train users to slow down when they see a deadline (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
            {"label": "VirusTotal (search a URL or file hash)", "url": "https://www.virustotal.com/"},
        ],
    },
    "sensitive_info": {
        "title": "Asking for private information",
        "public": "Scammers ask for private details like your password, PIN, Social Security number, bank "
                  "account or a sign-in code, often with a believable reason. In the message you uploaded, "
                  "our tool found the following: {found}. This is an attempt to get the keys to your "
                  "accounts or your identity. Know that banks, the IRS and real companies will not ask for "
                  "these by email or text.\n"
                  "Before you share anything, take a moment to:\n"
                  "1. Ask yourself: why would they need this, and why by message?\n"
                  "2. Never send a password, PIN or code to anyone, even if they say they're support.\n"
                  "3. Contact the company directly using their official website or the back of your card, "
                  "not anything in the message.",
        "pro": "Phishing for information (MITRE ATT&CK T1598) and PII or credential requests delivered "
               "by phishing (T1566). Legitimate providers collect this only through authenticated "
               "portals. In this message the tool flagged: {found}.\n"
               "Investigate: check whether the Reply-To or form destination differs from the sender's "
               "domain, and search for other recipients of the same message.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Add data-loss-prevention rules that warn when users reply with SSNs, card or account "
               "numbers.\n"
               "2. Send messages that request credentials or PII to the quarantine/review mailbox "
               "instead of delivering them; the security team releases legitimate mail and, for "
               "phishing, saves headers and IOCs, purges every copy and blocks the sender.\n"
               "3. Tell users plainly that IT and HR will never ask for passwords or codes by email.\n"
               "4. Reinforce it in awareness training (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "credential_harvest": {
        "title": "Fake sign-in pages",
        "public": "Scammers build fake sign-in pages that look exactly like your email, bank, Microsoft or "
                  "Amazon login. In the message you uploaded, our tool found the following: {found}. "
                  "Whatever you type on a fake page goes straight to the scammer, sometimes even the code "
                  "texted to your phone. Know that a real company will never need you to sign in from a "
                  "link in a surprise email to keep your account open.\n"
                  "Before you sign in anywhere, take a moment to:\n"
                  "1. Ask yourself: was I expecting this message, and do I even have an account there?\n"
                  "2. Don't use the link. Open the app or type the company's official website yourself.\n"
                  "3. If you already typed your password, change it right away and turn on two-step sign-"
                  "in.",
        "pro": "Credential harvesting through a spoofed login portal (MITRE ATT&CK T1598.003, and "
               "T1566.002 when delivered as a phishing link). Many kits now run adversary-in-the-middle "
               "proxies that capture the session cookie and the MFA code too. In this message the tool "
               "flagged: {found}.\n"
               "Investigate: look up the URL and domain on VirusTotal without visiting them, check the "
               "domain's registration age and certificate, and search mail and proxy logs for other "
               "recipients and clicks.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Move users to phishing-resistant MFA (FIDO2 security keys or passkeys); codes and "
               "push prompts can be relayed.\n"
               "2. Block newly registered and look-alike domains at the email gateway, DNS filter or "
               "proxy.\n"
               "3. Send flagged mail to the quarantine/review mailbox; for confirmed phishing, save "
               "headers and IOCs, purge every copy, block the domain, and reset passwords and revoke "
               "sessions for anyone who entered credentials.\n"
               "4. Alert on impossible-travel and new-device sign-ins after a click.\n"
               "5. Train users to reach logins from bookmarks or the app, never from email links (NIST "
               "SP 800-50 Rev. 1).",
        "links": [
            {"label": "VirusTotal (search a URL or file hash)", "url": "https://www.virustotal.com/"},
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "impersonation": {
        "title": "Pretending to be someone you trust",
        "public": "Scammers pretend to be someone you trust: a company like PayPal or Amazon, your IT help "
                  "desk, your boss or a family member. Anyone can type any name on an email. In the message"
                  " you uploaded, our tool found the following: {found}. This is an attempt to borrow "
                  "someone else's trust so you don't question the request. Know that the name you see is "
                  "not proof of who sent it; the real address behind it is what matters.\n"
                  "Before you act, take a moment to:\n"
                  "1. Ask yourself: does the actual email address match the company or person?\n"
                  "2. Be extra careful if a \"boss\" or \"IT\" asks for money, gift cards or your password.\n"
                  "3. Check with them a different way: call a number you already have, or ask them in "
                  "person.",
        "pro": "Impersonation (MITRE ATT&CK T1656) delivered by phishing (T1566): display-name spoofing,"
               " look-alike sender domains and messages that fail sender authentication. In this message"
               " the tool flagged: {found}.\n"
               "Investigate: read the full headers (SPF, DKIM and DMARC results) and check whether the "
               "From, Return-Path and Reply-To domains align; look up the sending domain's age and the "
               "sending IP's reputation.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Publish DMARC for your own domains and move it to p=quarantine or p=reject.\n"
               "2. Turn on display-name / VIP impersonation protection for executives and IT in the "
               "email gateway.\n"
               "3. Add an \"External sender\" banner and flag look-alikes of your organisation's and key "
               "vendors' domains.\n"
               "4. Send authentication failures to the quarantine/review mailbox; for confirmed "
               "phishing, save headers and IOCs, purge every copy, block the sender and domain, and warn"
               " the targeted staff.\n"
               "5. Train staff to verify unusual requests out of band (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "deceptive_links": {
        "title": "Links that hide where they go",
        "public": "Scammers hide where a link really goes. A link can show one website and take you to "
                  "another, or use a look-alike name like paypa1.com, a short link, a string of numbers, or"
                  " a free website host. In the message you uploaded, our tool found the following: "
                  "{found}. This is an attempt to get you onto their page while you think you're somewhere "
                  "safe. Know that you never need to click a link in a message to take care of a real "
                  "account.\n"
                  "Before you click, take a moment to:\n"
                  "1. Ask yourself: was I expecting this, and is the address spelled exactly right?\n"
                  "2. Hover over the link (or press and hold on a phone) to see the real address, and don't"
                  " click if it looks odd.\n"
                  "3. Go to the company yourself by typing their official website or using their app.",
        "pro": "Malicious link delivery (MITRE ATT&CK T1566.002 Spearphishing Link) using obfuscation: "
               "typosquatting and homoglyphs, punycode, userinfo@host tricks, URL shorteners, raw IP "
               "addresses and free hosting. In this message the tool flagged: {found}.\n"
               "Investigate: expand short links and look up the URL and domain on VirusTotal without "
               "visiting them, and check the registration age; never resolve or fetch untrusted URLs "
               "outside a sandbox.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Turn on time-of-click URL protection (link rewriting) in the email gateway.\n"
               "2. Block or warn on newly registered domains, punycode look-alikes of your brand and "
               "raw-IP links at DNS or the proxy.\n"
               "3. Send messages with these links to the quarantine/review mailbox; for confirmed "
               "phishing, save headers and IOCs, purge every copy, block the domain and check proxy logs"
               " for clicks.\n"
               "4. Train users to inspect links before clicking (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "VirusTotal (search a URL or file hash)", "url": "https://www.virustotal.com/"},
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "attachment": {
        "title": "Surprise attachments",
        "public": "Scammers attach files that look normal, like an invoice, a shipping label, a voicemail "
                  "or a \"document to sign\", that can install harmful software when opened. In the message "
                  "you uploaded, our tool found the following: {found}. This is an attempt to get you to "
                  "run their program on your own device. Know that real companies rarely send surprise "
                  "attachments and never need you to \"enable content\" to read one.\n"
                  "Before you open it, take a moment to:\n"
                  "1. Ask yourself: was I expecting a file from this sender?\n"
                  "2. Never click \"Enable editing\" or \"Enable content\" on a file from an email.\n"
                  "3. Check with the sender a different way before opening it.",
        "pro": "Spearphishing attachment (MITRE ATT&CK T1566.001): macro-enabled documents, HTML "
               "smuggling, archives and disguised executables. In this message the tool flagged: "
               "{found}.\n"
               "Investigate: hash the file (SHA-256) and look the hash up on VirusTotal, and detonate it"
               " only in an isolated sandbox. Don't upload files that may contain someone's personal "
               "data.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Block high-risk attachment types at the gateway (.exe, .js, .iso, .lnk and macro-"
               "enabled Office files).\n"
               "2. Block Office macros in files from the internet by policy.\n"
               "3. Sandbox attachments before delivery and send suspicious ones to the quarantine/review"
               " mailbox; for confirmed malware, purge every copy, block the hash and check the "
               "endpoints that opened it.\n"
               "4. Train users never to enable content in emailed files (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "VirusTotal (search a URL or file hash)", "url": "https://www.virustotal.com/"},
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "payment_pressure": {
        "title": "Strange ways to pay",
        "public": "Scammers ask you to pay in ways that can't be undone: gift cards, cryptocurrency, wire "
                  "transfers, payment apps, or \"new\" bank details for a bill you already owe. In the "
                  "message you uploaded, our tool found the following: {found}. This is an attempt to get "
                  "money they can keep, because once it's sent it's almost impossible to get back. Know "
                  "that no real company, government office or boss will ask you to pay with gift cards or "
                  "crypto.\n"
                  "Before you pay, take a moment to:\n"
                  "1. Ask yourself: would this person or company really ask me to pay this way?\n"
                  "2. If payment details \"changed\", call the person or company on a number you already "
                  "have.\n"
                  "3. Already paid? Contact your bank or the gift card company right away and report it at "
                  "ReportFraud.ftc.gov.",
        "pro": "Financial theft (MITRE ATT&CK T1657), including business email compromise and payment-"
               "redirection fraud over irreversible payment rails. In this message the tool flagged: "
               "{found}.\n"
               "Investigate: check whether the sender's domain is a look-alike of a real vendor or "
               "executive, compare the remittance details with the records on file, and look for auto-"
               "forwarding rules on any mailbox that may be compromised.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Require out-of-band verification and dual approval for any change to payment details."
               "\n"
               "2. Flag messages that mention gift cards, crypto or wire changes, and send external ones"
               " to the quarantine/review mailbox.\n"
               "3. For confirmed fraud, call the bank immediately to try to recall the transfer, and "
               "report to IC3.\n"
               "4. Train finance and executive staff on BEC patterns (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "FBI IC3 (report fraud)", "url": "https://www.ic3.gov/"},
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "callback": {
        "title": "\"Call us now\" scams",
        "public": "Some scams don't want a click; they want a phone call. The message shows a \"support\" or "
                  "\"billing\" number, and the person who answers talks you into paying, sharing codes or "
                  "installing remote-control software. In the message you uploaded, our tool found the "
                  "following: {found}. This is an attempt to move you somewhere your email's protections "
                  "can't follow. Plenty of real emails include a phone number, so this alone isn't proof, "
                  "but know that a real company won't email you a surprise bill and ask you to call to "
                  "cancel it.\n"
                  "Before you call, take a moment to:\n"
                  "1. Ask yourself: do I recognize this charge or company at all?\n"
                  "2. Don't call the number in the message; use the one on the company's official website "
                  "or the back of your card.\n"
                  "3. Never let a caller install software on your device or take control of your computer.",
        "pro": "Callback phishing / telephone-oriented attack delivery (MITRE ATT&CK T1566.004 "
               "Spearphishing Voice). The email carries no link or attachment, so filters see little; "
               "the attack happens on the phone and often ends in remote-access tooling or a payment. In"
               " this message the tool flagged: {found}. Note: phone numbers alone are common in "
               "legitimate mail (4 of the 5 false alarms in the final test), so weigh this with the "
               "other indicators.\n"
               "Investigate: search the phone number in threat intelligence and public scam reports, and"
               " check endpoint logs for remote-access tools installed after the message arrived.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Block or alert on unapproved remote-access software (AnyDesk, TeamViewer and "
               "similar).\n"
               "2. Send messages that pair a phone number with invoice or renewal language to the "
               "quarantine/review mailbox.\n"
               "3. Publish your real help-desk number so users know which one to trust.\n"
               "4. Train users that \"call to cancel\" invoices are a known scam (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "fake_notice": {
        "title": "Fake bills, deliveries, tolls and bank alerts",
        "public": "Scammers copy everyday messages that everyone gets, like \"your payment failed\", \"your "
                  "package is on hold\", \"unpaid toll\" or \"suspicious charge on your card\". In the message "
                  "you uploaded, our tool found the following: {found}. This is an attempt to blend in with"
                  " real notices so you react without thinking. Know that you can always check the real "
                  "status yourself, without using the message.\n"
                  "Before you act, take a moment to:\n"
                  "1. Ask yourself: am I actually expecting a package, a bill or this toll?\n"
                  "2. Open the company's app or type their official website yourself to check.\n"
                  "3. For bank or card alerts, call the number on the back of your card.",
        "pro": "Pretext lures delivered by phishing and smishing (MITRE ATT&CK T1566): billing failures,"
               " delivery holds, toll notices and fake bank fraud alerts, built to blend into normal "
               "transactional traffic. In this message the tool flagged: {found}.\n"
               "Investigate: compare the sender and link domains with the brand's real domains, look the"
               " links up on VirusTotal, and check whether the same lure reached other users.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Flag brand names in messages whose sender or link domains don't belong to that brand."
               "\n"
               "2. Send look-alike transactional notices to the quarantine/review mailbox; purge and "
               "block confirmed campaigns across the organisation.\n"
               "3. Warn users about current lure themes (tolls, deliveries) when campaigns spike.\n"
               "4. Cover these lures in awareness training (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "VirusTotal (search a URL or file hash)", "url": "https://www.virustotal.com/"},
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "romance": {
        "title": "Romance and \"secret\" lures",
        "public": "Scammers pretend to want a relationship, a secret affair or a friendship, often out of "
                  "nowhere. They build trust first and ask for money, gifts or \"help\" later. In the message"
                  " you uploaded, our tool found the following: {found}. This is an attempt to use your "
                  "feelings to get past your guard. Know that someone you've only met online who asks for "
                  "money is almost always a scammer.\n"
                  "Before you reply, take a moment to:\n"
                  "1. Ask yourself: do I actually know this person in real life?\n"
                  "2. Never send money, gift cards or crypto to someone you haven't met in person.\n"
                  "3. Talk to someone you trust about it, and report it at ReportFraud.ftc.gov.",
        "pro": "Romance / confidence fraud lure (MITRE ATT&CK T1566; the FBI IC3 tracks it as "
               "confidence/romance fraud). It is a long con: rapport first and the financial request "
               "later, so single messages often look harmless. In this message the tool flagged: "
               "{found}.\n"
               "Investigate: check whether the message was mass-mailed (hidden recipients) and whether "
               "the sender's address or photos appear in scam reports.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Pair romance-lure detection with bulk-mail indicators (BCC, undisclosed recipients) "
               "to raise confidence.\n"
               "2. Send unsolicited bulk romance messages to the quarantine/review mailbox.\n"
               "3. Point affected users to support resources and IC3 reporting.\n"
               "4. Include romance and confidence scams in awareness training (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "FBI IC3 (report fraud)", "url": "https://www.ic3.gov/"},
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "mass_mail": {
        "title": "Sent to lots of people at once",
        "public": "Scammers send the same message to thousands of people at once and hide the list. If your"
                  " name isn't on the \"To\" line, or it says \"undisclosed recipients\", you were one of many."
                  " In the message you uploaded, our tool found the following: {found}. That's normal for a"
                  " newsletter, but it's a warning sign when the message claims to be personal or urgent. "
                  "Know that a real message about your own account is sent to you, by name.\n"
                  "Before you act, take a moment to:\n"
                  "1. Ask yourself: is this a newsletter I signed up for, or does it pretend to be just for"
                  " me?\n"
                  "2. Treat \"personal\" or urgent messages sent to a hidden list with extra caution.\n"
                  "3. Check any claim yourself through the company's official website or app.",
        "pro": "Bulk delivery indicators (hidden or missing To:, undisclosed recipients, large CC lists)"
               " consistent with campaign-style phishing (MITRE ATT&CK T1566). Weak alone, since "
               "legitimate newsletters do it; meaningful when paired with a lure or a link. In this "
               "message the tool flagged: {found}.\n"
               "Investigate: use message trace to find every recipient of the same message and whether "
               "anyone clicked or replied.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Score bulk indicators together with lures and links rather than alone.\n"
               "2. Send bulk external mail that also carries a lure to the quarantine/review mailbox; "
               "purge confirmed campaigns from every mailbox at once.\n"
               "3. Rate-limit or block senders that blast many internal recipients.\n"
               "4. Teach users what \"undisclosed recipients\" means (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "known_bad": {
        "title": "A known scam website",
        "public": "This message links to a website that is already on a public list of known phishing "
                  "sites. In the message you uploaded, our tool found the following: {found}. This is a "
                  "strong sign the message is a scam, because security researchers have already caught this"
                  " site stealing information. Know that being on this list means people have already been "
                  "tricked by it.\n"
                  "Take a moment to:\n"
                  "1. Don't visit the link, not even to \"check it out\".\n"
                  "2. Report the message as phishing in your email app, then delete it.\n"
                  "3. If you already visited it and typed anything, change that password and turn on two-"
                  "step sign-in.",
        "pro": "Indicator-of-compromise match: the domain is on a local copy of the OpenPhish community "
               "phishing feed (MITRE ATT&CK T1566). High-confidence evidence. In this message the tool "
               "flagged: {found}.\n"
               "Investigate: check proxy and DNS logs for anyone who visited the domain, and look it up "
               "on VirusTotal for related URLs and infrastructure.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Feed threat-intelligence domains into the email gateway, DNS filter and web proxy as "
               "block lists, refreshed daily.\n"
               "2. Quarantine any message that matches and purge it from every mailbox.\n"
               "3. For anyone who visited, reset credentials and revoke sessions, following your "
               "incident response plan (NIST SP 800-61 Rev. 3).\n"
               "4. Keep the feeds current: free feeds change without warning.",
        "links": [
            {"label": "OpenPhish", "url": "https://openphish.com/"},
            {"label": "VirusTotal (search a URL or file hash)", "url": "https://www.virustotal.com/"},
            {"label": "NIST SP 800-61 Rev. 3", "url": "https://csrc.nist.gov/pubs/sp/800/61/r3/final"},
        ],
    },
    "many_signs": {
        "title": "Many warning signs together",
        "public": "One warning sign can be an accident. Several different ones in the same message, like a "
                  "deadline plus a strange link plus a request for your password, is how scams usually "
                  "look. In the message you uploaded, our tool found the following: {found}. Each sign on "
                  "its own might be innocent, but together they paint a clear picture. Know that real "
                  "messages rarely stack this many red flags at once.\n"
                  "Take a moment to:\n"
                  "1. Read each warning sign listed above and ask whether it makes sense for this sender.\n"
                  "2. Don't click, reply or call anything in the message.\n"
                  "3. Report it as phishing in your email app, then delete it.",
        "pro": "Multiple independent indicators (NG-R015): three or more different rules fired, which "
               "sharply raises the likelihood of malicious intent and lowers the risk of a false alarm "
               "(MITRE ATT&CK T1566). In this message the tool flagged: {found}.\n"
               "Investigate: review each contributing finding, collect the IOCs (sender, domains, URLs, "
               "hashes) and trace other recipients.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Use multi-indicator scoring in gateway rules instead of single-signal blocks to keep "
               "false alarms down.\n"
               "2. Auto-quarantine high-score messages for review; purge and block confirmed campaigns.\n"
               "3. Feed confirmed IOCs back into your block lists.\n"
               "4. Use real multi-signal examples in awareness training (NIST SP 800-50 Rev. 1).",
        "links": [
            {"label": "NIST SP 800-50 Rev. 1", "url": "https://csrc.nist.gov/pubs/sp/800/50/r1/final"},
        ],
    },
    "ml_language": {
        "title": "Sounds like known scams",
        "public": "The overall wording of this message closely matches thousands of real scam emails, "
                  "with phrases like \"verify your account\", \"click below\" or \"your mailbox\". No "
                  "single sentence proves it, but taken together the message reads like a scam. Know that "
                  "wording alone isn't proof, so look at the other warning signs too.\n"
                  "Take a moment to:\n"
                  "1. Look at the other warning signs listed above.\n"
                  "2. Don't use links or phone numbers from the message; check with the company directly.\n"
                  "3. When in doubt, report it and delete it.",
        "pro": "NG-ML01: TF-IDF features (one- and two-word phrases) scored by a weighted vote of "
               "logistic regression (70%) and random forest (30%), flagged at 0.80 or higher (chosen on "
               "the tuning split; alone it raised 0 false alarms in the final test). It is a statistical"
               " signal (MITRE ATT&CK T1566) that adds coverage, while the rule findings carry the "
               "explanation. In this message the tool flagged: {found}.\n"
               "Investigate: treat the score as supporting evidence and confirm it with the headers, "
               "links and rule findings.\n"
               "Defend (for junior analysts and engineers):\n"
               "1. Combine ML scores with explainable rules rather than relying on either alone.\n"
               "2. Retrain on recent, de-duplicated phishing so the model keeps up with new wording, "
               "including AI-written phishing.\n"
               "3. Watch for drift: track false alarms and misses over time (NIST AI RMF).\n"
               "4. Send high-score messages to the quarantine/review mailbox rather than deleting them.",
        "links": [
            {"label": "NIST AI RMF", "url": "https://www.nist.gov/itl/ai-risk-management-framework"},
        ],
    },
}

RULE_TACTIC = {
    "NG-R001": "urgency", "NG-R002": "sensitive_info", "NG-R003": "impersonation",
    "NG-R004": "deceptive_links", "NG-R005": "deceptive_links", "NG-R006": "attachment",
    "NG-R007": "payment_pressure", "NG-R008": "payment_pressure", "NG-R009": "payment_pressure",
    "NG-R010": "impersonation", "NG-R011": "deceptive_links", "NG-R012": "deceptive_links",
    "NG-R013": "known_bad", "NG-R014": "callback", "NG-R015": "many_signs",
    "NG-R016": "fake_notice", "NG-R017": "deceptive_links", "NG-R018": "romance",
    "NG-R019": "fake_notice", "NG-R020": "fake_notice", "NG-R021": "fake_notice",
    "NG-R022": "mass_mail", "NG-R023": "mass_mail", "NG-R024": "impersonation",
    "NG-R025": "impersonation", "NG-R026": "credential_harvest", "NG-R027": "impersonation",
    "NG-R028": "impersonation", "NG-R029": "impersonation", "NG-R030": "impersonation",
    "NG-ML01": "ml_language",
}


def mitre_url(technique_id: str) -> str:
    """T1566 -> .../techniques/T1566/ ; T1566.002 -> .../techniques/T1566/002/"""
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def guidance(tier: str, findings: list) -> dict:
    """Recommended actions for the tier, plus one lesson per tactic found (in the order found)."""
    lessons, seen = [], {}
    for f in findings:
        tactic = RULE_TACTIC.get(f.rule_id)
        if not tactic:
            continue
        if tactic not in seen:
            seen[tactic] = {"tactic": tactic, **TACTICS[tactic], "rules": [], "found": [], "mitre": []}
            lessons.append(seen[tactic])
        if f.rule_id not in seen[tactic]["rules"]:
            seen[tactic]["rules"].append(f.rule_id)
        tid = str(getattr(f, "mitre_id", "") or "")
        if re.fullmatch(r"T\d{4}(\.\d{3})?", tid) and tid not in [m["id"] for m in seen[tactic]["mitre"]]:
            seen[tactic]["mitre"].append({"id": tid, "url": mitre_url(tid)})   # exact (sub-)technique page
        text = str(getattr(f, "matched_text", "") or "").strip()
        if text and text not in seen[tactic]["found"]:
            seen[tactic]["found"].append(text[:120])     # shown highlighted where a lesson says {found}
    return {"actions": ACTIONS.get(tier, _CAUTION), "lessons": lessons}


# --- NIST dial (Billy's dashboard design, Dec 24 2026) -------------------------------------
# NIST SP 800-30 Rev. 1: risk = likelihood x impact, both on a five-level scale.
# Likelihood comes from the tool's tier; impact comes from what the scam is after.
LEVELS = ["Very Low", "Low", "Moderate", "High", "Very High"]
TIER_LIKELIHOOD = {"NO WARNING SIGNS": 0, "VERY LOW": 0, "LOW": 1, "MODERATE": 2, "HIGH": 3, "CRITICAL": 4}
TACTIC_IMPACT = {                     # what the victim could lose
    "credential_harvest": 4, "payment_pressure": 4, "known_bad": 4,   # accounts or money
    "sensitive_info": 3, "attachment": 3,                             # identity data, malware
    "impersonation": 2, "callback": 2, "deceptive_links": 2, "fake_notice": 2, "romance": 2,
}
# SP 800-30 Rev. 1, Appendix I, Table I-2: rows = likelihood (Very Low..Very High),
# columns = impact (Very Low..Very High)
RISK_MATRIX = [
    [0, 0, 0, 1, 1],
    [0, 1, 1, 1, 2],
    [0, 1, 2, 2, 3],
    [0, 1, 2, 3, 4],
    [0, 1, 2, 3, 4],
]


def nist_risk(tier: str, lessons: list) -> dict:
    """Combine likelihood (tier) and impact (tactics found) into an SP 800-30 risk level."""
    likelihood = TIER_LIKELIHOOD.get(tier, 2)
    tactics = [l["tactic"] for l in lessons]
    impact = max([TACTIC_IMPACT.get(t, 1) for t in tactics], default=0)
    return {"level": LEVELS[RISK_MATRIX[likelihood][impact]],
            "likelihood": LEVELS[likelihood], "impact": LEVELS[impact]}
