# Phishing Email Investigation and Detection Engineering

A hands on analysis of three phishing samples, with endpoint detections built and tested in a home security operations lab.

Author: Manea Al-Shabrain
Date: July 2026
Prepared for: personal portfolio and study
Classification: educational, isolated lab use only

## 1. Executive summary

I looked at three phishing emails and took each one apart the way a SOC analyst would on a normal working day. The aim was not only to reach a verdict on each message, but to turn what I learned into detections and then prove that those detections actually work.

The three samples were chosen to be different from each other. The first was a real email that reached my own university inbox, an offer to join an IBM certified training program. The second was a document that carried a malicious macro. The third was a forged message pretending to come from an IT service desk. Between them they cover the three shapes phishing usually takes, a link that harvests data, an attachment that runs code, and a spoofed sender.

The most useful finding came from the first sample, because it looked the most harmless. Every automated control I checked passed it. Sender authentication passed, the domain was clean on VirusTotal, the link was clean on URLScan, and Google Safe Browsing had nothing to report. On paper the message looked fine. It was still a scam. The verdict only became clear once I read the content, worked out who was really behind it, and did some open source research on the operator. That gap, between what the tools say and what a message actually is, runs through the whole report.

On the detection side I wrote a small set of rules in Sigma, converted them to Splunk searches, and swept the environment for the indicators I had collected. I then ran a controlled test that reproduced the execution stage of a phishing attachment and watched the detections fire in Splunk. Getting there was not smooth. The detection came back empty at first, and tracing that failure led me to a broken log pipeline caused by a duplicate address on the network. Fixing it is part of the story, because a rule that never receives its data is worse than no rule at all.

## 2. Environment and method

The work was done inside an isolated home lab built on VirtualBox. Three virtual machines carried the load. A Windows Server acted as the domain controller and also ran Splunk Enterprise as the SIEM. A Windows 11 client ran Sysmon and forwarded its logs to Splunk, and it served as the machine where I detonated the test document. A Kali Linux box played the attacker, and later it hosted a simple web listener that stood in for a command and control server. The three machines sat on a private host only network with no path to the internet unless I deliberately added one.

For analysis I stayed with free and well known tools. I read headers with the MXToolbox analyzer and by hand. I pulled macros out of Office documents with olevba from the oletools package. I enriched indicators with VirusTotal, URLScan, WHOIS, and ordinary web searches. Everything that mattered was saved as a screenshot and filed next to the rules and reports, so a reviewer can follow each claim back to its evidence.

Safety shaped every step. I treated every sample as live malware. I kept the raw files as text, never opened them in a mail client, and defanged every indicator on sight so a link could not be clicked by reflex. Any hands on work with a live file happened inside a snapshot that I could roll back in one click. When Windows Defender flagged a real malware sample and refused to let me copy it, I took that as proof the sample was genuine and switched to a controlled test document instead.

## 3. The samples at a glance

| Sample | Type | Sender authentication | Verdict |
| Sample one | Link, data harvest | Passed and aligned | Malicious scam |
| Sample two | Attachment, macro | Not applicable | Malicious pattern |
| Sample three | Link, credential theft | Failed on all three checks | Malicious spoof |

## 4. Sample one, the fake IBM program

This is the message I care about most, because it looks the least threatening.

It arrived in my university mailbox with a subject line about an important IBM training and career program for students. It addressed me by my full name and student number, which already says something. Whoever sent it had a list of real student details. The sender was a person at a domain called knowledgechakra.com, and the whole message pushed toward a single button, an application form hosted on Google Forms.

The first thing I checked was authentication, and I expected the usual story, a forged sender that fails DMARC. Instead I got the opposite. SPF passed, DKIM passed, and DMARC passed, and all three lined up with the sending domain. The message genuinely came from knowledgechakra.com. It was not spoofed at all.

That is where many analysts would stop and mark it safe. The lesson I took from it is easy to say and easy to forget. Sender authentication tells you who sent a message. It says nothing about whether you can trust them. An attacker who sends from their own correctly configured domain will pass every one of those checks. So a passing result was not reassurance, it was a reason to look harder.

Reading the body made the intent clear. The email claimed an elite partnership with IBM, said the program was recognized by ISO, and dropped a wall of famous company logos to borrow their credibility. It listed a named group of other students as a supposed cohort, the kind of social proof designed to make a reader feel they are missing out. One entry in that list even contradicted itself on which university the student attended, the sort of careless mistake that comes from a copied template. And the only way to apply was an anonymous Google Form. No IBM address, no university portal.

I enriched the indicators next. VirusTotal reported the sending domain as clean, with zero detections out of ninety one engines. WHOIS showed the domain registered through GoDaddy and hidden behind a privacy service, with a subdomain that plainly named the operation. URLScan opened the form safely in a sandbox and revealed the page title, an IBM career readiness bootcamp powered by a company called Corizo. URLScan itself returned no classification, and Google Safe Browsing was clean, both for the same reason. The form lives on Google infrastructure, so it inherits Google reputation.

The last piece was open source research on Corizo, the operator the form pointed to. Reviews were mixed to negative. Some people called it an outright scam. It appears in write ups that warn students about fake internship and bootcamp schemes, and the company has published its own pages with titles like is Corizo legit, the kind of reputation management a business only bothers with when there are many complaints to bury.

Putting it together, the verdict was clear even though not one automated tool had raised a flag. This is a deceptive lead generation scheme that impersonates an IBM affiliation, targets students with details scraped from somewhere, and funnels them through a form toward a paid program. In attack terms it maps to phishing by link and phishing for information. What makes it worth writing up is the scoreboard. Four independent automated checks, sender authentication, VirusTotal, URLScan, and Safe Browsing, all passed it. The verdict came from reading, context, and research, which is exactly the part a human analyst is there to do.

One more point is worth making. The email named other real students from my university as its fake cohort, so this was not a single message aimed at me. It was a campaign against the whole student body using scraped data. The right response is to report it to the university so it can warn students and block the sender.

## 5. Sample two, the macro attachment

The second sample covers the attachment side of phishing, where opening a document runs code.

I first tried to work with a real macro document pulled from a public malware repository, a sample tied to a remote access trojan. Windows Defender kept catching it and blocking the copy, which was a useful reminder that the built in protection does its job, but it made the sample awkward to handle. Rather than fight the antivirus, I built a controlled test document that models the same behavior without carrying a real payload. This is standard practice in a detection lab. The macro runs automatically when the document opens and launches a hidden PowerShell process that reaches out to a web server inside my own lab. It looks and behaves like a real dropper to any tool that inspects it, but the worst it can do is fetch a file that is not there.

Static analysis with olevba read the macro without running it and sorted its findings into the categories that matter. It flagged the two automatic entry points, the routines that fire on open. It flagged the execution calls, the shell object and the PowerShell command line. And it pulled out the indicators on its own, the callback address, the port, and the file names involved. Read top to bottom, the output describes the classic chain. Open the document, the macro fires, it shells out to PowerShell, and PowerShell fetches the next stage. That chain is also exactly what one of my detections is built to catch, which set up the validation later.

## 6. Sample three, the spoofed login

The third sample is the mirror image of the first. Where sample one passed every check and was still bad, this one fails everything, which is what most people picture when they think of phishing.

It is a synthetic training message I put together to practice header work, built with reserved domains and documentation addresses so that nothing in it resolves or routes. The story it tells is a common one. An IT service desk warns that an unusual sign in was detected and that the account will be suspended within twenty four hours unless the reader verifies through a link. Urgency, authority, and fear, all in a few lines.

The headers give it away at once. SPF fails, there is no DKIM signature at all, and DMARC fails. The visible sender does not match the return path, and the reply address points somewhere different again, off to whoever set it up. Run through the same analyzer I used on the real sample, every authentication result comes back red. Side by side, the two link based samples make the point better than either could alone. One passed and was malicious, one failed and was malicious. The authentication result is a single signal, not the verdict.

## 7. Detection engineering

With the analysis done, I turned the indicators into detections.

I kept a single consolidated list of everything the three samples produced, the domains and the form from sample one, the PowerShell and callback behavior from sample two, and the spoofed sender from sample three. That list is what the rules draw from.

I wrote the rules in Sigma, the vendor neutral format, so that the logic lives in one place and can be converted to whatever platform is in front of me. I then converted them to Splunk searches, the same workflow I used in my earlier detection engineering project. The core of the set targets the stages my lab can actually see on the endpoint. One rule catches an Office application spawning a script interpreter, which is the moment a malicious macro runs. Another catches a connection out to the phishing infrastructure. A third catches a payload being written to a temporary folder.

I also ran the indicator list as a threat hunt. In a real incident, once you understand a phishing message, you sweep the rest of the estate to see whether anyone else touched the same domains. I searched all of the DNS activity in Splunk for the campaign domains and got zero results, which is the outcome you want. It says there was no other exposure. Even an empty result is worth capturing, because it answers a question the business will ask.

## 8. Validation and the troubleshooting that came with it

Writing a rule is easy. Proving it fires against the real behavior is the part that counts, and it is the part most projects skip.

To test the execution detection I went back to the controlled document on the Windows 11 client. The first time I opened it, Windows Defender scanned the macro as it loaded, recognized the malicious pattern, and shut Word down with a notice that malicious macros had been detected. That is a good outcome in its own right. It is the prevention layer doing its job, and it mirrors a finding from my previous project where a strong prevention control stopped an attack before the detection had anything to catch. The catch is that prevention erased the very evidence the detection depends on. No PowerShell started, so there was nothing in the logs to match.

To see the detection work I let the document run by turning off real time protection inside the snapshot, which is safe because the machine is isolated and the macro is harmless. The document ran, PowerShell started, and the Kali listener began logging requests. But the Splunk detection still came back empty, and that is where the real work started.

I did not guess. I checked the data. First I confirmed which machines were sending Sysmon logs, and only the Windows 11 client was. Then I searched for the PowerShell command line and found nothing. Then I listed the most recent process events and noticed that the newest one was three days old, from my earlier project. Nothing from that night had reached Splunk at all. That pointed at the pipeline rather than the rule. When I checked the addresses, the Windows 11 client was holding two addresses at once, and one of them was the same address the domain controller uses. The domain controller even reported its own address as a duplicate and had fallen back to a link local address. The forwarder had been shipping logs to the wrong place, in effect to the client itself, because of the address clash.

The fix was to remove the extra address from the client, recover the correct address on the server, and restart the forwarder. Once the pipeline was healthy the events flowed. I opened the document again and both detections lit up. The execution rule returned fifteen events showing Word spawning PowerShell with the exact command line, and the network rule returned fifteen events showing PowerShell connecting to the lab listener. The Kali log now showed the callback coming from the client correct address.

The lesson here is one I will keep. A detection that does not fire is often a data problem, not a logic problem. Before doubting the rule, confirm that the events are arriving. Checking the age of the newest event is a quick way to catch a dead pipeline.

## 9. What I took away

A few things stuck with me by the end.

Sender authentication is a starting point, not a verdict. Sample one passed every check and was a scam. Sample three failed every check and was a scam. The result narrows the question, it does not answer it.

A clean reputation is not the same as safe. Sitting on trusted infrastructure such as Google Forms lets a scam pass the reputation tools, because those tools measure the host, not the intent.

Prevention and detection are different layers, and they interact. Defender stopped the macro before my detection could see it. That is a win for defense in depth, and a reminder that a detection built around one stage can go blind when an earlier control succeeds.

Finally, detection engineering is as much about the data as the logic. The most valuable hour of this whole project went to tracing an empty result down to a duplicate address that had quietly broken log forwarding.

## 10. Recommendations

For a message like sample one, the response is not technical alone. Report it to the university security team, since the cohort list points to a wider campaign built on scraped student data. Block the sender domain and the form link at the mail gateway and the web proxy. Warn students directly, and make the point that a passing authentication result and a clean scanner do not make an offer real.

For the attachment case, the layered response holds up. Keep prevention strong so that most malicious documents never run, and keep the endpoint detection in place for the ones that slip through, because attackers do bypass antivirus. Isolate any host that runs a payload, and hunt for the persistence and callbacks that tend to follow.

For the spoofed login, the classic controls apply. Enforce DMARC so that forged senders are rejected, quarantine the message across mailboxes, and reset any credentials that were entered along with the sessions behind them.

## Appendix A. Indicators of compromise

All indicators are defanged so they cannot be opened by accident.

| Indicator | Type | Sample | Note |
| knowledgechakra[.]com | Domain | One | Authenticated scam sender, clean on VirusTotal |
| deepthi@knowledgechakra[.]com | Sender | One | Passed SPF, DKIM, and DMARC |
| forms[.]gle/WVXNvzbGcicptQi6A | URL | One | Google Form used to harvest data |
| Corizo | Operator | One | Named on the form, tied to fake bootcamp complaints |
| it-servicedesk[.]example | Domain | Three | Spoofed sender, synthetic |
| sso-account-security[.]example | Domain | Three | Return path and reply target, synthetic |
| 192.168.10.30 port 8080 | Host | Two | Lab listener used for the callback test |

## Appendix B. Technique mapping

| Technique | Identifier |
| Phishing, spearphishing link | T1566.002 |
| Phishing for information | T1598 |
| User execution, malicious file | T1204.002 |
| Command and scripting interpreter, PowerShell | T1059.001 |
| Ingress tool transfer | T1105 |

## Appendix C. Validation results

| Detection | What it caught | Result |
| Office spawns PowerShell | Word launching PowerShell from the macro | Fired, fifteen events |
| Connection to phishing host | PowerShell reaching the lab listener | Fired, fifteen events |
| Indicator sweep | Any host contacting the campaign domains | Zero results, no other exposure |
| Prevention layer | Defender scanning the macro on open | Blocked the document before it ran |
