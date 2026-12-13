# What medium-size companies need before they buy an AI security product (as of 2 Dec 2026)

How to read the labels:
- **[V]** = paid for or published by a company that sells something related. Treat as biased.
- **[S]** = seen only in a search summary. The page itself was not opened.
- **[Page]** = the page was opened and read.
- Page reads used an automated reader, so check exact wording before quoting.
- "Mid-size" means different things in different surveys. The size is stated where known.

## Which AI platforms do mid-size companies use?

### Takeaway
At 1,000-4,999 employees, Microsoft Copilot, Gemini and ChatGPT each reach over 70% of companies. Most companies use several platforms, so a product that covers only one cloud misses much of the AI. Evidence on agent platforms is weaker, and no ServiceNow figure was found.

### Cited Findings
- **Best size match (21-24 July 2026, 500 US managers at firms with 1,000-4,999 employees):** approved or in active use: Microsoft Copilot 82%, Gemini 74%, ChatGPT Enterprise 72%. Claude was not reported for this size. Margin about ±4 points. [Page] — [Morning Consult](https://morningconsult.com/articles/state-of-enterprise-ai)
- Same survey, 5,000+ employees (n=500): Copilot 73%, Gemini 47%, ChatGPT Enterprise 44%, Claude 20%. [Page] — [Morning Consult](https://morningconsult.com/articles/state-of-enterprise-ai)
- Same survey, 1,000-4,999: only 31% run one main platform; 49% may replace a main platform within 12 months; 84% expect to spend more with current AI suppliers. [Page] — [Morning Consult](https://morningconsult.com/articles/state-of-enterprise-ai)
- **Payment data, Oct 2026 (over 85,000 US businesses on Ramp):** 56.8% pay for AI; mid-market 66.7%, above SMB 63.2% and enterprise 59.0%. All sizes: Anthropic 44.8%, OpenAI 40.6%. Median spend $16.32 per employee per month. Google is not in the vendor table, free use is not counted, and Ramp customers are not a random sample. [Page] [V: Ramp sells spend tools] — [Ramp AI Index](https://ramp.com/data/ai-index)
- The Ramp and Morning Consult numbers disagree sharply on Claude. They measure different things: card payments by Ramp customers versus managers' answers. Do not merge them. — [Ramp](https://ramp.com/data/ai-index); [Morning Consult](https://morningconsult.com/articles/state-of-enterprise-ai)
- **Agent platforms, Oct-Nov 2026 (100 people; 41% at firms with 100-500 staff, 24% at 501-5,000; self-selected):** OpenAI tools 61%, Claude agent tools 47%, Microsoft AI Foundry/Copilot Studio 40%, Google's agent platform 25%, in-house 23%, Agentforce and similar 13%. 65% use two or more. Bedrock and ServiceNow not reported. [Page] — [VentureBeat](https://venturebeat.com/vb-pulse-agentic-orchestration-report-october-2026)
- Other VentureBeat waves give very different numbers: Microsoft 19% in one and 70% (75 of 107) in another; Bedrock Agents 9% and 13%. Small samples make this unstable. [S] — [VentureBeat](https://venturebeat.com/vb-pulse-agentic-orchestration-report)
- **Coding tools (May-July 2026, 15,000+ professional developers):** Claude Code use reached 39%; GitHub Copilot fell to 21%. A separate measure names Claude Code as the most-used tool for 31%. No company-size split or Cursor figure was found. [S] [V: JetBrains sells coding tools] — [JetBrains](https://blog.jetbrains.com/research/2026/08/ai-coding-agent-adoption-2026/)
- **What companies miss (Aug 2026 network traffic, 43,000+ North American organizations):** 15.2% connected to more than ten AI suppliers, while only 0.5% of surveyed IT staff said so. The typical organization connected to five. [Page] [V: DNSFilter] — [Help Net Security](https://www.helpnetsecurity.com/?p=390247)
- **Oct 2026 publication (400 US security decision-makers, 1,000+ employees, all already using mobile security or device management):** staff use 27 AI apps on average. [Page] [V status not checked: ZK Research, quoted by its founder] — [Network World](https://www.networkworld.com/article/4239759/midmarket-ai-gap-small-it-teams-are-being-asked-to-do-enterprise-sized-jobs.html)
- **2025 only (older):** RSM mid-market survey: ChatGPT 75%, Copilot 43%, Gemini 35%. [S] — [RSM](https://rsmus.com/insights/services/digital-transformation/rsm-middle-market-ai-survey-2025/thank-you.html)
- **March 2026 (1,030 mid-market respondents):** about 86% have AI in operations; about 36% have it fully embedded. [S] — [RSM](https://rsmus.com/newsroom/2026/rsm-survey-middle-market-embraced-ai-now-comes-hard-part.html)

### Inferences
- Coverage most likely to matter first: Microsoft 365 Copilot and Copilot Studio, ChatGPT, Claude, Gemini, coding tools and connected apps. Bedrock, Foundry and Vertex matter where the company builds its own AI.
- A product that reads only AWS and Azure can find built AI, but likely misses the employee AI that most surveys say is the bigger blind spot.

### Gaps
- No trustworthy 2026 figure for ServiceNow AI, Vertex alone, Foundry alone, or Copilot Studio alone at 500-5,000 employees.
- No Claude figure for 1,000-4,999 employees. No split of paid ChatGPT Team versus Enterprise.
- Most data is US only.

## What are they worried about, what has gone wrong, and who pays?

### Takeaway
The main fears are staff putting private data into AI and agents having too much access. Reported incidents are common, but the numbers vary from 20% to 86% because surveys define them differently. Money is moving to AI security, but ownership is split.

### Cited Findings
**Worries**
- 100 CISOs at firms with 1,000+ employees (2026): staff leaking data 47%; agents exceeding permissions or being taken over 46%; prompt injection or leaks through AI apps 29%. 63% say security slows some AI adoption. [Page] [V: a16z invests in security] — [a16z](https://a16z.com/the-new-security-agenda/)
- 1,000 US mid-market IT leaders (published 9 Apr 2026; size range not given): 46% extremely worried about staff sharing sensitive data. [Page] [V: Freshworks] — [Freshworks](https://www.freshworks.com/theworks/employee-experience/shadow-ai-survey-results)
- 150 IT and security leaders (Jan 2026): data leakage 83%, too much access 80%. [Page] [V: Okta] — [Okta](https://www.okta.com/newsroom/articles/enterprise-buyer-survey-ai-agent-security/)

**Incidents (do not average these)**
- Mid-market, 200-5,000 employees, 401 US IT leaders (2026): 42% confirmed AI security incident or data exposure in 12 months; 31% more had a near miss. [S, full page blocked] [V: Netrio sells managed IT] — [VMblog](https://vmblog.com/news/netrio-survey-finds-mid-market-ai-adoption-is-widespread-but-readiness-and-governance-gaps-remain/)
- Freshworks mid-market: 86% had at least one "negative incident" from unapproved AI. This is a wider term than "breach". [Page] [V] — [Freshworks](https://www.freshworks.com/theworks/employee-experience/shadow-ai-survey-results)
- DNSFilter, 400 North American IT/security staff, 150-5,000 employees (June 2026; size and month are [S]): 46.1% found an unapproved AI tool connected to Google, Microsoft or single sign-on; 20.1% had an incident from it. [Page] [V] — [Help Net Security](https://www.helpnetsecurity.com/?p=390247); [Cybersecurity Dive](https://www.cybersecuritydive.com/news/ai-security-governance-spending-dnsfilter/873725/)
- Gravitee, 900 UK/US tech leaders, 250+ employees (8-19 Oct 2026): 51.7% had a **confirmed or suspected** agent incident; only 57.1% of an average firm's agents are monitored and secured. 92.5% feel confident in visibility. [PDF read] [V] — [Gravitee](https://a.storyblok.com/f/291065726298681/x/0c9e5fc96a/the-state-of-ai-agent-security-2026_-october-update.pdf)
- IBM 2026 (602 breached organizations, Mar 2025-Feb 2026): average breach about $5M; shadow AI in 43% of security incidents; 92% of those attacked through AI lacked proper access control. These are breached firms only. [Page, news report] [V: IBM sells security] — [Cybersecurity Dive](https://www.cybersecuritydive.com/news/data-breach-costs-ai-governance-ibm/826463/)

**Inventory and governance**
- Protiviti (Feb 2026, n=863; medium = $100M-$5B revenue, not headcount): 39% have a formal framework; only 32% have full visibility, so 68% do not. [PDF read] [V: consultancy] — [Protiviti](https://www.protiviti.com/sites/default/files/2026-05/aipulse26-vol4-survey-booklet-0426-na-en-protiviti.pdf)
- RSM mid-market (Q1 2026, 501 US firms [S for sample]): 35% use governance frameworks; 44% have defined roles; 51% train staff. [Page] [V: consultancy] — [RSM](https://rsmus.com/middle-market/cybersecurity-mmbi/artificial-intelligence.html)
- IANS (Aug 2026, 113 CISOs): 60% keep a register of approved AI tools, but only 23% recheck it. 61% align to NIST AI RMF. [Page] — [IANS](https://www.ians.com/blog/ians-research/ai-governance-is-advancing-while-the-attack-surface-expands)
- CSA with Strata (Feb 2026): 21% keep a real-time agent registry. CSA with Token Security (418 people, Jan 2026): 82% have unknown agents. [S] [V] — [CSA/Strata](https://cloudsecurityalliance.org/press-releases/2026/02/05/cloud-security-alliance-strata-survey-finds-that-enterprises-are-in-time-to-trust-phase-as-they-build-ai-autonomy-foundations); [CSA/Token](https://cloudsecurityalliance.org/press-releases/2026/04/21/new-cloud-security-alliance-survey-reveals-82-of-enterprises-have-unknown-ai-agents-in-their-environments)
- ZK Research (1,000+ employees): 98% have an AI policy, but only 47% enforce it with AI-aware tools; 35% are ready to produce an auditable inventory. [Page] — [Network World](https://www.networkworld.com/article/4239759/midmarket-ai-gap-small-it-teams-are-being-asked-to-do-enterprise-sized-jobs.html)

**Budget and buyer**
- DNSFilter: 74.5% have a larger security budget; 40.3% would put the next dollar into AI security and governance, versus 25.5% cloud security. [Page] [V] — [Help Net Security](https://www.helpnetsecurity.com/?p=390247)
- ZK: AI governance, visibility and compliance take 19% of 2026 security budgets on average. Self-reported; seems high and was not independently confirmed. [Page] — [Network World](https://www.networkworld.com/article/4239759/midmarket-ai-gap-small-it-teams-are-being-asked-to-do-enterprise-sized-jobs.html)
- IANS/Artico (500+ security executives, 2026): security budgets grew 5% on average. [S] — [TechTarget](https://www.techtarget.com/cybersecurity/news/366650512/Cyber-budgets-flatline-as-CISOs-shift-new-spending-to-AI)
- These budget results conflict in tone: "most budgets are bigger" versus "growth is small". Both can be true. — [Help Net Security](https://www.helpnetsecurity.com/?p=390247); [TechTarget](https://www.techtarget.com/cybersecurity/news/366650512/Cyber-budgets-flatline-as-CISOs-shift-new-spending-to-AI)
- a16z: in the next 12 months, 45% plan to buy or upgrade agent security; 38% AI usage and governance. [Page] [V] — [a16z](https://a16z.com/the-new-security-agenda/)
- Freshworks mid-market: 33% say IT or security clearly owns AI governance; 9% have no clear owner. [Page] [V] — [Freshworks](https://www.freshworks.com/theworks/employee-experience/shadow-ai-survey-results)
- Pentera (300 US CISOs, **3,000+** employees, 2026): 56% share AI security ownership; 20% security alone; 16% IT. Only 11% use purpose-built AI security tools; 64% are evaluating. Only 17% call budget an obstacle; 50% cite missing expertise. [Page via Corsica] [V] — [Corsica](https://corsicatech.com/blog/what-the-ai-security-exposure-benchmark-2026-reveals-about-your-risk-💡/)

### Inferences
- Likely mid-size buyer: head of IT or security, or a CISO where there is one. Compliance, legal and finance influence the deal. No survey proved this exact buying group.
- The strongest pitch is "we will show you what you have", because inventory is commonly claimed and rarely kept fresh.

### Gaps
- No reliable AI-security budget in dollars for 500-5,000 employees.
- No independent incident rate for this size. Nearly all incident surveys are by sellers.
- No direct 2026 count of security staff by company size was found.

## What do they need before they buy (price, setup, integrations, trust, reports)?

### Takeaway
Public AI security prices suit large firms: Noma lists $200,000 a year. Buyers want proof in their own systems, finished work instead of more alerts, and trust papers such as SOC 2. Evidence for a precise ranked list of mid-size buying criteria is thin.

### Cited Findings
**Price**

| Product | Public price | What it covers | Source and check |
|---|---|---|---|
| Noma, AWS Marketplace | $200,000 / 12 months | One "Noma Platform" unit, not defined; private offers possible; 0 ratings | [AWS](https://aws.amazon.com/marketplace/pp/prodview-kd2qklag2zzym) [Page, 2 Dec 2026] |
| Noma through AWS Security Hub Extended | $130 per resource/month, minimum 125 | AI posture and discovery | [AWS](https://aws.amazon.com/security-hub/pricing/) [Page] |
| Zenity through Security Hub Extended | $130 per resource/month; $16 per million tokens for runtime protection | Posture/red team; runtime. Agents, threads and connected resources count [S] | [AWS](https://aws.amazon.com/security-hub/pricing/) [Page] |
| Wiz Essential | $24,000 / 12 months per 100 workloads | Cloud security | [AWS](https://aws.amazon.com/marketplace/pp/prodview-ibgbkrqusncsm) [Page] |
| Wiz Advanced | $38,000 / 12 months per 100 workloads | Cloud security; sensor, code, defend cost extra | [AWS](https://aws.amazon.com/marketplace/pp/prodview-ibgbkrqusncsm) [Page] |
| Varonis AI security bundle | $50,000 | Contract length and unit not checked | [AWS search result](https://aws.amazon.com/marketplace/pp/prodview-73nv2hf2hcfzg) [S; exact listing URL not verified] |
| Microsoft Agent 365 | $15 per user/month; included in E7 at $99 | Agent control across platforms; available 1 May 2026 | [Microsoft](https://techcommunity.microsoft.com/blog/microsoft_365blog/microsoft-365-e7-and-agent-365-are-now-generally-available/4516295) [Page] |

- What buyers actually pay, per Vendr: Wiz median $154,381 (72 deals) on one page and $111,500 (undated) on another; Orca $97,500 (57 purchases); Vanta $20,000 (333 purchases). Vendr pages blocked direct reading; dates unclear. [S] — [Wiz](https://vendr.com/marketplace/wiz); [Wiz guide](https://vendr.com/buyer-guides/wiz); [Orca](https://www.vendr.com/marketplace/orca-security); [Vanta](https://www.vendr.com/marketplace/vanta)
- A search summary matched Wiz Essential to $58,500. The opened page gives $24,000; $58,500 is Wiz Code. Use the page. — [AWS](https://aws.amazon.com/marketplace/pp/prodview-ibgbkrqusncsm)

**Buying behavior**
- a16z (n=100, 1,000+ employees): 44% first check their existing security platform; 21% start with an AI-native supplier; 47% would pick a startup to fill a gap. They want proof-of-concept results, safe actions and less follow-up work. 70% want a retest to prove fixes; 67% validated attack paths; 57% automatic fixes or tickets. [Page] [V] — [a16z](https://a16z.com/the-new-security-agenda/)
- Freshworks: 72% of mid-market IT leaders say tools built for large enterprises are too complex or heavy (about older IT platforms, not AI security only). [Page] [V] — [Freshworks](https://www.freshworks.com/theworks/employee-experience/shadow-ai-survey-results)

**Trust and access requirements**
- Vertice (Q3 2026, preliminary): 45.3% of AI suppliers hold SOC 2 and 46.4% ISO 27001; for security suppliers 66.6% and 64.4%. This shows supply, not what buyers require. [Page] [V] — [Vertice](https://www.vertice.one/insights/supplier-compliance-rates)
- eSecurityPlanet (June 2026): SOC 2 is common in RFPs and reviews, and buyers tell Type I from Type II. [S] — [eSecurityPlanet](https://www.esecurityplanet.com/compliance/soc-2-compliance-is-reshaping-enterprise-procurement/)
- 68% of RFPs reportedly require MFA and SSO in the base plan. Method unknown and data is 2025; weak. [S] [V] — [Software Finder](https://softwarefinder.com/resources/saas-security-report-2025)
- G2 (2026, 1,000+ buyers): 50% name IT security review as the top delay after selection for enterprise buyers. [S] [V] — [G2](https://sell.g2.com/2026-buyer-behavior-report?hsLang=fr)
- Okta (n=150): 98% will weigh agent controls at renewal to some degree; just 17% call it a significant requirement. [Page] [V] — [Okta](https://www.okta.com/newsroom/articles/enterprise-buyer-survey-ai-agent-security/)

**Managed service providers (MSP/MSSP)**
- 85% of organizations with 1,000-2,000 staff rely on MSPs for security (**2025**, total n=2,000); 52% want help with tool and supplier sprawl. [Page] [V: Barracuda sells through MSPs] — [ITPro](https://www.itpro.com/security/msps-emerge-as-key-security-partners-for-mid-market-enterprises)
- Pentera (3,000+ employees): only 6% give AI security ownership to a third party. So using an MSP does not mean the MSP owns AI security. [Page] [V] — [Corsica](https://corsicatech.com/blog/what-the-ai-security-exposure-benchmark-2026-reveals-about-your-risk-💡/)

**Rules and insurance**
- EU AI Act delay: Parliament adopted the text 16 June 2026. High-risk duties start 2 Dec 2027 for stand-alone systems and 2 Aug 2028 for those inside regulated products. Some SME relief was extended to somewhat larger firms. [PDF read] — [European Parliament](https://oeil.europarl.europa.eu/oeil/en/procedure-document-summary/pdf?id=1905596)
- Law firm says the change is published and in force. Exact adoption dates differ between sources; the Official Journal was not checked. [S] — [Orrick](https://www.orrick.com/en/Insights/2026/07/EU-AI-Act-Update-Digital-Omnibus-Finalizes-8-Compliance-Changes)
- Insurance (17 Aug 2026): three general-liability AI exclusions exist (CG 40 47, CG 40 48, CG 35 08). Suggested underwriting questions: written AI policy, who approves AI, which functions use it, how output is reviewed, privacy safeguards, board oversight, past claims, third-party suppliers and contracts. These concern liability insurance, not proven standard cyber forms. [Page] — [Insurance Journal](https://www.insurancejournal.com/magazines/mag-features/2026/08/17/881424.htm)
- An IAPP interviewee could not confirm AI governance is a standard deciding factor; it is a direction. [S] — [IAPP](https://iapp.org/news/a/how-ai-liability-risks-are-challenging-the-insurance-landscape)
- WTW (Aug 2026): cyber insurers have generally avoided broad AI exclusions. [S] — [WTW](https://www.wtwco.com/en-us/insights/2026/08/willis-launches-ai-endorsement-for-cyber-policies)

### Inferences
- Noma's minimum works out to 125 x $130 x 12 = **$195,000 a year**, close to its $200,000 listing.
- Agent 365 for 1,000 users would list at 1,000 x $15 x 12 = **$180,000 a year**, if every user needs a license. That may not be true.
- Vanta ($20,000) and Wiz Essential ($24,000) hint at a mid-size price zone of about $20,000-$60,000. This is a judgment, not a measured willingness to pay.
- Insurance and EU rules help sell an evidence report. The EU delay weakens "buy now or be fined". NIST AI RMF has the best adoption evidence (61% in a small CISO survey).
- Sensible must-have list, based on judgment: SSO/SAML, read-only setup, SOC 2 Type II, Jira/ServiceNow/Teams/Slack tickets or alerts, an exportable inventory, NIST AI RMF report. Next: SCIM, SIEM export, EU data region, MSP multi-customer view, ISO 42001 mapping.

### Gaps
- **Not verified:** percentages of mid-size buyers requiring SAML, SCIM, data residency, read-only setup, SIEM, Slack/Teams, Jira or ServiceNow.
- **Not verified:** any ISO 42001 purchase-requirement percentage or acceptable days to first value.
- No real 2026 cyber insurance form with AI questions was opened. At-Bay's June 2026 form surfaced, but its AI content was not checked.
- Azure Marketplace prices were not found.

## What do buyers complain about?

### Takeaway
For cloud security tools, recurring complaints are price, complexity and learning time. For dedicated AI security tools, there are too few public reviews to make a fair judgment.

### Cited Findings
- **Price:** a Gartner reviewer names price as a main dislike of Wiz; an AWS reviewer says it can block smaller organizations; G2 notes a complex price model. [S] — [Gartner](https://www.gartner.com/reviews/market/cloud-native-application-protection-platforms/vendor/wiz/product/wiz-703120040); [AWS](https://aws.amazon.com/marketplace/reviews/reviews-list/prodview-ibgbkrqusncsm?page=3); [G2](https://g2.com/products/wiz-wiz/reviews?page=2)
- **Effort:** reviewers mention a steep learning curve and a screen so dense it takes months to master. [S] — [Gartner](https://www.gartner.com/reviews/market/cloud-native-application-protection-platforms/vendor/wiz/product/wiz-703120040); [G2](https://g2.com/products/wiz-wiz/reviews?page=2)
- **Coverage and data:** AWS reviewers say results depend on good, current connections; they want better trend history and dashboards. [Page] — [AWS](https://aws.amazon.com/marketplace/pp/prodview-ibgbkrqusncsm)
- **Balance:** Wiz is well liked: 4.7 of 5 from 1,020 ratings on AWS. Complaints are not the majority view. [Page] — [AWS](https://aws.amazon.com/marketplace/pp/prodview-ibgbkrqusncsm)
- **Dedicated AI tools:** Noma has 0 AWS ratings; PeerSpot shows 0 reviews for both Noma and Zenity. PeerSpot's text on speed, navigation and documentation is not backed by visible reviews. [Page] — [AWS](https://aws.amazon.com/marketplace/pp/prodview-kd2qklag2zzym); [PeerSpot](https://www.peerspot.com/products/comparisons/noma-security_vs_zenity)
- **Too many tools:** DNSFilter: 61.5% cannot confirm every security tool is set up properly; 61.8% cannot confirm every tool is watched. [Page] [V] — [Help Net Security](https://www.helpnetsecurity.com/?p=390247)

### Inferences
- A short list of proven problems with clear fixes is safer than a long alert list. This fits a16z buyer wishes, but no public review data proves AI security tools are noisy.

### Gaps
- No usable Reddit evidence or false-positive rates were found. Customer interviews are needed.
- Dated reviewer-by-reviewer evidence was blocked on Gartner.
