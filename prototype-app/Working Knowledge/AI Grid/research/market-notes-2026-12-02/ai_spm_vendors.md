# AI-SPM and AI inventory/governance vendors (research date 2 Dec 2026)

How to read the labels:
- [DOC] = vendor product documentation that I opened.
- [VENDOR] = vendor marketing page or press release that I opened.
- [PRESS] = news article that I opened.
- [SEARCH] = taken from a search-engine summary; I did not open the page, or it blocked me. Treat as weaker. Some [SEARCH] items quote a vendor page.

Short words used: AI-SPM = checking AI resources for unsafe settings. CNAPP = all-in-one cloud security suite. MCP = the standard way agents connect to tools. AI-BOM = parts list of an AI system. Posture = settings checks, with nothing watched live.

## Vendor capability comparison: what is offered and which platforms are discovered

### Takeaway
All reviewed specialists and suites now say they discover agents, and many also cover agents on laptops and MCP servers. A product limited to cloud settings on AWS, Azure and Copilot Studio is narrower than most of them, mainly on laptops, other SaaS agents, Google Cloud and live protection.

### Cited Findings

**Summary table** (sources are in the bullets below; "?" = not verified, not "no")

| Vendor | Cloud AI | SaaS agents | Laptop / coding agents | MCP | Live blocking | AI-BOM |
|---|---|---|---|---|---|---|
| Microsoft Agent 365 + Defender | Foundry; Bedrock Classic + AgentCore, Vertex via manual sync | Copilot Studio, M365, Agentforce, Genie, Claude Managed Agents, Oracle, Snowflake | Yes | Yes | Yes | Yes, but in Defender CSPM |
| AWS native | Bedrock, AgentCore, SageMaker | No evidence found | ? | AgentCore Gateway | Separate controls | ? |
| Wiz (Google) | Bedrock, SageMaker, AgentCore, Gemini platform | Copilot Studio, Agentforce, Databricks | IDE extensions, coding tools | ? | Yes (claim) | Yes |
| Palo Alto Prisma AIRS | Bedrock Agents, Foundry; Vertex in AI-SPM | Copilot Studio red-team only confirmed | ? | ? | Bedrock agents and API | ? |
| SentinelOne | "cloud providers", unnamed | Agentforce, Copilot Studio, ChatGPT agents, Claude managed agents | Yes | Yes | Yes (early access) | ? |
| CrowdStrike | ? | Claude Cowork | ? | ? | Yes (Guardian) | ? |
| Cisco AI Defense + Astrix | AWS, Azure, GCP | ? | Endpoints | Claimed by third parties | Claimed by third parties | Claimed by third parties |
| Orca | Azure OpenAI, Bedrock, SageMaker, Vertex | None on page | Code repos | Not on page | ? | Yes |
| Noma | Bedrock, Foundry, Databricks | Copilot Studio, Agentforce, ServiceNow | Claude Code, Cursor, Copilot, Codex, Windsurf | Yes | Yes | ? |
| Zenity | Bedrock/AgentCore, Foundry, Vertex | Copilot Studio, M365, Agentforce, ServiceNow, ChatGPT Ent., Claude Ent. | Copilot, Cursor, Claude Desktop | Yes | Yes | ? |
| Geordie | Bedrock, Foundry, Databricks | Microsoft Copilot, Agentforce, Power Automate, n8n, OpenAI | Claude, Cursor, GitHub Copilot | ? | Yes (Beam) | ? |
| Credo AI | Connectors disputed | ? | ? | ? | No as of 15 Jul 2026 | ? |

**Microsoft**
- [DOC, 18 May 2026, updated 17 Jun] The paid Defender CSPM plan covers Azure OpenAI, Foundry, Azure ML, Bedrock and Vertex. It gives an AI-BOM, recommendations, attack paths and code (IaC) checks. Agent discovery was labelled Preview — [Learn](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-security-posture)
- [DOC] From 1 Jul 2026, agent-level discovery, posture and threat detection need Agent 365. Tenants without it lose them. Defender CSPM still finds Foundry accounts and projects. Third-party agents are no longer found by Defender for Cloud connectors. One exception: Copilot Studio real-time protection through Defender for Cloud Apps is unchanged — [Learn](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/transition-agent-security-to-agent-365)
- [VENDOR, 1 May 2026] Agent 365 reached GA at $15/user/month, or inside M365 E7. A licence covers a person who manages, sponsors or uses agents — [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/05/01/microsoft-agent-365-now-generally-available-expands-capabilities-and-integrations/)
- [DOC, 5 Nov 2026] Agent 365 connects to Bedrock Agents Classic + AgentCore, Vertex, Agentforce, Databricks Genie, Claude Managed Agents, Oracle and Snowflake Cortex. Read-only, with an optional delete permission — [Learn](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/connected-platforms)
- [DOC, same page] Documented weak points: sync is MANUAL only; removed agents may stay listed; every connector needs a stored key (no role assumption or keyless login); private networks must allow fixed Microsoft IPs. **These are concrete openings for a read-only, scheduled, role-based competitor** — [Learn](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/connected-platforms)
- [DOC, 3 Nov 2026] Defender's agent inventory covers Copilot Studio, Foundry, M365, synced third-party and local endpoint agents. It shows risk level, tools, MCP servers, identities, recommendations, alerts and attack-surface links. In GCC: inventory only — [Learn](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-inventory)
- [DOC, 26 Oct 2026] Microsoft gives only EXAMPLE risk indicators (weak instructions, indirect prompt-injection exposure, privileged write access and so on). No full list or count. Indicators vary by platform — [Learn](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-risk-assessment)
- [SEARCH] Entra Agent ID is reported GA around April 2026. The core identity is for all Entra customers; security features (Conditional Access and similar) need Agent 365. Not checked on Learn; sources differ on details — [techjack](https://techjacksolutions.com/ai-tools/microsoft/microsoft-agent-platform-prerequisites/), [samexpert](https://samexpert.com/entra-id-licensing-guide/)

**AWS**
- [DOC] The AI Security Best Practices standard v1.0.0 has 31 controls: 1 Bedrock, 7 AgentCore, 23 SageMaker (counted from the list). No Bedrock guardrail, Bedrock agent-tool, IAM over-permission or attack-path control is on the list — [AWS docs](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-ai-security.md). Announced 30 Jun 2026 — [AWS](https://aws.amazon.com/about-aws/whats-new/2026/06/aws-security-hub-cspm-ai-security/) [SEARCH]
- [DOC] Security Hub Essentials lists AI inventory, exposure findings, resource graphs and Security Hub CSPM — [AWS pricing](https://aws.amazon.com/security-hub/pricing/)
- [SEARCH] AWS Agent Registry went GA 31 Aug 2026 — [AWS release notes](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/release-notes.html). Once turned on, it auto-lists AgentCore Runtimes and Gateways across an AWS Organization. Others need manual or URL registration, per [QueryNow, 10 Nov 2026](https://www.querynow.com/blog/microsoft-aws-google-agent-registry-none-sees-all-your-agents-275604) [third party, opened]. A search summary of an AWS blog said EC2/EKS/ECS agents are automatic too; the blog body would not load, so this conflict is OPEN — [AWS blog](https://aws.amazon.com/blogs/machine-learning/manage-agents-tools-and-skills-at-scale-with-aws-agent-registry/)

**Google / Wiz**
- [VENDOR, 23 Apr 2026] Wiz AI-APP covers Databricks, AgentCore, Gemini Enterprise Agent Platform, Copilot Studio and Agentforce. AI-BOM lists frameworks, models and IDE extensions. Also inline checks in IDEs. GA/preview mostly not stated — [Google Cloud](https://cloud.google.com/blog/products/identity-security/next26-redefining-security-for-the-ai-era-with-google-cloud-and-wiz)
- [VENDOR, undated] AI-SPM page: inventory, AI-BOM, agent tool classification, rules, sensitive data, attack paths, runtime. No rule count — [Wiz](https://www.wiz.io/solutions/ai-spm)
- [Third party] Google Agent Registry is GA (as of 10 Nov 2026), with manual labels for GKE/Cloud Run agents — [QueryNow](https://www.querynow.com/blog/microsoft-aws-google-agent-registry-none-sees-all-your-agents-275604)

**Palo Alto Prisma AIRS**
- [DOC, 6 Nov 2026] Agent discovery page lists only Bedrock Agents and Foundry agents/OpenAI Assistants. Azure is settings only (no hub-based projects). Live interaction data is Bedrock only. **So on this page, even a large suite is settings-only on Azure** — [PANW docs](https://docs.paloaltonetworks.com/prisma-airs/ai-inventory/agent-discovery)
- [SEARCH] April 2026: red teaming for Copilot Studio — [PANW](https://docs.paloaltonetworks.com/ai-runtime-security/release-notes/features-introduced/ai-runtime-security-api-intercept). Aug 2026 notes: AI-SPM inventory across AWS, Azure, GCP via Cortex Cloud — [PANW](https://docs.paloaltonetworks.com/ai-runtime-security/new-features/by-date/prisma-airs/august-2026). Agentforce/ServiceNow discovery: not verified.

**SentinelOne / Prompt Security**
- [VENDOR, 21 Oct 2026] Singularity ADR: early access. Inventory of agents, tools, skills, connectors, MCP servers on endpoints, SaaS, cloud, plus the employee behind each. Covers Agentforce, Copilot Studio, ChatGPT workspace agents, Claude managed agents — [SentinelOne](https://investors.sentinelone.com/press-releases/news-details/2026/SentinelOne-Launches-Singularity-Agentic-Detection-and-Response-to-Stop-Rogue-and-Malicious-AI-Agents-at-Machine-Speed/default.aspx). Bedrock/Vertex checks: not verified.

**CrowdStrike**
- [SEC filing, 23 Nov 2026] Falcon Guardian secures AI agents; passed $100M yearly recurring revenue "in its first year following the quarter end". Built into Claude Cowork. Also announced AI Gateway, Kill Switch, Agentic Identity Provider, AI Supply Chain Protection — [SEC](https://www.sec.gov/Archives/edgar/data/0001535527/000153552726000035/crwd-20261123xex991.htm). Full platform list not verified.

**Cisco**
- [SEARCH quoting Cisco] AI Cloud Visibility automates discovery on AWS, GCP, Azure — [Cisco](https://www.cisco.com/site/us/en/products/security/ai-defense/ai-cloud-visibility/index.html); overview adds GitHub and endpoints — [Cisco](https://www.cisco.com/c/en/us/products/collateral/security/ai-defense/ai-defense-so.html). AI-BOM and MCP Catalog (Feb 2026) came from third parties only.

**Orca**
- [VENDOR, undated] Azure OpenAI, Bedrock, SageMaker, Vertex; 50+ models and packages; "dozens of rules"; AI-BOM; leaked AI keys in GitHub/GitLab; sensitive data. No agents, AgentCore or MCP on this page — [Orca](https://orca.security/platform/ai-security/ai-spm/)

**Noma**
- [SEARCH] Copilot Studio, Agentforce, ServiceNow, Bedrock, Databricks, Foundry; 80+ integrations claimed, from reviews — [AppSecSanta](https://appsecsanta.com/noma-security)
- [SEARCH of press release, 28 Sep 2026] Endpoint agents, MCP, skills found through existing EDR/MDM; blocks through Claude Code/Cursor hooks and gateways — [Morningstar/PRN](https://www.morningstar.com/news/pr-newswire/20260928ny57190/noma-extends-agent-security-and-governance-to-the-employee-endpoint), [Noma](https://noma.security/solutions/coding-assistant-security)

**Zenity**
- [SEARCH, third parties] Copilot Studio, Power Platform, M365 Copilot, Foundry, Agentforce, ServiceNow, Bedrock/AgentCore, Vertex, ChatGPT Enterprise, Claude Enterprise, coding agents; depth varies — [Nightfall review (a vendor, not neutral)](https://www.nightfall.ai/blog/zenity-reviews), [Akto (competitor)](https://www.akto.io/blog/zenity-security)

**Geordie AI**
- [VENDOR, May 2026] Logos shown are in the table. Discovery, posture, risk, runtime control (Beam), agent cost. Named customers: Owkin, Matillion. How discovery works is not explained — [Geordie](https://www.geordie.ai/resources/geordie-raises-30m-to-help-enterprises-securely-adopt-agentic-ai-at-scale/)

**Astrix / Credo AI**
- [SEARCH] Astrix: finds agent and machine identities and excess permissions; now Cisco; reported end of new standalone sales 30 Jun 2026 — [agentunfolded](https://agentunfolded.com/astrix-security/)
- [SEARCH] Credo: governance workflow. Agent Registry public preview since Sep 2025. Automated discovery is disputed; one source says no runtime enforcement as of 15 Jul 2026 — [aicompliancevendors](https://aicompliancevendors.com/vendors/credo-ai), [Credo](https://www.credo.ai/blog/the-era-of-ai-agents-has-arrived--and-your-governance-strategy-needs-to-catch-up)

### Inferences
- AI Grid's closest like-for-like rivals on settings checks are Defender/Agent 365, Wiz, Orca, Palo Alto and Prowler.
- AI Grid's biggest coverage holes versus the field: Google Vertex/Gemini, Agentforce, ServiceNow, M365 Copilot, ChatGPT/Claude Enterprise, coding agents and endpoints.

### Gaps
- Vendor consoles and login-only docs were not seen. Depth per platform is mostly unproven.
- Snyk, HiddenLayer, Lasso, Holistic AI, OneTrust, IBM and Securiti product features not researched.

## Table stakes vs differentiators, and published policy counts

### Takeaway
Inventory, settings checks, AI-BOM and attack paths are now common. Almost no vendor publishes a checkable policy count, so a published, testable list could set AI Grid apart.

### Cited Findings
- AWS: exact, public list of 31 controls — [AWS](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-ai-security.md)
- Orca: "dozens of rules", no exact count — [Orca](https://orca.security/platform/ai-security/ai-spm/)
- Wiz: no count on its AI-SPM page — [Wiz](https://www.wiz.io/solutions/ai-spm)
- Microsoft: examples only for agent indicators — [Learn](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/ai-agent-risk-assessment). Four IaC AI checks are listed — [Learn](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-security-posture)
- Prowler (open source): a GitHub issue from about Oct 2026 said 20 Bedrock, 18 SageMaker and 1 Azure AI check; more are being added [SEARCH] — [issue 12924](https://github.com/prowler-cloud/prowler/issues/12924). Whole product: 2,500+ checks, 34 providers [SEARCH] — [Prowler](https://prowler.com/coverage)
- Prowler [DOC]: the grouped AI Security page (Claude, OpenAI, ChatGPT orgs, Bedrock, AgentCore, SageMaker, Azure AI/OpenAI/Search, Vertex) is paid Cloud only. No check count, AI-BOM or attack paths mentioned there — [docs](https://docs.prowler.com/user-guide/tutorials/prowler-cloud-ai-security)
- Noma, Zenity, Geordie, SentinelOne, CrowdStrike, Cisco, Credo: no published count found in the sources reviewed (not proof that none exists). Examples reviewed: [SentinelOne](https://investors.sentinelone.com/press-releases/news-details/2026/SentinelOne-Launches-Singularity-Agentic-Detection-and-Response-to-Stop-Rogue-and-Malicious-AI-Agents-at-Machine-Speed/default.aspx), [Geordie](https://www.geordie.ai/resources/geordie-raises-30m-to-help-enterprises-securely-adopt-agentic-ai-at-scale/)

### Inferences (my judgement from the table above)
- **Table stakes:** agentless cloud inventory across AWS + Azure + GCP; settings checks; AI-BOM; identity/tool/knowledge mapping; attack paths; Copilot Studio; MCP listing.
- **Becoming table stakes in 2026:** endpoint and coding-agent discovery; Agentforce; runtime detection/blocking; red teaming.
- **Differentiators:** live blocking with low false alarms; wide SaaS coverage; tying an agent to a human owner; proof and explanation for each finding; Copilot Studio depth; private/self-hosted operation; published deterministic policies; audit-ready evidence.
- A static product should not claim protection. Its honest pitch is inventory, evidence and fix priority.

### Gaps
- No independent test of finding accuracy was found. No verified per-vendor OWASP/CSA mapping comparison.

## Free or bundled native features that undercut a static product

### Takeaway
AWS directly undercuts basic AWS checks, but its AI features are not free. Microsoft moved agent posture into a paid licence on 1 July 2026, which leaves room for customers who do not buy Agent 365.

### Cited Findings
- AWS: the 31 checks are part of Security Hub CSPM, included in Essentials along with AI inventory and exposure findings. The price example is $3.75 per resource unit/month; units come from EC2, Lambda, ECR images and IAM users/roles; other resources are included. 30-day trial, then paid — [AWS](https://aws.amazon.com/security-hub/pricing/)
- AWS Agent Registry: usage pricing with a monthly free tier [SEARCH] — [Unite.AI](https://www.unite.ai/aws-agent-registry-reaches-general-availability/). AWS price page not checked.
- AWS finds settings after the fact; AgentCore Gateway policies are a separate runtime control [SEARCH] — [Lyzr](https://www.lyzr.ai/blog/lyzr-opencontroller-with-amazon-bedrock-agentcore/)
- Microsoft: agent discovery/posture is paid (Agent 365, $15/user/month); the trial is 25 seats for 30 days — [Learn](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/transition-agent-security-to-agent-365), [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/05/01/microsoft-agent-365-now-generally-available-expands-capabilities-and-integrations/)
- Microsoft: AI-SPM for non-agent resources (Azure OpenAI, Foundry accounts, Azure ML, Bedrock, Vertex) stays in paid Defender CSPM — [Learn](https://learn.microsoft.com/en-us/azure/defender-for-cloud/ai-security-posture)
- Entra Agent ID core identity is for all Entra customers [SEARCH, not confirmed on Learn] — [m365con](https://m365con.net/blog/microsoft-entra-agent-id-guide/)
- Prowler's open-source tool runs AWS/Azure/GCP checks; the AI view is paid — [docs](https://docs.prowler.com/user-guide/tutorials/prowler-cloud-ai-security)

### Inferences
- A policy that only repeats an AWS control (encryption, VPC, network isolation) has little resale value to a Security Hub customer. Value comes from cross-resource reasoning: who can reach the agent, what its role can do, which data and tools it touches.
- AWS's list has only 1 Bedrock control, so Bedrock agents, guardrails, knowledge bases and IAM remain open in THIS standard. Other AWS services were not checked.
- A company already on M365 E7/Agent 365 gets much of Copilot Studio/Foundry posture bundled. The best Microsoft prospects are those without it. How many exist is unknown.

### Gaps
- Microsoft Power Platform admin centre (Managed Environments, DLP) and Foundry's built-in policies were not researched. Defender CSPM price not verified. Full AWS Config/Trusted Advisor checks not reviewed.

## Acquisitions and funding, 2025-2026

### Takeaway
Most early independents have been bought, and November 2026 sped this up: CrowdStrike-Zscaler, Vanta-Pillar, Fiddler and Dreadnode, plus reported talks for Clutch and Zenity. Treat "in talks" as unconfirmed.

### Cited Findings

| Date | Deal | Price | Status | Source |
|---|---|---|---|---|
| 29 May 2025 | Tenable / Apex | >$105M reported | Announced | M&A map |
| 22 Jul 2025 | Palo Alto / Protect AI | ~$650-700M reported | Closed | M&A map |
| 5 Aug 2025 | SentinelOne / Prompt Security | ~$250M reported | Closed ~Nov 2025 | M&A map |
| 3 Sep 2025 | Cato / Aim | ~$350M reported | Announced | M&A map |
| 16 Sep 2025 | Check Point / Lakera | ~$300M reported | Close not confirmed in source | M&A map |
| 16 Sep 2025 | CrowdStrike / Pangea | ~$260M reported | Closed | M&A map |
| 26 Sep 2025 | F5 / CalypsoAI | $145.2M cash | Closed | M&A map (cites 10-K) |
| 3 Nov 2025 | Zscaler / SplxAI | not stated | Closed | M&A map |
| 11 Dec 2025 | Veeam / Securiti | $1.725B | Closed | M&A map |
| 12 Feb 2026 | Proofpoint / Acuvity | undisclosed | Closed | M&A map |
| 2 Mar 2026 | ServiceNow / Veza | ~$1B | Closed | M&A map |
| 9 Mar 2026 | OpenAI / Promptfoo | undisclosed | M&A map says closed; not checked elsewhere | M&A map |
| 11 Mar 2026 | Google / Wiz | $32B | Closed | M&A map |
| 4 May 2026 | Cisco / Astrix | ~$400M reported | Reported closed ~29 Jun 2026 [SEARCH]; one outlier says 18 Aug | [nhigovernance](https://nhigovernance.com/companies/astrix-security.html) |
| 22 May 2026 | Cisco / Galileo | undisclosed | Reported closed | M&A map |
| 29 Jun 2026 | SailPoint / Entro | ~$200M reported | Closed | M&A map |
| 22 Jun 2026 | F5 / SurePath AI | $50.1M [SEARCH] | Bought | M&A map; price from search on [Calcalist story](https://www.calcalistech.com/ctechnews/article/p8fg4zedh) |
| 2026, date unknown | Palo Alto / Koi | $231M | Acquired | [TechCrunch](https://techcrunch.com/2026/11/05/palo-alto-networks-in-talks-to-buy-ai-agent-security-startup-clutch-for-500m/) |
| 2026, date unknown | Cyera / Oasis | $1B | Acquired | [TechCrunch](https://techcrunch.com/2026/11/05/palo-alto-networks-in-talks-to-buy-ai-agent-security-startup-clutch-for-500m/) |
| early Nov 2026 | CrowdStrike / Fiddler | $400M reported by WSJ [SEARCH] | Agreed, pending | [SEC](https://www.sec.gov/Archives/edgar/data/0001535527/000153552726000035/crwd-20261123xex991.htm), [CyberScoop](https://cyberscoop.com/crowdstrike-acquires-fiddler-dreadnode-ai-security/) |
| early Nov 2026 | CrowdStrike / Dreadnode | $95M reported by WSJ [SEARCH] | CONFLICT: 23 Nov filing says acquired; earlier release says to close in fiscal Q4 | same + [CRWD](https://ir.crowdstrike.com/news-releases/news-release-details/crowdstrike-acquire-dreadnode-advance-ai-trust-and-deliver) |
| 5 Nov 2026 | Palo Alto / Clutch | $500M + milestones | TALKS only | [TechCrunch](https://techcrunch.com/2026/11/05/palo-alto-networks-in-talks-to-buy-ai-agent-security-startup-clutch-for-500m/) |
| 9 Nov 2026 | Vanta / Pillar | ~$150M reported, disputed by Vanta | Signed, not closed [SEARCH] | [Vanta](https://www.vanta.com/resources/vanta-acquires-pillar), [BankInfoSecurity](https://www.bankinfosecurity.com/vanta-buys-pillar-to-tie-ai-governance-to-real-time-controls-a-33367) |
| 23 Nov 2026 | CrowdStrike / Zscaler | ~$43.9B, all stock | Signed, pending | [SEC](https://www.sec.gov/Archives/edgar/data/0001535527/000153552726000035/crwd-20261123xex991.htm) |
| 30 Nov 2026 | F5 / Zenity | ~$1B | TALKS only, unconfirmed [SEARCH] | [Calcalist](https://www.calcalistech.com/ctechnews/article/p8fg4zedh) |

"M&A map" = [druce.ai M&A map](https://druce.ai/governance/wiki/comparisons/ai-security-m-and-a-map): a secondary source. Its statuses are as of 28 Jun 2026 unless noted. It says primary documents are cached but does not link them, so check any deal before quoting it alone.

Funding:
- Zenity: $125M Series C, 3 Aug 2026, led by Norwest; total ~$180-185M, sources differ [SEARCH] — [BusinessWire](https://www.businesswire.com/news/home/20260803963850/en/Zenity-Raises-$125-Million-to-Secure-the-Era-of-1-Billion-AI-Agents), [SecurityWeek](https://www.securityweek.com/zenity-raises-125-million-in-series-c-funding/)
- Geordie: $30M Series A, 28 May 2026, led by Balderton; total $36.5M; valuation conflicts ($155M vs ~$180M) [SEARCH] — [BankInfoSecurity](https://www.bankinfosecurity.com/startup-geordie-ai-lands-30m-to-secure-enterprise-ai-agents-a-31919), [Geordie](https://www.geordie.ai/resources/geordie-raises-30m-to-help-enterprises-securely-adopt-agentic-ai-at-scale/)
- Noma: $100M Series B Jul 2025, ~$132M total [SEARCH]. No later round or sale found — [Noma profile](https://druce.ai/governance/wiki/vendors/noma-security)
- Clutch: near $10M yearly recurring revenue, so the reported price is ~50x — [TechCrunch](https://techcrunch.com/2026/11/05/palo-alto-networks-in-talks-to-buy-ai-agent-security-startup-clutch-for-500m/)

### Gaps
- Infosecurity's November roundup and the BusinessWire page blocked access (403). Check Point/Lakera, Cato/Aim and Tenable/Apex closing dates not verified. Credo funding not found.

## Remaining opening for independents selling to mid-size enterprises

### Takeaway
There is an opening, but it is narrow: neutral, easy, read-only evidence across clouds for firms that do not own a large suite or Agent 365. I found no direct evidence measuring mid-size demand.

### Cited Findings
- No cloud registry sees every agent; Microsoft's external sync is manual, AWS auto-lists only AgentCore resources, Google needs labels for some — [QueryNow, 10 Nov 2026](https://www.querynow.com/blog/microsoft-aws-google-agent-registry-none-sees-all-your-agents-275604) (blog citing vendor docs; Microsoft part confirmed at [Learn](https://learn.microsoft.com/en-us/microsoft-agent-365/admin/connected-platforms))
- Palo Alto documents Azure agent discovery as settings only — [PANW](https://docs.paloaltonetworks.com/prisma-airs/ai-inventory/agent-discovery)
- Vanta plans to put Pillar into its compliance product through 2027, so compliance tools are entering this space [SEARCH] — [Vanta](https://www.vanta.com/resources/vanta-acquires-pillar)
- Secondary commentary expects AI-SPM to become a CNAPP feature [SEARCH, prediction, not fact] — [netguardia](https://netguardia.com/security-operations/cloud-security/cnapp-in-2026-why-cspm-cwpp-ciem-and-kspm-are-all-collapsing-into-one-platform/)

### Inferences
- **Openings:** (1) cross-cloud + Copilot Studio inventory with scheduled sync, deletion tracking and no stored AWS keys; (2) firms without E7/Agent 365 or a CNAPP; (3) neutral evidence for auditors, joined with normal vulnerability, SBOM and ownership data; (4) published, deterministic rules with proof; (5) customers stranded by ended standalone sales, such as Astrix's reported end.
- **Threats:** suite bundling; Vanta/Pillar aimed at the same compliance buyer; Geordie and Zenity with far more money; open-source Prowler.
- **Do not lead with** "we list your Bedrock agents" or plain encryption/VPC checks. AWS does this.
- A standalone static AI-SPM is a weak position; as part of a broader exposure product it is stronger.

### Gaps
- No Gartner, Forrester, Latio or Software Analyst 2026 report was opened. Market-size numbers found online conflict and are omitted. No mid-market win rates or competitor prices were found.
