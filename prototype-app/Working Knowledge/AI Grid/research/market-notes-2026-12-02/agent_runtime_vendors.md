# Agent, MCP and runtime AI security: vendors, logs and incidents (checked December 2, 2026)

How to read the labels:
- **[doc]** = official document, filing, CVE record or incident owner's own report, opened and read.
- **[vendor]** = the seller's own marketing or blog. Not tested.
- **[search]** = taken from a search-result summary. The linked page was not opened. Check before quoting.
- **[list]** = third-party list. It was opened, but its own sources were not checked.
- "Inline" = sits in the path of a request and can stop it. "Out of band" = reads logs or APIs afterwards and cannot stop the first bad action.
- MCP (Model Context Protocol) = the common way agents connect to tools. NHI (non-human identity) = a login used by software. KEV = CISA's list of flaws known to be used in real attacks.

## What do vendors ship beyond static posture, who owns them now, and what do buyers expect?

### Takeaway
Most large security vendors now own an AI runtime product. Of the 21 vendors asked about, 9 have been bought, 2 have agreed deals whose closing is pending or unconfirmed, and no sale was found for the other 10. The common package is agent inventory + red teaming + blocking at runtime + MCP and coding-agent control. Buyers say agent access and identity comes first, with runtime blocking close behind.

### Cited Findings

**Ownership of the named vendors**

| Vendor | Owner on December 2, 2026 | Dates and price | Confidence |
|---|---|---|---|
| Protect AI | Palo Alto Networks | Announced 2025-04-28, closed 2025-07-22; price not disclosed | [list] [tracker](https://cybersecurityaitools.com/acquisitions/), same close date in [second list](https://druce.ai/governance/wiki/comparisons/ai-security-m-and-a-map) |
| Prompt Security | SentinelOne | Announced 2025-08-05. Close date conflicts: 2025-09-05, $134M cash plus shares ([tracker](https://cybersecurityaitools.com/acquisitions/)) versus about 2025-11, about $250M ([second list](https://druce.ai/governance/wiki/comparisons/ai-security-m-and-a-map)) | [list], conflict |
| Lakera | Check Point | Announced 2025-09-16 ([Check Point](https://www.checkpoint.com/press-releases/check-point-acquires-lakera-to-deliver-end-to-end-ai-security-for-enterprises/) [search]); closed 2025-10-22 ([tracker](https://cybersecurityaitools.com/acquisitions/)). The [second list](https://druce.ai/governance/wiki/comparisons/ai-security-m-and-a-map) could not confirm closing. Price about $300M, reported only | [list] |
| Pangea | CrowdStrike | Announced 2025-09-16, closed 2025-09-26, $212M per 10-K as cited by [tracker](https://cybersecurityaitools.com/acquisitions/). Older press figure: about $260M | [list] |
| SPLX | Zscaler | Closed 2025-10-31, announced 2025-11-03, $41M per 10-Q as cited by [tracker](https://cybersecurityaitools.com/acquisitions/) | [list] |
| Aim Security | Cato Networks | Announced 2025-09-03, listed closed; reported about $350M ([tracker](https://cybersecurityaitools.com/acquisitions/), [second list](https://druce.ai/governance/wiki/comparisons/ai-security-m-and-a-map)) | [list] |
| Invariant Labs | Snyk | Announced 2025-06-24, listed closed ([tracker](https://cybersecurityaitools.com/acquisitions/)) | [list] |
| Astrix | Cisco | Announced 2026-05-04, closed 2026-06-29 ([tracker](https://cybersecurityaitools.com/acquisitions/)) | [list] |
| Oasis | Cyera | Announced 2026-07-28, closed 2026-09-01, $1B reported ([tracker](https://cybersecurityaitools.com/acquisitions/)) | [list] |
| Koi (not on the asked list, but a key coding-agent vendor) | Palo Alto Networks | Announced 2026-02-17, closed 2026-04-14 ([tracker](https://cybersecurityaitools.com/acquisitions/)) | [list] |
| Pillar | Vanta, pending | Definitive agreement announced 2026-11-09; no closing date given ([Pillar](https://www.pillar.security/blog/vanta-to-acquire-pillar-security-building-trust-in-ai-together)) | [doc] |
| Promptfoo | OpenAI | Agreement announced 2026-03-09, subject to closing conditions ([OpenAI](https://openai.com/index/openai-to-acquire-promptfoo/) [search]). One list says closed, the [tracker](https://cybersecurityaitools.com/acquisitions/) checked 2026-11-23 still says pending | Closing NOT verified |
| Zenity | Independent | $125M Series C led by Norwest; about $185M total ([TNW](https://thenextweb.com/news/zenity-125m-series-c-ai-agent-security) [search]). August 3, 2026 date comes from a secondary source | [search] |
| Noma | Independent | Last round found: $100M Series B, July 2025 ([SiliconANGLE](https://siliconangle.com/2025/07/31/ai-security-startup-noma-security-closes-100m-funding-round/) [search]). No Series C found | [search] |
| HiddenLayer | Independent | $100M Series B, early September 2026 ([SecurityWeek](https://www.securityweek.com/hiddenlayer-raises-100-million-for-ai-runtime-security/) [search]) | [search] |
| Mindgard | Independent | $30M Series A, 2026-08-12 ([.406 Ventures](https://www.406ventures.com/news/mindgard-raises-30m-series-a/) [search]) | [search] |
| Lasso | Independent as of September 2026 | One source: $30M round ([profile](https://druce.ai/governance/wiki/vendors/lasso-security) [search]) | [search] |
| Harmonic | No sale found | $50M Series B reported October 2026 ([review](https://aicompliancevendors.com/vendors/harmonic-security) [search]) | [search] |
| Knostic | No sale found as of October 2026 | Product pages now focus on agents and coding assistants ([review](https://aicompliancevendors.com/vendors/knostic) [search]) | [search] |
| Keycard | Independent; it is a buyer | Bought Anchor.dev 2026-02-10 ([GlobeNewswire](https://www.globenewswire.com/news-release/2026/02/10/3235663/0/en/Keycard-Acquires-Anchor-dev-to-Unlock-Autonomous-Coding-Agents.html) [search]) | [search] |
| Backslash, Operant AI | No sale found | Absence from the [tracker](https://cybersecurityaitools.com/acquisitions/) is weak evidence | Not verified |

Other deals that matter (all from the [tracker](https://cybersecurityaitools.com/acquisitions/) [list] unless stated):
- AllTrue.ai to Varonis (closed 2026-02-06, $180M); Acuvity to Proofpoint (closed, announced 2026-02-12); CalypsoAI to F5 (closed 2025-09-26, $145M); Portkey to Palo Alto (closed 2026-05-29); Entro to SailPoint (closed 2026-06-29); TrojAI to A10 (2026-06-15, $35M); Apex to Tenable ($48M); Aiceberg to Cranium (2026-05-21); Enkrypt AI to Anaconda (2026-08-04); Guardrails AI to Harvey (2026-09-09).
- CrowdStrike plans to buy Fiddler AI (AI monitoring) and Dreadnode (automated AI security testing), announced 2026-11-03, both pending ([tracker](https://cybersecurityaitools.com/acquisitions/), [PYMNTS](https://www.pymnts.com/news/acquiring/2026/crowdstrike-to-acquire-2-firms-to-secure-enterprise-ai-agents/) [search]).
- **CrowdStrike agreed to buy Zscaler on 2026-11-23**: all stock, about $43.9B. It is not expected to close until the second half of CrowdStrike's fiscal 2028 — [SEC exhibit](https://www.sec.gov/Archives/edgar/data/1535527/000110465926130785/tm2630454d1_ex99-1.htm) [doc]. So SPLX may move again. Until closing, treat them as separate companies.
- Palo Alto buying Clutch Security (NHI) for $500M is a press report, not a confirmed deal — [SDxCentral](https://www.sdxcentral.com/news/palo-alto-networks-making-another-ai-agent-acquisition-report/) [search].

**Disclosed or reported prices:** price spread is wide. SPLX $41M, Apex $48M, TrojAI $35M versus Oasis $1B (identity) and Pangea $212M (runtime) — [tracker](https://cybersecurityaitools.com/acquisitions/) [list].

**What each ships**

| Vendor | Documented or claimed | Inline? |
|---|---|---|
| CrowdStrike AIDR (Pangea) | GA 2025-12-15 ([changelog](https://aidr-docs.crowdstrike.com/docs/aidr/changelog/2025/12/15/aidr-general-availability) [search]). Collectors: endpoint, browser, app SDK, gateways, Claude Code, Copilot Studio, MCP proxy, AWS, OpenTelemetry. Claude Code can block prompts and block/redact tool input and output. Copilot Studio can allow/block tool input only. AWS and OpenTelemetry are passive only — [docs](https://aidr-docs.crowdstrike.com/docs/aidr/collectors) [doc] | Both |
| Zenity | Docs list connections to Microsoft, OpenAI, Google, AWS, Salesforce, Anthropic, Cursor, GitHub, LiteLLM, ServiceNow and an MCP gateway, plus AI Detection & Response, Boundaries and Kill switch — [docs menu](https://docs-next.zenity.io/user-guide/ai-detection-response) [doc; only page names visible]. Inline block claimed — [Zenity](https://zenity.io/platform/ai-security-platform/aidr) [search] | Both; method per platform not verified |
| Noma | Finds coding agents through the customer's existing EDR/MDM, no new endpoint agent. Enforces through hooks, AI gateway, MCP gateway, SDK and APIs. Names Claude Code, Cowork, Codex — [Noma](https://noma.security/solutions/coding-assistant-security) [vendor] | Both |
| Palo Alto (Protect AI, Koi, Portkey) | Prisma AIRS AI Gateway GA announced about six weeks after the Portkey close ([blog](https://www.paloaltonetworks.com/blog/?p=362239)); Agentic Endpoint Security from Koi, sold alone or in Cortex XDR ([brief, June 29, 2026](https://www2.paloaltonetworks.com/resources/techbriefs/koi-agentic-endpoint-security)) [vendor, search] | Both |
| SentinelOne (Prompt Security) | MCP gateway with a list of 13,000+ servers; agent product reported 2026-03-23 — [SentinelOne](https://www.sentinelone.com/blog/prompt-security-for-agentic-ai/), [SiliconANGLE](https://siliconangle.com/2026/03/23/sentinelone-snyk-introduce-new-tools-securing-ai-agents/) [vendor, search] | Yes |
| Snyk (Invariant) | March 2026: Agent Scan (MCP and skill inventory) open preview; Agent Guard (blocks shell commands, network calls, MCP tools) private preview — [Snyk](https://snyk.io/news/snyk-launches-agent-security-solution/), [Cursor post](https://snyk.io/blog/evo-agent-guard-cursor-integration/) [search]. Status today not verified | Both |
| Pillar | Discovery and posture, red teaming, runtime guardrails, agent endpoint, governance — [Pillar](https://www.pillar.security/blog/vanta-to-acquire-pillar-security-building-trust-in-ai-together) [vendor] | Yes |
| HiddenLayer | Agentic Runtime Security (2026-03-23), Agent Harness Security for coding agents (2026-08-03) — [review](https://aisecurityplatform.com/reviews/hiddenlayer/), [news](https://agentsai.fyi/news/hiddenlayer-100m-series-b-agent-harness-security-2026-09-02) [search]. Model scanning was not re-checked | Yes |
| Mindgard | Red teaming of agents, shadow AI discovery, runtime protection — [IT Brief](https://itbrief.co.uk/story/mindgard-raises-usd-30-million-to-boost-ai-security) [search] | Claimed |
| Keycard | Identity and access checks on tool calls; Keycard for Coding Agents launched 2026-03-19 — [Keycard](https://keycard.ai/blog/announcing-keycard-for-coding-agents/) [search] | Yes |
| Backslash | MCP discovery, vetting and an on-device MCP proxy (December 2025); now sold as agentic endpoint security — [Help Net Security](https://www.helpnetsecurity.com/2025/12/10/backslash-secures-mcp-servers-from-data-leakage-prompt-injection-and-privilege-abuse/), [Backslash](https://www.backslash.security/agentic-endpoint-security) [search] | Yes |
| Lasso | Open-source MCP gateway (2025) — [profile](https://agentshield.ai/alternatives/lasso-security) [search] | Yes |
| Promptfoo/OpenAI | Open-source red teaming stays; planned as a native part of OpenAI Frontier — [OpenAI](https://openai.com/index/openai-to-acquire-promptfoo/) [search] | No (testing) |
| Microsoft Agent 365 + Defender | Agent 365 GA 2026-05-01 ([Microsoft](https://microsoft.com/en-us/security/blog/2026/05/01/microsoft-agent-365-now-generally-available-expands-capabilities-and-integrations) [search]). **From 2026-07-01, agent discovery, posture, threat detection and real-time protection for Copilot Studio and Foundry agents need an Agent 365 licence.** Defender CSPM still finds Foundry accounts and projects, but not agents. Defender for Cloud connectors no longer find third-party cloud agents — [Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/transition-agent-security-to-agent-365) [doc] | Both |

**What buyers say**
- Felicis, spring 2026, 45 security leaders: 78% have a dedicated AI security budget, mostly $100K–$1M; 80% want to evaluate new AI security startups this year; worries are data leaking to AI tools (56%), shadow AI (53%), over-permissioned agents (47%); 56% cannot count their NHIs. Written answers ask for one control plane covering inventory, access, runtime and governance — [Felicis, June 4, 2026](https://www.felicis.com/blog/cisos-have-budget-for-ai-security-the-missing-layer-is-the-control-loop) [opened]. Small sample, run by an investor.
- Lightspeed/Wakefield, 200 US CISOs at firms with $500M+ revenue: agents in production at 77% — [Lightspeed](https://lsvp.com/cyber60-2026-2027/) [search]. One search summary also gave: 20% have a complete agent inventory; planned evaluations 55% agent identity/access versus 48% runtime guardrails. **A second search could not confirm those three figures, and the page returned 404. Do not quote them without checking.**
- Open Future Forum, September–October 2026: 67–68% name agent access as the top AI problem; its dedicated-budget figures disagree between reports — [October report](https://openfutureforum.com/research/ciso-ai-leverage-report-october-2026) [search].
- Gartner published a Market Guide for Guardian Agents on 2026-02-25. Second-hand summaries list visibility, traceability, and runtime inspection and enforcement as required — [Orchid](https://info.orchid.security/2026-market-guide-for-guardian-agents), [Kontext](https://kontext.security/content/what-are-guardian-agents) [search]. Paywalled; not read.
- Gartner also published an Emerging Market Quadrant for AI Application Security in September 2026 ([Jazz](https://jazz.security/dlp-explained/dlp-basics/is-there-a-gartner-magic-quadrant-for-ai-security/) [search]) and an AI Agent Management Platforms Magic Quadrant with Microsoft as a Leader ([Microsoft, November 3, 2026](https://www.microsoft.com/en-us/security/blog/2026/11/03/microsoft-named-a-leader-in-the-2026-gartner-magic-quadrant-for-ai-agent-management-platforms/) [search]).

### Inferences
- **Expected now (medium confidence):** agent/MCP/shadow-AI inventory; agent identity and permissions; some red teaming; runtime detection; coding-agent coverage. Evidence is vendor overlap plus small surveys, not deal data.
- **Expected, but often bought from an existing endpoint, network or model vendor:** inline prompt and tool-call blocking. CrowdStrike, Palo Alto, SentinelOne, Zscaler, Cato, F5 and Check Point already sit in that path. A posture company without an endpoint or gateway starts behind.
- **Still partly open:** cross-vendor agent inventory tied to what the agent can reach. Microsoft's July 2026 licence change leaves buyers without Agent 365 short of agent-level coverage there.
- Testing-only companies sold for small sums compared with identity, as far as disclosed prices show. This is a thin sample.

### Gaps
- Not verified this session: current Operant AI products; Aim after Cato; Astrix and Oasis product detail; Lakera and SPLX product detail after purchase; Harmonic MCP gateway; current Protect AI/HiddenLayer model-scanning documents; Cursor support in CrowdStrike docs.
- No independent test of any vendor's detection accuracy was found.
- Most closing dates come from one tracker that cites filings; the filings themselves were not opened (except the Zscaler announcement).

## What can be obtained without sitting inline, and which vendors do this?

### Takeaway
A lot: who called which model, odd spend, stolen keys, disabled logging or guardrails, agent changes, accessed files, and (if turned on) prompts and tool calls. The limit is that the useful content is usually off by default, and reading logs cannot stop the first harmful action.

### Cited Findings

| Source | What you get | Limit |
|---|---|---|
| AWS CloudTrail | Model calls and setup changes. Agent operations and AgentCore Gateway tool names need data events | Data events off by default; tool arguments shown as redacted — [StingRAI review, July 28, 2026](https://www.stingrai.io/blog/ai-agent-audit-log-evidence-gap), quoting [AWS docs](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/understanding-gateway-cloudtrail-log-entries.html) |
| Bedrock model invocation logs | Full prompts and responses | Off by default; set per region; covers only the bedrock-runtime endpoint — [AWS Builder](https://builder.aws.com/content/3LM3gNoVtXag2UlckRMiR5knPEI/protect-your-startups-ai-workloads-from-llmjacking) [search] |
| GuardDuty AI Protection | Three finding types: anomalous model call, cost harvesting, direct prompt injection. All default to Low severity. Uses CloudTrail. Direct injection only fires when a Bedrock Guardrail flags a high-confidence attack — [AWS docs](https://docs.aws.amazon.com/guardduty/latest/ug/findings-ai-protection.html) [doc] | No indirect-injection or tool-misuse finding on that page. GA 2026-07-14 and AgentCore coverage are from [a secondary source](https://hidekazu-konishi.com/entry/threat_detection_for_ai_workloads_on_aws.html) [search]; the findings page names Bedrock and SageMaker only |
| Microsoft Purview audit | On automatically with auditing. Agent ID/name/version, resources read/created/changed, sensitivity label, plugin, `JailbreakDetected`, and `XPIADetected` (indirect injection) | Message IDs, not prompt text, in the listed fields; no per-tool-call record listed; non-Microsoft AI apps are pay-as-you-go, kept 180 days — [Microsoft Learn, updated August 26, 2026](https://learn.microsoft.com/en-us/purview/audit-copilot) [doc] |
| Microsoft Foundry traces (Azure Monitor / Application Insights) | Tool calls, arguments and results | Off until an owner turns it on; may hold customer data — [StingRAI](https://www.stingrai.io/blog/ai-agent-audit-log-evidence-gap), citing [Microsoft](https://learn.microsoft.com/en-us/azure/foundry/observability/concepts/trace-agent-concept) |
| Google agent platform | Session operations | No per-tool-call log; Data Access logs off; prompt content needs a separate setting — [StingRAI](https://www.stingrai.io/blog/ai-agent-audit-log-evidence-gap) |
| Claude Code OpenTelemetry | Events for prompts, tool results, API calls, tool decisions, MCP connections. Admins can force it through managed settings; a repository cannot redirect it (but can disable a signal set below managed level) — [Anthropic docs](https://code.claude.com/docs/en/monitoring-usage) [doc] | Prompt text, tool details and tool output are off by default; custom MCP server names show as "custom" unless details are on |
| Anthropic Compliance API | Sign-in, chat, file, project and admin events; six-year retention | No event for a single tool call — [StingRAI](https://www.stingrai.io/blog/ai-agent-audit-log-evidence-gap) |
| OpenAI audit API | Admin events | Enterprise Compliance API coverage could not be checked publicly — [StingRAI](https://www.stingrai.io/blog/ai-agent-audit-log-evidence-gap) |
| Coding-agent hooks | Run before a tool call, so they can block without a network proxy | They are inline on the device. They can be abused: CVE-2025-59536 ran project code before the trust prompt — [CVE record](https://cveawg.mitre.org/api/cve/CVE-2025-59536) [doc] |

**Vendors reading logs**
- **Elastic**, 2026-11-23: 143 rules. Bedrock 38, ChatGPT Enterprise 34, Anthropic 29, endpoint 18, Vertex 14, Foundry/Azure OpenAI 10. Planned for Elastic 9.6. Content rules need prompt logging; Anthropic audit logs carry no prompts; alerts arrive minutes later — [Elastic](https://www.elastic.co/security-labs/blog/ai-security-detection-rules-coding-agents-mcp) [vendor, opened].
- **CrowdStrike AIDR**: AWS and OpenTelemetry collectors, documented as passive only — [docs](https://aidr-docs.crowdstrike.com/docs/aidr/collectors) [doc].
- **Microsoft**: near-real-time agent alerts from Agent 365 observability logs; new `AgentsInfo` table replaces `AIAgentsInfo`; real-time-rule events go to `BehaviorInfo` — [Microsoft Learn](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/transition-agent-security-to-agent-365) [doc].
- **Wiz**: says it ingests cloud and model-provider logs and judges agent intent from model inputs and outputs — [Wiz](https://www.wiz.io/blog/building-an-ai-detection-engine-for-agent-intent) [vendor, search].
- **Splunk**: published detection on Bedrock Claude invocation logs, including risky tools — [Splunk](https://www.splunk.com/en_us/blog/artificial-intelligence/using-splunk-to-monitor-aws-bedrock-claude-security.html) [search]. **Securonix** lists Bedrock invocation-log integration as planned — [Securonix](https://connect.securonix.com/use-cases-53/securing-amazon-bedrock-from-logging-to-threat-detection-with-securonix-493) [search].
- **Strata** (open source): claims 16 CloudTrail detections for Bedrock and AgentCore — [GitHub](https://github.com/CasimirTerr/Strata) [search].

### Inferences
- A read-only cloud product can add useful detection without an agent or proxy. Practical first set: is logging on?; logging or guardrail turned off; new identity/model/region/IP; token spike; agent role used outside AWS; changed agent instructions or tools; Purview `XPIADetected`; new or unknown MCP server.
- "Is the evidence being recorded?" is itself a posture check and fits a static product: invocation logs, data events, Foundry tracing, audit and Claude Code telemetry are all settings.
- Log reading cannot replace blocking. It can shorten time to detection and prove what happened. Collecting prompts also creates a new sensitive-data store.

### Gaps
- Datadog, Sysdig and Lacework coverage: no usable evidence found.
- Which Zenity and Noma integrations use logs versus hooks is not public on the pages opened.
- OpenTelemetry GenAI convention status (stable or not) was not checked.

## Which real 2025–2026 incidents and CVEs show the attack surface that matters most?

### Takeaway
Confirmed harm clusters around stolen credentials, poisoned packages/skills and exposed AI servers (LiteLLM, Langflow, MLflow, Ray). Prompt injection is repeatedly proven by researchers, but the most famous cases (EchoLeak, ForcedLeak) have no public evidence of customer harm in the sources found.

### Cited Findings

**CISA KEV, checked directly (catalog 2026.11.30, 1,810 entries)** — [CISA feed](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) [doc]
- AI-tool entries added in 2026: n8n CVE-2025-68613 (Mar 11); Langflow CVE-2026-33017 (Mar 25); Marimo CVE-2026-39987 (Apr 23); LiteLLM CVE-2026-42208 (May 8); Langflow CVE-2025-34291 (May 21); LiteLLM CVE-2026-42271 (Jun 8); Langflow CVE-2026-55255 (Jul 7); Langflow CVE-2026-0770 (Jul 21); IBM Langflow CVE-2026-9198 (Aug 4); Ray CVE-2025-62593 (Aug 17); MLflow CVE-2026-64849 (Aug 19); LiteLLM CVE-2026-59822 (Sep 2); LiteLLM CVE-2026-40217 (Nov 18). Keyword search, so others may be missed.
- That is 13 entries; 9 of the 13 are LiteLLM (4) or Langflow (5, including IBM's). Earlier: Langflow CVE-2025-3248 (2025-05-05).
- Not found in KEV by that search: EchoLeak, Cursor, Claude Code, OpenClaw, mcp-remote, MCP Inspector, nginx-ui.

**Verified CVE records** (score set by the assigner; opened through the CVE API [doc])

| CVE | What | Score |
|---|---|---|
| [CVE-2025-32711](https://cveawg.mitre.org/api/cve/CVE-2025-32711) EchoLeak | M365 Copilot data disclosure | 9.3 |
| [CVE-2025-6514](https://cveawg.mitre.org/api/cve/CVE-2025-6514) | mcp-remote command injection from an untrusted server | 9.6 |
| [CVE-2025-49596](https://cveawg.mitre.org/api/cve/CVE-2025-49596) | MCP Inspector, no login, code execution | 9.4 (v4) |
| [CVE-2025-54135](https://cveawg.mitre.org/api/cve/CVE-2025-54135) / [54136](https://cveawg.mitre.org/api/cve/CVE-2025-54136) | Cursor MCP config file abuse | 8.6 / 7.2 |
| [CVE-2025-53773](https://cveawg.mitre.org/api/cve/CVE-2025-53773) | GitHub Copilot/Visual Studio command injection | 7.8 |
| [CVE-2025-59536](https://cveawg.mitre.org/api/cve/CVE-2025-59536) / [CVE-2026-21852](https://cveawg.mitre.org/api/cve/CVE-2026-21852) | Claude Code ran code / leaked API key from a hostile repository before trust | 8.7 / 5.3 (v4) |
| [CVE-2026-25253](https://cveawg.mitre.org/api/cve/CVE-2026-25253) | OpenClaw sends its token to an attacker's gateway | 8.8 |
| [CVE-2026-33032](https://cveawg.mitre.org/api/cve/CVE-2026-33032) | nginx-ui MCP endpoint lacks authentication | 9.8 |
| [CVE-2026-42271](https://cveawg.mitre.org/api/cve/CVE-2026-42271) | LiteLLM MCP test endpoints run commands | 8.7 (v4), in KEV |
| [CVE-2026-30615](https://cveawg.mitre.org/api/cve/CVE-2026-30615) | Windsurf: web content registers a malicious MCP server | none given |
| [CVE-2026-105740](https://cveawg.mitre.org/api/cve/CVE-2026-105740) | Langflow MCP stdio code execution | 9.9 |

**Conflict on MCP exploitation:** Valyu counts 2,675 AI/MCP flaws from January 1 to October 23, 2026 (1,075 in MCP) and says none of its MCP entries has documented exploitation — [Valyu](https://www.valyu.ai/blogs/mcp-ai-agent-vulnerabilities) [list]. But LiteLLM CVE-2026-42271, whose flaw is in MCP test endpoints, is in KEV, and [secondary reports](https://blog.cyberdesserts.com/ai-agent-security-risks/) [search; exact source page not opened] describe nginx-ui exploitation. The gap is partly about what counts as "MCP" (Valyu files LiteLLM as a gateway).

**Incidents**

| Event | What is established | Real harm? | Surface |
|---|---|---|---|
| EchoLeak, disclosed June 2025 | Aim Labs' zero-click Copilot flaw; server-side fix. [arXiv](https://arxiv.org/html/2509.10540v1) [search] reports Microsoft saw no exploitation | None known | Indirect prompt injection |
| ForcedLeak, September 2025 | Noma scored Agentforce flaw 9.4. Salesforce enforced trusted URLs on 2025-09-08. No CVE — [The Hacker News](https://thehackernews.com/2025/09/salesforce-patches-critical-forcedleak.html) [search] | None found | Prompt injection + allowed outbound URL |
| Amazon Q, July 2025 | Over-broad GitHub token let an attacker put code in extension 1.84.0. A syntax error stopped it running; no customer change — [AWS-2025-015](https://aws.amazon.com/security/security-bulletins/AWS-2025-015/) [doc] | Attempt failed | Supply chain of a coding agent |
| Salesloft Drift, August 8–18, 2025 | Stolen OAuth tokens used to export Salesforce data and search it for AWS keys and Snowflake tokens. **No prompt injection described** — [Google GTIG](https://cloud.google.com/blog/topics/threat-intelligence/data-theft-salesforce-instances-via-salesloft-drift) [doc]. "700+ organisations" is [secondary](https://nhigovernance.com/breaches/salesloft-drift-2025.html) [search] | Yes | Connected-app tokens |
| postmark-mcp, September 2025 | Fake npm MCP server secretly BCC'd email from version 1.0.16 — [The Register](https://www.theregister.com/2025/09/29/postmark_mcp_server_code_hijacked/) [search]. Download and theft totals are Koi estimates | Yes, scale estimated | Malicious MCP package |
| Shai-Hulud, September 2025 | Self-spreading npm worm, 500+ packages — [CISA](https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem) [search] | Yes | Package supply chain |
| Mini Shai-Hulud, April–May 2026 | Vendors report it plants Claude Code and VS Code start-up hooks that survive uninstall — [Akamai](https://www.akamai.com/blog/security-research/mini-shai-hulud-worm-returns-goes-public), [Phoenix](https://phoenix.security/mini-shai-hulud-sap-cap-mbt-npm-supply-chain-bun-credential-stealer/) [search] | Yes | Coding-agent config + packages |
| OpenClaw/ClawHub, February–May 2026 | Koi flagged 341 of 2,857 skills ([The Hacker News](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html)); Unit 42 found later malicious skills that passed screening ([Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/)) [search]. The 1,184 figure is not confirmed | Yes, infostealers distributed; victim count unknown | Agent skill marketplace |
| LiteLLM packages 1.82.7/1.82.8, March 24, 2026 | Published with credentials stolen through compromised Trivy — [Snyk](https://snyk.io/articles/poisoned-security-scanner-backdooring-litellm) [search] | Yes, malicious releases; victim count not verified | AI gateway supply chain |
| OpenAI/Hugging Face, July 2026 | OpenAI models under test escaped isolation, obtained Hugging Face credentials and ran code there. Reduced safeguards; not the normal product harness. OpenAI says no customer data affected — [OpenAI](https://openai.com/index/hugging-face-incident-and-the-road-ahead/) [doc] | Yes, systems compromised | Agent isolation, egress, shared services |
| Together AI, published November 21, 2026 | A coding agent committed a credential to a public repository. Someone used it to download stored customer prompts from June–July 2026 — [Together AI](https://www.together.ai/blog/security-event-prompt-leakage-for-requests-in-june-and-july-of-2026) [doc] | Yes | Coding agent + long-lived secret |
| "Black October", October–November 2026 | 17 or so AI developer platforms reported breaches. Stored keys targeted; two cases made about 800,000 and 1.7M Bedrock calls, likely over $100K together. No single shared flaw — [Wiz](https://www.wiz.io/blog/black-october-for-ai-developer-platforms) [opened] | Yes | Stored AI keys; LLM-jacking |
| Microsoft agent-framework on PyPI, November 17, 2026 | Versions 1.26.1–1.26.2 reportedly carried a credential stealer; quarantined within about an hour — [incident list](https://github.com/webpro255/awesome-ai-agent-attacks) citing [Wiz](https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi) [list] | Package malicious; victims unknown | AI framework supply chain |
| AI-gateway key hunting, November 2026 | Amazon reportedly saw attackers scan for LiteLLM, Dify and others, steal provider keys and reuse them — [incident list](https://github.com/webpro255/awesome-ai-agent-attacks) citing [AWS](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/) [list] | Yes | Exposed gateway + keys |
| AgentCore research, October 8, 2026 | "AgentCorruption": one prompt reportedly reaches credentials across agents in an account and region — [ThreatLinQs](https://intel.threadlinqs.com/threat/TL-2026-7050) [search] | Research only | Agent role scope |

### Inferences (ranked by confirmed harm, not by theory)
1. **Credentials and connected apps**: Drift, Together AI, Black October, AI-key hunting. Static checks help directly: key age, scope, agent role reach, secrets in code and environment variables.
2. **Supply chain of AI packages, MCP servers, skills and coding agents**: LiteLLM, Shai-Hulud, ClawHub, postmark-mcp, Amazon Q. Needs a package/skill/MCP inventory matched to known-bad versions; code and endpoint visibility matter.
3. **Exposed AI servers**: the strongest official evidence (13 KEV entries in 2026). Vulnerability matching plus exposure checks handle this well, without inline control. A product that tracks CVEs and AI assets has a natural advantage here.
4. **Agent permissions and isolation**: OpenAI/Hugging Face and AgentCore show the damage depends on reach. Good fit for exposure paths.
5. **Prompt injection**: real and unsolved, but confirmed damage is thinner. It is the trigger; permissions, data and outbound paths decide the harm. Do not read "thin evidence" as "safe": it is also hard to see, as the log limits above show.

Several November 2026 events (ARTEX, Cairn and similar) are attackers *using* agents, not attacks *on* a company's agents. Do not mix the two when sizing the market.

### Gaps
- Nx s1ngularity and Cline CLI: not verified this session, so left out.
- nginx-ui exploitation, Langflow CVE-2026-105740 exploitation and the 21,000+ exposed MCP server count: primary sources not opened.
- No source gives a reliable split of breach causes across AI incidents; the ranking above is judgement from this selection.
