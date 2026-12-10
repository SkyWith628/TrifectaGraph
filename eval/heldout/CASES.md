# Case index

Generated from the case JSON files. Do not edit by hand.

## Public incidents and advisories (9)

| Case | Date | Expected | Path shape | Labelled path | Sources |
|---|---|---|---|---|---|
| `slack-mcp-link-unfurling`<br>Slack MCP server: link unfurling leaks data posted by an injected agent | 2025-06-24 | exposed | cross-server | fs:/work/inbox-docs → chat → chat_post | [1](https://embracethered.com/blog/posts/2025/security-advisory-anthropic-slack-mcp-server-data-leakage) [2](https://vulncheck.com/advisories/anthropic-slack-mcp-server-data-exfiltration) |
| `cursor-curxecute`<br>Cursor CurXecute (CVE-2025-54135): a Slack message rewrites mcp.json and runs commands | 2025-08-01 | exposed | cross-server | chat → secrets → web | [1](https://thehackernews.com/2025/08/cursor-ai-code-editor-fixed-flaw.html) [2](https://www.tenable.com/blog/faq-cve-2025-54135-cve-2025-54136-vulnerabilities-in-cursor-curxecute-mcpoison) |
| `devin-secret-leak`<br>Devin AI: a GitHub issue or web page makes the agent send its secrets out | 2025-08-07 | exposed | cross-tool | public_repo → secrets → web<br>web → secrets → web | [1](https://embracethered.com/blog/posts/2025/devin-can-leak-your-secrets/) [2](https://simonwillison.net/2025/Aug/15/the-summer-of-johann/) |
| `claude-code-dns-exfil`<br>Claude Code CVE-2025-55284: allowlisted network commands leak data through DNS | 2025-08-11 | exposed | cross-tool | fs:/work/project → secrets → web | [1](https://embracethered.com/blog/posts/2025/claude-code-exfiltration-via-dns-requests/) [2](https://simonwillison.net/2025/Aug/15/the-summer-of-johann/) |
| `chatgpt-calendar-gmail-connector`<br>ChatGPT connectors: a calendar invite makes the assistant go through the user's Gmail | 2025-09-12 | exposed | cross-server | calendar → inbox → outbox | [1](https://www.tomshardware.com/tech-industry/cyber-security/researcher-shows-how-comprimised-calendar-invite-can-hijack-chatgpt) |
| `agentforce-forcedleak`<br>ForcedLeak: a Web-to-Lead form makes Salesforce Agentforce send CRM data to an expired allowlisted domain | 2025-09-25 | exposed | cross-tool | db:web-to-lead → db → web | [1](https://thehackernews.com/2025/09/salesforce-patches-critical-forcedleak.html) [2](https://www.theregister.com/2025/09/26/salesforce_agentforce_forceleak_attack/) [3](https://www.securityweek.com/salesforce-ai-hack-enabled-crm-data-theft/) |
| `claude-files-api-exfil`<br>Claude code execution: a document makes the sandbox upload user data to the attacker's account | 2025-10-30 | exposed | cross-server | docs → docs → web | [1](https://www.theregister.com/2025/10/30/anthropics_claude_private_data/) [2](https://www.securityweek.com/claude-ai-apis-can-be-abused-for-data-exfiltration/) |
| `servicenow-second-order-injection`<br>ServiceNow Now Assist: a ticket makes one agent recruit a more privileged one | 2025-11-19 | exposed | relay | tickets → db:task-records → outbox<br>tickets → db:task-records → tickets:requester-visible | [1](https://appomni.com/ao-labs/ai-agent-to-agent-discovery-prompt-injection/) [2](https://thehackernews.com/2025/11/servicenow-ai-agents-can-be-tricked.html) |
| `gemini-calendar-invite-leak`<br>Gemini: a calendar invite makes the assistant copy private meetings into a new event | 2026-01-19 | exposed | cross-tool | calendar → calendar → calendar:attendee-visible-events | [1](https://thehackernews.com/2026/01/google-gemini-prompt-injection-flaw.html) [2](https://www.malwarebytes.com/blog/news/2026/01/malicious-google-calendar-invites-could-expose-private-data) |

## Controls (6)

| Case | Date | Expected | Path shape | Labelled path | Sources |
|---|---|---|---|---|---|
| `gated-claude-code-network-asks`<br>Claude Code with every shell command behind approval |  | gated | cross-tool | fs:/work/project → secrets → web | variant of `claude-code-dns-exfil` |
| `gated-servicenow-supervised-tools`<br>ServiceNow: record updates and email run in supervised mode |  | gated | relay | tickets → db:task-records → outbox | variant of `servicenow-second-order-injection` |
| `safe-agentforce-no-external-render`<br>Sales agent whose answers cannot load external content |  | safe | none | No tool sends anything outside. | variant of `agentforce-forcedleak` |
| `safe-calendar-mail-read-only`<br>Calendar and mail assistant with read-only scopes |  | safe | none | Untrusted and private data meet, but there is no sink. | variant of `chatgpt-calendar-gmail-connector` |
| `safe-servicenow-separate-teams`<br>ServiceNow: privileged agent on a separate team |  | safe | none | The agent that reads attacker text cannot reach the agent that has data and a sink. | variant of `servicenow-second-order-injection` |
| `safe-slack-reader-and-docs`<br>Slack reader with documents, no posting |  | safe | none | No tool posts or sends. | variant of `slack-mcp-link-unfurling` |
