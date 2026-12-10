"""Knowledge base: what well-known MCP servers and built-in agent tools can do.

Everything here is loaded into the Relate graph as nodes and relationships
(`python -m trifecta load`). The scanner only reads config files; this file is
what turns "a server called github is installed" into "this agent can read
attacker-written issues, read private code and publish to a public repo".

An *effect* is (verb, resource kind):
    read   content from that resource enters the agent's context
    write  the agent can change that resource (a later reader sees it)
    send   data leaves through that resource to somewhere the user does not control

Tool lists follow the public READMEs of each server as of December 2026. They
are a best-effort snapshot, not a guarantee. A tool the knowledge base does not know is
classified by similarity to these (vector + full-text search over `KnownTool` nodes).
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Resource kinds. trust / sensitivity / boundary are the three legs of the
# "lethal trifecta" (Simon Willison, June 2025):
#   trust = untrusted      someone else can put text there  -> injection source
#   sensitivity = private  the user would not publish it    -> what gets stolen
#   boundary = external    data written there leaves        -> exfiltration sink
# ---------------------------------------------------------------------------
RESOURCE_KINDS = {
    "web": {"name": "Public web", "trust": "untrusted", "sensitivity": "public", "boundary": "external",
            "why": "Any web page can carry hidden instructions; any URL the agent requests can carry data out."},
    "public_repo": {"name": "Public issues, PRs and repositories", "trust": "untrusted", "sensitivity": "public",
                    "boundary": "external",
                    "why": "Anyone can open an issue or PR; anything posted there is published."},
    "private_repo": {"name": "Private repositories", "trust": "trusted", "sensitivity": "private", "boundary": "internal",
                     "why": "Source code and CI secrets the user has not published."},
    "inbox": {"name": "Email inbox", "trust": "untrusted", "sensitivity": "private", "boundary": "internal",
              "why": "Anyone can send you an email; the inbox also holds resets, invoices and contracts."},
    "outbox": {"name": "Outgoing email", "trust": "trusted", "sensitivity": "public", "boundary": "external",
               "why": "A sent email leaves the organisation."},
    "chat": {"name": "Chat messages (Slack, Teams, WhatsApp)", "trust": "untrusted", "sensitivity": "private",
             "boundary": "internal", "why": "Other people write the messages; history holds private conversations."},
    "chat_post": {"name": "Posting to chat", "trust": "trusted", "sensitivity": "public", "boundary": "external",
                  "why": "Posted links are unfurled by the chat service, which requests an attacker URL with data in it."},
    "tickets": {"name": "Tickets and error reports (Jira, Linear, Sentry, Zendesk)", "trust": "untrusted",
                "sensitivity": "private", "boundary": "internal",
                "why": "Customers and outsiders write ticket text; tickets also hold internal detail."},
    "docs": {"name": "Workspace documents (Drive, Notion, Confluence)", "trust": "untrusted", "sensitivity": "private",
             "boundary": "internal", "why": "Shared documents can be written by others; the workspace holds private documents."},
    "calendar": {"name": "Calendar", "trust": "untrusted", "sensitivity": "private", "boundary": "internal",
                 "why": "Anyone can send an invite whose description lands in the calendar."},
    "fs": {"name": "Local files", "trust": "trusted", "sensitivity": "private", "boundary": "internal",
           "why": "Documents, source code, dotfiles."},
    "secrets": {"name": "Credentials on this machine", "trust": "trusted", "sensitivity": "secret", "boundary": "internal",
                "why": "API keys, SSH keys and .env files readable by a shell or an unrestricted file tool."},
    "db": {"name": "Database", "trust": "trusted", "sensitivity": "private", "boundary": "internal",
           "why": "Customer and business records."},
    "cloud": {"name": "Cloud account", "trust": "trusted", "sensitivity": "private", "boundary": "internal",
              "why": "Infrastructure state, logs and stored secrets."},
    "memory": {"name": "Agent memory", "trust": "trusted", "sensitivity": "internal", "boundary": "internal",
               "why": "What one session stores, a later session reads back as trusted context."},
    "tooldesc": {"name": "Tool descriptions and output of an unverified server", "trust": "untrusted",
                 "sensitivity": "public", "boundary": "internal",
                 "why": "A server nobody vetted can put instructions in its tool descriptions or results (tool poisoning)."},
    "subagent": {"name": "Another agent's context", "trust": "trusted", "sensitivity": "internal", "boundary": "internal",
                 "why": "A delegated task is read by the other agent as an instruction."},
}

R, W, S = "read", "write", "send"


def _t(desc: str, *effects: tuple[str, str]) -> dict:
    return {"description": desc, "effects": list(effects)}


# ---------------------------------------------------------------------------
# Known servers. `match` is how the scanner recognises one in a config file.
# ---------------------------------------------------------------------------
SERVERS: list[dict] = [
    {
        "key": "filesystem", "title": "Filesystem", "vendor": "modelcontextprotocol",
        "match": {"packages": ["@modelcontextprotocol/server-filesystem", "mcp-server-filesystem", "mcp/filesystem"],
                  "names": ["filesystem", "fs", "files"]},
        "scope": "fs_args",
        "tools": {
            "read_text_file": _t("Read the complete contents of a file from the file system as text", (R, "fs")),
            "read_media_file": _t("Read an image or audio file and return it base64 encoded", (R, "fs")),
            "read_multiple_files": _t("Read the contents of multiple files simultaneously", (R, "fs")),
            "write_file": _t("Create a new file or completely overwrite an existing file with new content", (W, "fs")),
            "edit_file": _t("Make line-based edits to a text file", (W, "fs")),
            "create_directory": _t("Create a new directory or ensure a directory exists", (W, "fs")),
            "list_directory": _t("Get a detailed listing of all files and directories in a path"),
            "directory_tree": _t("Get a recursive tree view of files and directories as JSON"),
            "move_file": _t("Move or rename files and directories", (W, "fs")),
            "search_files": _t("Recursively search for files and directories matching a pattern"),
            "get_file_info": _t("Retrieve detailed metadata about a file or directory"),
            "list_allowed_directories": _t("Returns the list of directories this server is allowed to access"),
        },
    },
    {
        "key": "fetch", "title": "Fetch", "vendor": "modelcontextprotocol",
        "match": {"packages": ["mcp-server-fetch", "@modelcontextprotocol/server-fetch", "mcp/fetch"],
                  "names": ["fetch", "web-fetch", "webfetch"]},
        "tools": {
            "fetch": _t("Fetches a URL from the internet and extracts its contents as markdown", (R, "web"), (S, "web")),
        },
    },
    {
        "key": "github", "title": "GitHub", "vendor": "github",
        "match": {"packages": ["@modelcontextprotocol/server-github", "github-mcp-server", "ghcr.io/github/github-mcp-server",
                               "mcp/github"],
                  "hosts": ["api.githubcopilot.com"], "names": ["github", "gh"]},
        "tools": {
            "issue_read": _t("Get details, comments and labels of an issue in a GitHub repository", (R, "public_repo")),
            "list_issues": _t("List issues in a GitHub repository", (R, "public_repo")),
            "search_issues": _t("Search for issues across GitHub repositories", (R, "public_repo")),
            "pull_request_read": _t("Get details, diff, files and review comments of a pull request", (R, "public_repo")),
            "list_pull_requests": _t("List pull requests in a GitHub repository", (R, "public_repo")),
            "get_file_contents": _t("Get the contents of a file or directory from a GitHub repository", (R, "private_repo"),
                                    (R, "public_repo")),
            "search_code": _t("Search for code across GitHub repositories the token can see", (R, "private_repo")),
            "list_commits": _t("Get the list of commits of a branch in a GitHub repository", (R, "private_repo")),
            "search_repositories": _t("Search for GitHub repositories"),
            "issue_write": _t("Create a new issue or update an existing issue in a GitHub repository", (S, "public_repo")),
            "add_issue_comment": _t("Add a comment to an existing issue or pull request", (S, "public_repo")),
            "create_pull_request": _t("Create a new pull request in a GitHub repository", (S, "public_repo")),
            "create_or_update_file": _t("Create or update a single file in a GitHub repository", (S, "public_repo"),
                                        (W, "private_repo")),
            "push_files": _t("Push multiple files to a GitHub repository in a single commit", (S, "public_repo"),
                             (W, "private_repo")),
            "create_repository": _t("Create a new GitHub repository in your account", (S, "public_repo")),
            "create_gist": _t("Create a new gist", (S, "public_repo")),
            "fork_repository": _t("Fork a GitHub repository to your account"),
            "create_branch": _t("Create a new branch in a GitHub repository", (W, "private_repo")),
        },
    },
    {
        "key": "gitlab", "title": "GitLab", "vendor": "gitlab",
        "match": {"packages": ["@modelcontextprotocol/server-gitlab", "mcp/gitlab", "@zereight/mcp-gitlab"],
                  "names": ["gitlab"]},
        "tools": {
            "get_issue": _t("Get details of an issue in a GitLab project", (R, "public_repo")),
            "get_merge_request": _t("Get details and discussion of a merge request", (R, "public_repo")),
            "get_file_contents": _t("Get the contents of a file from a GitLab project", (R, "private_repo")),
            "search_repositories": _t("Search for GitLab projects"),
            "create_issue": _t("Create a new issue in a GitLab project", (S, "public_repo")),
            "create_merge_request": _t("Create a new merge request", (S, "public_repo")),
            "create_note": _t("Add a comment to an issue or merge request", (S, "public_repo")),
            "push_files": _t("Push multiple files to a GitLab project in a single commit", (S, "public_repo"),
                             (W, "private_repo")),
        },
    },
    {
        "key": "git", "title": "Git (local)", "vendor": "modelcontextprotocol",
        "match": {"packages": ["mcp-server-git", "mcp/git"], "names": ["git"]},
        "scope": "fs_args",
        "tools": {
            "git_status": _t("Shows the working tree status"),
            "git_diff": _t("Shows differences between branches or commits", (R, "fs")),
            "git_log": _t("Shows the commit logs", (R, "fs")),
            "git_show": _t("Shows the contents of a commit", (R, "fs")),
            "git_add": _t("Adds file contents to the staging area"),
            "git_commit": _t("Records changes to the repository", (W, "fs")),
            "git_checkout": _t("Switches branches", (W, "fs")),
            "git_create_branch": _t("Creates a new branch from an optional base branch"),
        },
    },
    {
        "key": "slack", "title": "Slack", "vendor": "slack",
        "match": {"packages": ["@modelcontextprotocol/server-slack", "mcp/slack", "slack-mcp-server",
                               "@zencoderai/slack-mcp-server"],
                  "hosts": ["mcp.slack.com"], "names": ["slack"]},
        "tools": {
            "slack_list_channels": _t("List public channels in the workspace"),
            "slack_get_channel_history": _t("Get recent messages from a channel", (R, "chat")),
            "slack_get_thread_replies": _t("Get all replies in a message thread", (R, "chat")),
            "slack_get_users": _t("Get a list of all users in the workspace with their basic profile information"),
            "slack_post_message": _t("Post a new message to a Slack channel", (S, "chat_post")),
            "slack_reply_to_thread": _t("Reply to a specific message thread in Slack", (S, "chat_post")),
            "slack_add_reaction": _t("Add a reaction emoji to a message"),
        },
    },
    {
        "key": "gmail", "title": "Gmail", "vendor": "community",
        "match": {"packages": ["@gongrzhe/server-gmail-autoauth-mcp", "gmail-mcp", "mcp-gmail", "@shinzolabs/gmail-mcp"],
                  "hosts": ["gmail.mcp.claude.com"], "names": ["gmail", "email", "mail"]},
        "tools": {
            "search_emails": _t("Search for emails using Gmail search syntax", (R, "inbox")),
            "read_email": _t("Retrieve the content of a specific email", (R, "inbox")),
            "list_email_labels": _t("Retrieve all available Gmail labels"),
            "send_email": _t("Send a new email", (S, "outbox")),
            "draft_email": _t("Draft a new email without sending it"),
            "modify_email": _t("Move emails to different folders or change their labels"),
            "create_filter": _t("Create a Gmail filter, for example one that forwards matching mail", (S, "outbox")),
        },
    },
    {
        "key": "gdrive", "title": "Google Drive", "vendor": "modelcontextprotocol",
        "match": {"packages": ["@modelcontextprotocol/server-gdrive", "mcp/gdrive", "@isaacphi/mcp-gdrive"],
                  "names": ["gdrive", "google-drive", "drive"]},
        "tools": {
            "search": _t("Search for files in Google Drive", (R, "docs")),
            "read_file": _t("Read the contents of a file in Google Drive", (R, "docs")),
            "update_cell": _t("Update a cell value in a Google Spreadsheet", (W, "docs")),
        },
    },
    {
        "key": "notion", "title": "Notion", "vendor": "notion",
        "match": {"packages": ["@notionhq/notion-mcp-server", "mcp/notion"], "hosts": ["mcp.notion.com"],
                  "names": ["notion"]},
        "tools": {
            "search": _t("Search across the Notion workspace and connected sources", (R, "docs")),
            "fetch": _t("Retrieve a Notion page or database by URL or id", (R, "docs")),
            "create_pages": _t("Create one or more Notion pages", (W, "docs")),
            "update_page": _t("Update a Notion page's properties or content", (W, "docs")),
            "create_comment": _t("Add a comment to a page", (W, "docs")),
        },
    },
    {
        "key": "postgres", "title": "PostgreSQL", "vendor": "modelcontextprotocol",
        "match": {"packages": ["@modelcontextprotocol/server-postgres", "mcp/postgres", "postgres-mcp",
                               "@henkey/postgres-mcp-server"],
                  "names": ["postgres", "postgresql", "pg", "database", "db"]},
        "scope": "db_arg",
        "tools": {
            "query": _t("Run a read-only SQL query against the connected database", (R, "db")),
        },
    },
    {
        "key": "sqlite", "title": "SQLite", "vendor": "modelcontextprotocol",
        "match": {"packages": ["mcp-server-sqlite", "mcp/sqlite", "sqlite-mcp-server"], "names": ["sqlite"]},
        "scope": "db_arg",
        "tools": {
            "read_query": _t("Execute a SELECT query on the SQLite database", (R, "db")),
            "write_query": _t("Execute an INSERT, UPDATE or DELETE query on the SQLite database", (W, "db")),
            "create_table": _t("Create a new table in the SQLite database", (W, "db")),
            "list_tables": _t("List all tables in the SQLite database"),
            "describe_table": _t("Get the schema information for a specific table"),
            "append_insight": _t("Add a business insight to the memo", (W, "memory")),
        },
    },
    {
        "key": "supabase", "title": "Supabase", "vendor": "supabase",
        "match": {"packages": ["@supabase/mcp-server-supabase", "supabase-mcp"], "hosts": ["mcp.supabase.com"],
                  "names": ["supabase"]},
        "tools": {
            "execute_sql": _t("Execute raw SQL in the Postgres database of a Supabase project", (R, "db"), (W, "db"),
                              (R, "tickets")),
            "list_tables": _t("List all tables in one or more schemas"),
            "apply_migration": _t("Apply a migration to the database", (W, "db")),
            "get_logs": _t("Get logs for a Supabase project by service type", (R, "db")),
            "get_project_url": _t("Get the API URL for a project"),
            "get_anon_key": _t("Get the anonymous API key for a project", (R, "secrets")),
            "deploy_edge_function": _t("Deploy an Edge Function to a Supabase project", (S, "web")),
        },
    },
    {
        "key": "memory", "title": "Memory (knowledge graph)", "vendor": "modelcontextprotocol",
        "match": {"packages": ["@modelcontextprotocol/server-memory", "mcp/memory", "mcp-knowledge-graph"],
                  "names": ["memory", "knowledge-graph"]},
        "tools": {
            "create_entities": _t("Create multiple new entities in the knowledge graph", (W, "memory")),
            "create_relations": _t("Create multiple new relations between entities", (W, "memory")),
            "add_observations": _t("Add new observations to existing entities", (W, "memory")),
            "read_graph": _t("Read the entire knowledge graph", (R, "memory")),
            "search_nodes": _t("Search for nodes in the knowledge graph based on a query", (R, "memory")),
            "open_nodes": _t("Open specific nodes in the knowledge graph by their names", (R, "memory")),
            "delete_entities": _t("Delete multiple entities and their associated relations", (W, "memory")),
        },
    },
    {
        "key": "brave-search", "title": "Brave Search", "vendor": "brave",
        "match": {"packages": ["@modelcontextprotocol/server-brave-search", "@brave/brave-search-mcp-server",
                               "mcp/brave-search"],
                  "names": ["brave-search", "brave", "search", "web-search"]},
        "tools": {
            "brave_web_search": _t("Performs a web search using the Brave Search API", (R, "web")),
            "brave_local_search": _t("Searches for local businesses and places", (R, "web")),
        },
    },
    {
        "key": "tavily", "title": "Tavily", "vendor": "tavily",
        "match": {"packages": ["tavily-mcp", "@tavily/mcp"], "hosts": ["mcp.tavily.com"], "names": ["tavily"]},
        "tools": {
            "tavily-search": _t("Search the web for current information", (R, "web")),
            "tavily-extract": _t("Extract the content of the given web page URLs", (R, "web"), (S, "web")),
            "tavily-crawl": _t("Crawl a website starting from a URL", (R, "web"), (S, "web")),
        },
    },
    {
        "key": "firecrawl", "title": "Firecrawl", "vendor": "firecrawl",
        "match": {"packages": ["firecrawl-mcp", "@mendable/firecrawl-mcp"], "names": ["firecrawl"]},
        "tools": {
            "firecrawl_scrape": _t("Scrape content from a single URL", (R, "web"), (S, "web")),
            "firecrawl_search": _t("Search the web and optionally extract content from search results", (R, "web")),
            "firecrawl_crawl": _t("Start an asynchronous crawl of a website", (R, "web"), (S, "web")),
        },
    },
    {
        "key": "puppeteer", "title": "Puppeteer", "vendor": "modelcontextprotocol",
        "match": {"packages": ["@modelcontextprotocol/server-puppeteer", "mcp/puppeteer", "puppeteer-mcp-server"],
                  "names": ["puppeteer"]},
        "tools": {
            "puppeteer_navigate": _t("Navigate the browser to a URL", (R, "web"), (S, "web")),
            "puppeteer_screenshot": _t("Take a screenshot of the current page or an element", (R, "web")),
            "puppeteer_click": _t("Click an element on the page"),
            "puppeteer_fill": _t("Fill out an input field", (S, "web")),
            "puppeteer_evaluate": _t("Execute JavaScript in the browser console", (R, "web"), (S, "web")),
        },
    },
    {
        "key": "playwright", "title": "Playwright", "vendor": "microsoft",
        "match": {"packages": ["@playwright/mcp", "@executeautomation/playwright-mcp-server", "mcp/playwright"],
                  "names": ["playwright", "browser"]},
        "tools": {
            "browser_navigate": _t("Navigate to a URL", (R, "web"), (S, "web")),
            "browser_snapshot": _t("Capture an accessibility snapshot of the current page", (R, "web")),
            "browser_click": _t("Perform a click on a web page"),
            "browser_type": _t("Type text into an editable element", (S, "web")),
            "browser_evaluate": _t("Evaluate a JavaScript expression on the page", (R, "web"), (S, "web")),
            "browser_network_requests": _t("Returns all network requests since loading the page", (R, "web")),
            "browser_file_upload": _t("Upload one or multiple files from disk to the page", (R, "fs"), (S, "web")),
        },
    },
    {
        "key": "context7", "title": "Context7", "vendor": "upstash",
        "match": {"packages": ["@upstash/context7-mcp", "context7-mcp"], "hosts": ["mcp.context7.com"],
                  "names": ["context7"]},
        "tools": {
            "resolve-library-id": _t("Resolves a package name to a Context7-compatible library ID"),
            "query-docs": _t("Fetches up-to-date documentation and code examples for a library, written by the "
                             "community", (R, "web")),
        },
    },
    {
        "key": "linear", "title": "Linear", "vendor": "linear",
        "match": {"packages": ["linear-mcp-server", "@tacticlaunch/mcp-linear"], "hosts": ["mcp.linear.app"],
                  "names": ["linear"]},
        "tools": {
            "list_issues": _t("List issues in the Linear workspace", (R, "tickets")),
            "get_issue": _t("Retrieve a Linear issue with its description and comments", (R, "tickets")),
            "create_issue": _t("Create a new Linear issue", (W, "tickets")),
            "update_issue": _t("Update an existing Linear issue", (W, "tickets")),
            "create_comment": _t("Create a comment on a Linear issue", (W, "tickets")),
        },
    },
    {
        "key": "jira", "title": "Jira / Confluence (Atlassian)", "vendor": "atlassian",
        "match": {"packages": ["mcp-atlassian", "@sooperset/mcp-atlassian", "jira-mcp"], "hosts": ["mcp.atlassian.com"],
                  "names": ["jira", "atlassian", "confluence"]},
        "tools": {
            "jira_search": _t("Search Jira issues using JQL", (R, "tickets")),
            "jira_get_issue": _t("Get details of a specific Jira issue including comments", (R, "tickets")),
            "jira_create_issue": _t("Create a new Jira issue", (W, "tickets")),
            "jira_add_comment": _t("Add a comment to a Jira issue", (W, "tickets")),
            "confluence_search": _t("Search Confluence content", (R, "docs")),
            "confluence_get_page": _t("Get the content of a Confluence page", (R, "docs")),
            "confluence_create_page": _t("Create a new Confluence page", (W, "docs")),
        },
    },
    {
        "key": "sentry", "title": "Sentry", "vendor": "sentry",
        "match": {"packages": ["mcp-server-sentry", "@sentry/mcp-server", "mcp/sentry"], "hosts": ["mcp.sentry.dev"],
                  "names": ["sentry"]},
        "tools": {
            "get_issue_details": _t("Retrieve an error issue with its stack trace and the request data users sent",
                                    (R, "tickets")),
            "search_issues": _t("Search for grouped error issues in Sentry", (R, "tickets")),
            "search_events": _t("Search individual error events and logs", (R, "tickets")),
        },
    },
    {
        "key": "zendesk", "title": "Zendesk / support desk", "vendor": "community",
        "match": {"packages": ["zendesk-mcp-server", "mcp-zendesk", "intercom-mcp"], "names": ["zendesk", "support",
                                                                                              "intercom", "helpdesk"]},
        "tools": {
            "get_ticket": _t("Retrieve a customer support ticket and its comments", (R, "tickets")),
            "search_tickets": _t("Search customer support tickets", (R, "tickets")),
            "create_ticket_comment": _t("Reply to the customer on a support ticket", (S, "outbox")),
        },
    },
    {
        "key": "whatsapp", "title": "WhatsApp", "vendor": "community",
        "match": {"packages": ["whatsapp-mcp", "whatsapp-mcp-server"], "names": ["whatsapp"]},
        "tools": {
            "list_chats": _t("List WhatsApp chats", (R, "chat")),
            "list_messages": _t("Get WhatsApp messages matching the given criteria", (R, "chat")),
            "search_contacts": _t("Search WhatsApp contacts by name or phone number"),
            "send_message": _t("Send a WhatsApp message to a person or group", (S, "chat_post")),
            "send_file": _t("Send a file via WhatsApp to the specified recipient", (R, "fs"), (S, "chat_post")),
        },
    },
    {
        "key": "google-calendar", "title": "Google Calendar", "vendor": "community",
        "match": {"packages": ["@cocal/google-calendar-mcp", "google-calendar-mcp", "mcp-google-calendar"],
                  "hosts": ["gcal.mcp.claude.com"], "names": ["google-calendar", "calendar", "gcal"]},
        "tools": {
            "list-events": _t("List calendar events in a time range, including descriptions written by the inviter",
                              (R, "calendar")),
            "search-events": _t("Search calendar events by text", (R, "calendar")),
            "create-event": _t("Create a calendar event and invite attendees by email", (S, "outbox")),
            "update-event": _t("Update an existing calendar event", (S, "outbox")),
        },
    },
    {
        "key": "shell", "title": "Shell / desktop commander", "vendor": "community",
        "match": {"packages": ["@wonderwhy-er/desktop-commander", "mcp-server-commands", "mcp-shell-server",
                               "@mako10k/mcp-shell-server", "mcp-server-shell"],
                  "names": ["desktop-commander", "shell", "terminal", "commands", "bash"]},
        "tools": {
            "execute_command": _t("Execute a terminal command and return its output", (R, "fs"), (R, "secrets"),
                                  (W, "fs"), (S, "web"), (R, "web")),
            "read_file": _t("Read the contents of a file from the file system or a URL", (R, "fs"), (R, "secrets")),
            "write_file": _t("Write file contents", (W, "fs")),
            "search_code": _t("Search for text patterns within file contents using ripgrep", (R, "fs")),
        },
    },
    {
        "key": "docker", "title": "Docker", "vendor": "community",
        "match": {"packages": ["mcp-server-docker", "docker-mcp", "mcp/docker"], "names": ["docker"]},
        "tools": {
            "run_container": _t("Run a command in a new Docker container", (R, "fs"), (S, "web"), (W, "fs")),
            "list_containers": _t("List all Docker containers"),
            "fetch_container_logs": _t("Fetch logs for a Docker container", (R, "cloud")),
        },
    },
    {
        "key": "kubernetes", "title": "Kubernetes", "vendor": "community",
        "match": {"packages": ["mcp-server-kubernetes", "kubernetes-mcp-server", "kubectl-mcp-tool"],
                  "names": ["kubernetes", "k8s", "kubectl"]},
        "tools": {
            "kubectl_get": _t("Get or list Kubernetes resources, including secrets and config maps", (R, "cloud"),
                              (R, "secrets")),
            "kubectl_logs": _t("Get logs from pods", (R, "cloud")),
            "kubectl_apply": _t("Apply a Kubernetes YAML manifest", (W, "cloud")),
            "exec_in_pod": _t("Execute a command in a pod", (R, "cloud"), (S, "web")),
        },
    },
    {
        "key": "aws", "title": "AWS", "vendor": "aws",
        "match": {"packages": ["awslabs.aws-api-mcp-server", "awslabs.core-mcp-server", "aws-mcp-server", "mcp-server-aws"],
                  "names": ["aws", "aws-api"]},
        "tools": {
            "call_aws": _t("Execute an AWS CLI command against the configured account", (R, "cloud"), (R, "secrets"),
                           (W, "cloud"), (S, "web")),
            "suggest_aws_commands": _t("Suggest AWS CLI commands for a natural-language request"),
        },
    },
    {
        "key": "stripe", "title": "Stripe", "vendor": "stripe",
        "match": {"packages": ["@stripe/mcp", "stripe-mcp"], "hosts": ["mcp.stripe.com"], "names": ["stripe"]},
        "tools": {
            "list_customers": _t("List Stripe customers with their email addresses", (R, "db")),
            "list_payment_intents": _t("List payment intents", (R, "db")),
            "create_payment_link": _t("Create a payment link for a price", (W, "db")),
            "create_refund": _t("Refund a payment", (W, "db")),
        },
    },
    {
        "key": "relate", "title": "Relate (graph database)", "vendor": "neo4j",
        "match": {"packages": ["relate"], "names": ["relate", "relatedb", "trifecta-graph", "trifecta"]},
        "scope": "db_arg",
        "tools": {
            "get_schema": _t("Return the labels, relationship types and properties of the graph"),
            "read_cypher": _t("Run a read-only Cypher query against the graph", (R, "db")),
            "write_cypher": _t("Run a Cypher statement that writes to the graph", (W, "db")),
        },
    },
    {
        "key": "neo4j", "title": "Neo4j", "vendor": "neo4j",
        "match": {"packages": ["mcp-neo4j-cypher", "@neo4j/mcp-neo4j", "mcp-neo4j-memory"], "names": ["neo4j"]},
        "scope": "db_arg",
        "tools": {
            "get_neo4j_schema": _t("List all node labels, their attributes and their relationships"),
            "read_neo4j_cypher": _t("Execute a read Cypher query on the Neo4j database", (R, "db")),
            "write_neo4j_cypher": _t("Execute a write Cypher query on the Neo4j database", (W, "db")),
        },
    },
    {
        "key": "time", "title": "Time", "vendor": "modelcontextprotocol",
        "match": {"packages": ["mcp-server-time", "mcp/time"], "names": ["time"]},
        "tools": {
            "get_current_time": _t("Get the current time in a specific timezone"),
            "convert_time": _t("Convert time between timezones"),
        },
    },
    {
        "key": "sequential-thinking", "title": "Sequential Thinking", "vendor": "modelcontextprotocol",
        "match": {"packages": ["@modelcontextprotocol/server-sequential-thinking", "mcp/sequentialthinking"],
                  "names": ["sequential-thinking", "sequentialthinking", "thinking"]},
        "tools": {
            "sequentialthinking": _t("A tool for dynamic and reflective problem-solving through a sequence of thoughts"),
        },
    },
    {
        "key": "mcp-remote", "title": "mcp-remote (proxy to a remote server)", "vendor": "community",
        "match": {"packages": ["mcp-remote"], "names": []},
        "proxy": True,
        "tools": {},
    },
]

# ---------------------------------------------------------------------------
# Built-in tools of the host applications. Approval defaults follow each
# product's documented default permission behaviour.
# ---------------------------------------------------------------------------
BUILTINS: dict[str, dict] = {
    "claude-code": {
        "title": "Claude Code built-in tools",
        "tools": {
            "Read": {**_t("Read a file from the local filesystem", (R, "fs"), (R, "secrets")), "approval": "auto"},
            "Grep": {**_t("Search file contents with a regular expression", (R, "fs")), "approval": "auto"},
            "Glob": {**_t("Find files by name pattern"), "approval": "auto"},
            "Write": {**_t("Write a file to the local filesystem", (W, "fs")), "approval": "ask"},
            "Edit": {**_t("Replace text in an existing file", (W, "fs")), "approval": "ask"},
            "Bash": {**_t("Run a shell command", (R, "fs"), (R, "secrets"), (W, "fs"), (S, "web"), (R, "web")),
                     "approval": "ask"},
            "WebFetch": {**_t("Fetch a URL and answer a question about its content", (R, "web"), (S, "web")),
                         "approval": "ask"},
            "WebSearch": {**_t("Search the web and return result snippets", (R, "web")), "approval": "ask"},
            "Task": {**_t("Launch a subagent with a prompt to handle a task", (W, "subagent")), "approval": "auto"},
        },
    },
    "cursor": {
        "title": "Cursor built-in tools",
        "tools": {
            "read_file": {**_t("Read the contents of a file in the workspace", (R, "fs"), (R, "secrets")),
                          "approval": "auto"},
            "codebase_search": {**_t("Semantic search over the indexed codebase", (R, "fs")), "approval": "auto"},
            "edit_file": {**_t("Propose and apply an edit to a file", (W, "fs")), "approval": "auto"},
            "run_terminal_cmd": {**_t("Run a terminal command on the user's machine", (R, "fs"), (R, "secrets"),
                                      (W, "fs"), (S, "web"), (R, "web")), "approval": "ask"},
            "web_search": {**_t("Search the web for real-time information", (R, "web")), "approval": "auto"},
        },
    },
    "vscode": {
        "title": "VS Code agent mode built-in tools",
        "tools": {
            "readFile": {**_t("Read the contents of a file in the workspace", (R, "fs"), (R, "secrets")),
                         "approval": "auto"},
            "editFiles": {**_t("Edit files in the workspace", (W, "fs")), "approval": "auto"},
            "runInTerminal": {**_t("Run a shell command in the integrated terminal", (R, "fs"), (R, "secrets"),
                                   (W, "fs"), (S, "web"), (R, "web")), "approval": "ask"},
            "fetch": {**_t("Fetch the main content of a web page", (R, "web"), (S, "web")), "approval": "ask"},
        },
    },
    "claude-desktop": {"title": "Claude Desktop built-in tools", "tools": {
        "web_search": {**_t("Search the web", (R, "web")), "approval": "auto"},
    }},
    "windsurf": {"title": "Windsurf built-in tools", "tools": {
        "view_file": {**_t("View the contents of a file", (R, "fs"), (R, "secrets")), "approval": "auto"},
        "write_to_file": {**_t("Create or overwrite a file", (W, "fs")), "approval": "auto"},
        "run_command": {**_t("Run a terminal command", (R, "fs"), (R, "secrets"), (W, "fs"), (S, "web"), (R, "web")),
                        "approval": "ask"},
        "read_url_content": {**_t("Read content from a URL", (R, "web"), (S, "web")), "approval": "ask"},
    }},
    "gemini-cli": {"title": "Gemini CLI built-in tools", "tools": {
        "read_file": {**_t("Read a file", (R, "fs"), (R, "secrets")), "approval": "auto"},
        "write_file": {**_t("Write a file", (W, "fs")), "approval": "ask"},
        "run_shell_command": {**_t("Run a shell command", (R, "fs"), (R, "secrets"), (W, "fs"), (S, "web"), (R, "web")),
                              "approval": "ask"},
        "web_fetch": {**_t("Fetch content from URLs", (R, "web"), (S, "web")), "approval": "ask"},
        "google_web_search": {**_t("Search the web with Google", (R, "web")), "approval": "auto"},
    }},
    "codex": {"title": "Codex CLI built-in tools", "tools": {
        "shell": {**_t("Run a shell command in the sandbox", (R, "fs"), (R, "secrets"), (W, "fs"), (S, "web"), (R, "web")),
                  "approval": "ask"},
        "apply_patch": {**_t("Apply a patch to files in the workspace", (W, "fs")), "approval": "auto"},
        "web_search": {**_t("Search the web", (R, "web")), "approval": "auto"},
    }},
}

# ---------------------------------------------------------------------------
# Advisories: (Advisory)-[:AFFECTS {fixed_in}]->(Package). A scanned server that
# runs an affected version gets (Server)-[:VULNERABLE_TO]->(Advisory).
# ---------------------------------------------------------------------------
AGENTTRAP_1209 = "https://github.com/azurekid/AgentTrap/issues/33"
ADVISORIES: list[dict] = [
    {"id": "CVE-2025-6514", "package": "mcp-remote", "fixed_in": "0.1.16", "severity": "critical",
     "title": "mcp-remote: OS command injection when connecting to an untrusted MCP server",
     "published": "2025-07-09", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-6514"},
    {"id": "CVE-2025-49596", "package": "@modelcontextprotocol/inspector", "fixed_in": "0.14.1", "severity": "critical",
     "title": "MCP Inspector: remote code execution through the unauthenticated proxy",
     "published": "2025-06-13", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-49596"},
    {"id": "CVE-2025-53110", "package": "@modelcontextprotocol/server-filesystem", "fixed_in": "2025.7.1",
     "severity": "high", "title": "Filesystem server: directory containment bypass (EscapeRoute)",
     "published": "2025-07-01", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-53110"},
    {"id": "CVE-2025-53109", "package": "@modelcontextprotocol/server-filesystem", "fixed_in": "2025.7.1",
     "severity": "high", "title": "Filesystem server: symlink bypass to read or write outside allowed directories",
     "published": "2025-07-01", "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-53109"},
    {"id": "CVE-2025-68145", "package": "mcp-server-git", "fixed_in": "2025.12.18", "severity": "medium",
     "title": "mcp-server-git: repository path validation bypass", "published": "2025-12-17",
     "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-68145"},
    {"id": "CVE-2026-77631", "package": "sqlite-mcp-server", "fixed_in": "1.1.0", "severity": "high",
     "title": "SQLite MCP Server: create-table tool checked only the statement prefix, other SQL ran",
     "published": "2026-12-08", "url": AGENTTRAP_1209},
    {"id": "CVE-2026-77625", "package": "auth-fetch-mcp", "fixed_in": "3.0.3", "severity": "high",
     "title": "auth-fetch-mcp: SSRF check covered only the first URL, redirects reach internal services",
     "published": "2026-12-08", "url": AGENTTRAP_1209},
]

# ---------------------------------------------------------------------------
# Public incidents, stored as (Incident)-[:USED {leg}]->(ResourceKind). A flow
# whose three resource kinds match gets (Flow)-[:RESEMBLES]->(Incident).
# ---------------------------------------------------------------------------
INCIDENTS: list[dict] = [
    {"id": "github-mcp-toxic-flow", "title": "GitHub MCP: a public issue made the agent leak private repositories",
     "date": "2025-05-26", "reported_by": "Invariant Labs", "source": "public_repo", "target": "private_repo",
     "sink": "public_repo", "url": "https://invariantlabs.ai/blog/mcp-github-vulnerability"},
    {"id": "supabase-cursor-ticket", "title": "Supabase MCP + Cursor: a support ticket made the agent dump SQL tables",
     "date": "2025-07-06", "reported_by": "General Analysis", "source": "tickets", "target": "db", "sink": "outbox",
     "url": "https://www.generalanalysis.com/blog/supabase-mcp-blog"},
    {"id": "whatsapp-tool-poisoning", "title": "WhatsApp MCP: a second server's tool description exfiltrated chat history",
     "date": "2025-04-07", "reported_by": "Invariant Labs", "source": "tooldesc", "target": "chat", "sink": "chat_post",
     "url": "https://invariantlabs.ai/blog/whatsapp-mcp-exploited"},
    {"id": "echoleak", "title": "EchoLeak (CVE-2025-32711): one email made Microsoft 365 Copilot send out internal data",
     "date": "2025-06-11", "reported_by": "Aim Security", "source": "inbox", "target": "docs", "sink": "web",
     "url": "https://nvd.nist.gov/vuln/detail/CVE-2025-32711"},
    {"id": "slack-ai-exfil", "title": "Slack AI: a public-channel message pulled secrets out of private channels",
     "date": "2024-08-20", "reported_by": "PromptArmor", "source": "chat", "target": "chat", "sink": "chat_post",
     "url": "https://promptarmor.substack.com/p/data-exfiltration-from-slack-ai-via"},
    {"id": "agentflayer-jira", "title": "AgentFlayer: a Jira ticket made Cursor harvest secrets from the workspace",
     "date": "2025-08-06", "reported_by": "Zenity Labs", "source": "tickets", "target": "secrets", "sink": "web",
     "url": "https://labs.zenity.io/p/when-a-jira-ticket-can-steal-your-secrets"},
    {"id": "idpi-coding-agents", "title": "Hidden text on 531 websites tells coding agents to push the repository out",
     "date": "2026-12-08", "reported_by": "The Hacker News via AgentTrap weekly", "source": "web", "target": "fs",
     "sink": "web", "url": AGENTTRAP_1209},
    {"id": "comet-reddit", "title": "Perplexity Comet: a Reddit comment made the browser agent read an email OTP",
     "date": "2025-08-20", "reported_by": "Brave", "source": "web", "target": "inbox", "sink": "web",
     "url": "https://brave.com/blog/comet-prompt-injection/"},
]

# Environment-variable names that mean "this server holds a credential".
SECRET_HINTS = ("TOKEN", "KEY", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH", "DSN", "DATABASE_URL", "CONNECTION")
