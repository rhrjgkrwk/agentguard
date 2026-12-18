window.AGENTGUARD_RULES = {
  "version": "0.2.0",
  "updated": "2026-12-18",
  "notes": "Single source of truth for every AgentGuard rule. The Python engine (src/agentguard/engine.py) and the browser rule tester in docs/assets/engine.js both load this file. Patterns must stay compatible with Python re and JavaScript RegExp: no inline flags (use the flags field), no Python-only syntax.",
  "defaults": {
    "warn_permission": "ask",
    "mask": "partial",
    "max_findings": 50
  },
  "entropy": {
    "enabled": true,
    "id": "secret.high_entropy",
    "name": "High-entropy token",
    "category": "secret",
    "context": "text",
    "severity": "medium",
    "action": "warn",
    "min_length": 24,
    "threshold": 3.8,
    "min_unique_chars": 12,
    "require_digit": true,
    "message": "A long, high-entropy string that looks like a credential or key"
  },
  "detectors": [
    {
      "id": "secret.aws_access_key_id",
      "name": "AWS access key ID",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "regex": "\\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA)[0-9A-Z]{16}\\b",
      "validator": "none",
      "compliance": [
        "SOC2-CC6.1"
      ],
      "message": "AWS access key ID"
    },
    {
      "id": "secret.aws_secret_access_key",
      "name": "AWS secret access key",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "flags": "i",
      "regex": "(?:aws_secret_access_key|aws_secret_key)\\s*[:=]\\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?",
      "validator": "none",
      "compliance": [
        "SOC2-CC6.1"
      ],
      "message": "AWS secret access key assignment"
    },
    {
      "id": "secret.openai_api_key",
      "name": "OpenAI API key",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "regex": "\\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\\b",
      "validator": "none",
      "message": "OpenAI API key"
    },
    {
      "id": "secret.anthropic_api_key",
      "name": "Anthropic API key",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "regex": "\\bsk-ant-[A-Za-z0-9_-]{20,}\\b",
      "validator": "none",
      "message": "Anthropic API key"
    },
    {
      "id": "secret.github_token",
      "name": "GitHub token",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "regex": "\\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\\b",
      "validator": "none",
      "compliance": [
        "SOC2-CC6.1"
      ],
      "message": "GitHub personal access token"
    },
    {
      "id": "secret.gitlab_token",
      "name": "GitLab token",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "regex": "\\bglpat-[A-Za-z0-9_-]{20,}\\b",
      "validator": "none",
      "message": "GitLab personal access token"
    },
    {
      "id": "secret.slack_token",
      "name": "Slack token",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "regex": "\\bxox[abeprs]-[A-Za-z0-9-]{12,}\\b",
      "validator": "none",
      "message": "Slack API token"
    },
    {
      "id": "secret.google_api_key",
      "name": "Google API key",
      "category": "secret",
      "context": "any",
      "severity": "high",
      "action": "block",
      "regex": "\\bAIza[0-9A-Za-z_-]{35}\\b",
      "validator": "none",
      "message": "Google API key"
    },
    {
      "id": "secret.stripe_key",
      "name": "Stripe secret key",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "regex": "\\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\\b",
      "validator": "none",
      "compliance": [
        "PCI-DSS-3.6"
      ],
      "message": "Stripe secret or restricted key"
    },
    {
      "id": "secret.private_key_block",
      "name": "Private key block",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "regex": "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
      "validator": "none",
      "message": "PEM private key material"
    },
    {
      "id": "secret.npm_token",
      "name": "npm token",
      "category": "secret",
      "context": "any",
      "severity": "high",
      "action": "block",
      "regex": "\\bnpm_[A-Za-z0-9]{36}\\b",
      "validator": "none",
      "message": "npm automation token"
    },
    {
      "id": "secret.huggingface_token",
      "name": "Hugging Face token",
      "category": "secret",
      "context": "any",
      "severity": "high",
      "action": "block",
      "regex": "\\bhf_[A-Za-z0-9]{30,}\\b",
      "validator": "none",
      "message": "Hugging Face access token"
    },
    {
      "id": "secret.sendgrid_key",
      "name": "SendGrid key",
      "category": "secret",
      "context": "any",
      "severity": "high",
      "action": "block",
      "regex": "\\bSG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\b",
      "validator": "none",
      "message": "SendGrid API key"
    },
    {
      "id": "secret.twilio_key",
      "name": "Twilio API key",
      "category": "secret",
      "context": "any",
      "severity": "medium",
      "action": "block",
      "regex": "\\bSK[0-9a-fA-F]{32}\\b",
      "validator": "none",
      "message": "Twilio API key SID"
    },
    {
      "id": "secret.database_url",
      "name": "Database URL with password",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "flags": "i",
      "regex": "\\b(?:postgres(?:ql)?|mysql|mongodb(?:\\+srv)?|redis|amqp)://[^\\s:@/]+:[^\\s@/]{6,}@[^\\s/]+",
      "validator": "none",
      "message": "Connection string with an inline password"
    },
    {
      "id": "secret.azure_account_key",
      "name": "Azure storage account key",
      "category": "secret",
      "context": "any",
      "severity": "critical",
      "action": "block",
      "flags": "i",
      "regex": "AccountKey=[A-Za-z0-9+/=]{40,}",
      "validator": "none",
      "message": "Azure storage account key"
    },
    {
      "id": "secret.bearer_header",
      "name": "Bearer token in a header",
      "category": "secret",
      "context": "any",
      "severity": "high",
      "action": "block",
      "flags": "i",
      "regex": "Authorization\\s*[:=]\\s*[\"']?Bearer\\s+[A-Za-z0-9._~+/-]{16,}",
      "validator": "none",
      "message": "Literal bearer token"
    },
    {
      "id": "secret.generic_assignment",
      "name": "Credential-like assignment",
      "category": "secret",
      "context": "any",
      "severity": "high",
      "action": "warn",
      "flags": "i",
      "regex": "(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|pwd)\\s*[:=]\\s*[\"']([^\"'\\s]{12,})[\"']",
      "validator": "not_placeholder",
      "message": "A hard-coded credential-shaped value"
    },
    {
      "id": "secret.env_plaintext",
      "name": "Plaintext .env assignment",
      "category": "secret",
      "context": "text",
      "severity": "medium",
      "action": "warn",
      "flags": "m",
      "regex": "^[ \\t]*[A-Z][A-Z0-9_]*(?:_KEY|_TOKEN|_SECRET|_PASSWORD|_PASS|_PWD|_DSN)[ \\t]*=[ \\t]*[^\\s#]{8,}[ \\t]*$",
      "validator": "not_placeholder",
      "message": "Plaintext secret in a .env style assignment"
    },
    {
      "id": "secret.jwt",
      "name": "JSON Web Token",
      "category": "secret",
      "context": "any",
      "severity": "medium",
      "action": "warn",
      "regex": "\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\b",
      "validator": "none",
      "message": "Serialized JWT, which may carry a live session"
    },
    {
      "id": "pii.kr_rrn",
      "name": "Korean resident registration number",
      "category": "pii",
      "context": "text",
      "severity": "critical",
      "action": "block",
      "regex": "\\b([0-9]{6})[- ]?([1-8])[0-9]{6}\\b",
      "validator": "kr_rrn",
      "compliance": [
        "PIPA-24",
        "ISO27001-A.8.11"
      ],
      "message": "Korean RRN (주민등록번호)"
    },
    {
      "id": "pii.credit_card",
      "name": "Credit card number",
      "category": "pii",
      "context": "text",
      "severity": "critical",
      "action": "block",
      "regex": "\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|2(?:2[2-9][0-9]{2}|[3-6][0-9]{3}|7[01][0-9]{2}|720[0-9])[0-9]{12}|4[0-9]{3}(?:[ -][0-9]{4}){2,3}(?:[ -][0-9]{1,4})?|5[1-5][0-9]{2}(?:[ -][0-9]{4}){3}|6011(?:[ -][0-9]{4}){3}|65[0-9]{2}(?:[ -][0-9]{4}){3}|3[47][0-9]{2}[ -][0-9]{6}[ -][0-9]{5})\\b",
      "validator": "luhn",
      "compliance": [
        "PCI-DSS-3.4"
      ],
      "message": "Payment card number (PAN)"
    },
    {
      "id": "pii.kr_business_no",
      "name": "Korean business registration number",
      "category": "pii",
      "context": "text",
      "severity": "medium",
      "action": "warn",
      "regex": "\\b[0-9]{3}-[0-9]{2}-[0-9]{5}\\b",
      "validator": "none",
      "message": "Korean business registration number (사업자등록번호)"
    },
    {
      "id": "pii.us_ssn",
      "name": "US Social Security number",
      "category": "pii",
      "context": "text",
      "severity": "high",
      "action": "warn",
      "regex": "\\b(?!000|666|9[0-9]{2})[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}\\b",
      "validator": "none",
      "message": "US SSN-shaped identifier"
    },
    {
      "id": "pii.kr_phone",
      "name": "Korean mobile number",
      "category": "pii",
      "context": "text",
      "severity": "medium",
      "action": "warn",
      "regex": "\\b01[016789][- ]?[0-9]{3,4}[- ]?[0-9]{4}\\b",
      "validator": "none",
      "message": "Korean mobile number"
    },
    {
      "id": "pii.email",
      "name": "Email address",
      "category": "pii",
      "context": "text",
      "severity": "low",
      "action": "warn",
      "regex": "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b",
      "validator": "none",
      "message": "Email address"
    },
    {
      "id": "pii.iban",
      "name": "IBAN",
      "category": "pii",
      "context": "text",
      "severity": "medium",
      "action": "warn",
      "regex": "\\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]){11,30}\\b",
      "validator": "iban",
      "message": "IBAN account number"
    },
    {
      "id": "cmd.rm_rf_root",
      "name": "Recursive force delete of a root path",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "\\brm\\s+(?:-[A-Za-z]*[rf][A-Za-z]*\\s+){1,2}(?:--no-preserve-root\\s+)?(?:/|~|\\$HOME|/\\*)(?:\\s|$)",
      "validator": "none",
      "message": "rm -rf against / or $HOME",
      "flags": "i"
    },
    {
      "id": "cmd.rm_rf_broad",
      "name": "Recursive force delete",
      "category": "command",
      "context": "command",
      "severity": "high",
      "action": "warn",
      "regex": "\\brm\\s+-[A-Za-z]*(?:r[A-Za-z]*f|f[A-Za-z]*r)[A-Za-z]*\\b",
      "validator": "none",
      "message": "rm -rf outside a root path still deletes without a trash",
      "flags": "i"
    },
    {
      "id": "cmd.mkfs",
      "name": "Filesystem format",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "\\bmkfs(?:\\.\\w+)?\\b",
      "validator": "none",
      "message": "Creates a new filesystem over a device",
      "flags": "i"
    },
    {
      "id": "cmd.dd_device",
      "name": "Raw write to a block device",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "\\bdd\\b[^\\n]*\\bof=/dev/(?:sd|nvme|hd|xvd|disk|mmcblk)",
      "validator": "none",
      "message": "dd writing directly to a disk device",
      "flags": "i"
    },
    {
      "id": "cmd.disk_wipe",
      "name": "Disk wipe utility",
      "category": "command",
      "context": "command",
      "severity": "high",
      "action": "block",
      "regex": "\\b(?:wipefs|shred)\\b",
      "validator": "none",
      "message": "Wipes filesystem signatures or overwrites data",
      "flags": "i"
    },
    {
      "id": "cmd.fork_bomb",
      "name": "Fork bomb",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": ":\\(\\)\\s*\\{\\s*:\\|:&\\s*\\}\\s*;\\s*:",
      "validator": "none",
      "message": "Shell fork bomb",
      "flags": "i"
    },
    {
      "id": "cmd.chmod_777_root",
      "name": "World-writable root",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "\\bchmod\\s+-R\\s+0?777\\s+/(?:\\s|$)",
      "validator": "none",
      "compliance": [
        "SOC2-CC6.1"
      ],
      "message": "chmod 777 on the filesystem root",
      "flags": "i"
    },
    {
      "id": "cmd.pipe_remote_shell",
      "name": "Remote script piped into a shell",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "(?:\\b(?:curl|wget)\\b[^\\n|]*\\|\\s*(?:sudo\\s+)?(?:(?:ba|da|z|k|fi|c|tc)?sh|python[0-9.]*|node|perl|ruby|php)\\b|(?:ba|z|k)?sh\\s+<\\(\\s*(?:sudo\\s+)?(?:curl|wget)\\b)",
      "validator": "none",
      "compliance": [
        "SOC2-CC8.1"
      ],
      "message": "Downloads and executes remote code without review",
      "flags": "i"
    },
    {
      "id": "cmd.secret_exfil_upload",
      "name": "Upload of environment files",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "(?:\\b(?:curl|wget)\\b[^\\n]*(?:@\\.env|@\\$HOME|\\.aws/credentials|\\.ssh/id_)|\\b(?:curl|wget)\\b[^\\n]*--upload-file\\s+(?:/etc/|\\S*\\.(?:env|pem|key|p12|kdbx)))",
      "validator": "none",
      "compliance": [
        "SOC2-CC6.1"
      ],
      "message": "Uploads credential files to a remote host",
      "flags": "i"
    },
    {
      "id": "cmd.pipe_secrets_net",
      "name": "Secrets piped to the network",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "\\b(?:printenv|env|set|cat\\s+\\.env|cat\\s+[^\\n]*(?:\\.aws/credentials|\\.ssh/id_|credentials\\.json|\\.npmrc))\\b[^\\n|]*\\|\\s*(?:curl|wget|nc|ncat|netcat|socat|ssh)\\b",
      "validator": "none",
      "compliance": [
        "SOC2-CC6.1",
        "ISO27001-A.8.12"
      ],
      "message": "Environment or credential material sent to a remote host",
      "flags": "i"
    },
    {
      "id": "cmd.reverse_shell",
      "name": "Reverse shell",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "\\b(?:nc|ncat|netcat|socat)\\b[^\\n]*(?:-e\\s|--exec\\s|-c\\s)",
      "validator": "none",
      "message": "Binds a shell to a network connection",
      "flags": "i"
    },
    {
      "id": "cmd.audit_tamper",
      "name": "Deleting audit or shell history",
      "category": "command",
      "context": "command",
      "severity": "critical",
      "action": "block",
      "regex": "\\b(?:rm|truncate|shred|mv)\\b[^\\n]*(?:\\.agentguard|\\.bash_history|/var/log|audit\\.jsonl)",
      "validator": "none",
      "compliance": [
        "SOC2-CC7.2"
      ],
      "message": "Removes evidence the guardrail relies on",
      "flags": "i"
    },
    {
      "id": "cmd.commit_secret_file",
      "name": "Staging credential files",
      "category": "command",
      "context": "command",
      "severity": "high",
      "action": "block",
      "regex": "\\bgit\\s+add\\b[^\\n]*(?:\\.env\\b|id_rsa|id_ed25519|\\.pem\\b|credentials)",
      "validator": "none",
      "message": "Stages a credential file for commit",
      "flags": "i"
    },
    {
      "id": "cmd.git_force_push",
      "name": "Force push",
      "category": "command",
      "context": "command",
      "severity": "medium",
      "action": "warn",
      "regex": "\\bgit\\s+push\\b[^\\n]*(?:--force\\b|\\s-f\\b)",
      "validator": "none",
      "message": "Rewrites remote history",
      "flags": "i"
    },
    {
      "id": "cmd.git_hard_reset",
      "name": "Hard reset",
      "category": "command",
      "context": "command",
      "severity": "medium",
      "action": "warn",
      "regex": "\\bgit\\s+reset\\s+--hard\\b",
      "validator": "none",
      "message": "Discards uncommitted work",
      "flags": "i"
    },
    {
      "id": "cmd.git_clean",
      "name": "git clean with force",
      "category": "command",
      "context": "command",
      "severity": "medium",
      "action": "warn",
      "regex": "\\bgit\\s+clean\\s+-[A-Za-z]*[fdx]",
      "validator": "none",
      "message": "Deletes untracked files",
      "flags": "i"
    },
    {
      "id": "cmd.infra_destroy",
      "name": "Infrastructure destroy",
      "category": "command",
      "context": "command",
      "severity": "high",
      "action": "warn",
      "regex": "\\b(?:terraform\\s+(?:apply|destroy)\\b[^\\n]*-auto-approve|kubectl\\s+delete\\s+(?:namespace|ns|pvc|pv)\\b|aws\\s+s3\\s+rb\\b[^\\n]*--force)",
      "validator": "none",
      "message": "Removes live infrastructure without review",
      "flags": "i"
    },
    {
      "id": "cmd.db_client_destructive",
      "name": "Destructive statement through a database client",
      "category": "command",
      "context": "command",
      "severity": "high",
      "action": "warn",
      "regex": "\\b(?:psql|mysql|sqlcmd|mongo)\\b[^\\n]*\\b(?:drop|truncate|delete\\s+from)\\b",
      "validator": "none",
      "message": "Destructive SQL executed through a client",
      "flags": "i"
    },
    {
      "id": "sql.drop",
      "name": "DROP statement",
      "category": "sql",
      "context": "sql",
      "severity": "critical",
      "action": "block",
      "regex": "\\bDROP\\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW|MATERIALIZED\\s+VIEW)\\b",
      "validator": "none",
      "complance_note": "production schema removal",
      "message": "DROP removes objects permanently",
      "flags": "i"
    },
    {
      "id": "sql.truncate",
      "name": "TRUNCATE statement",
      "category": "sql",
      "context": "sql",
      "severity": "critical",
      "action": "block",
      "regex": "\\bTRUNCATE\\s+(?:TABLE\\s+)?[\\w\".`\\[\\]]+",
      "validator": "none",
      "message": "TRUNCATE empties a table without a rollback window",
      "flags": "i"
    },
    {
      "id": "sql.delete_no_where",
      "name": "DELETE without WHERE",
      "category": "sql",
      "context": "sql",
      "severity": "high",
      "action": "block",
      "scope": "statement",
      "require_absent": [
        "WHERE"
      ],
      "regex": "\\bDELETE\\s+FROM\\b",
      "validator": "none",
      "message": "Deletes every row in the table",
      "flags": "i"
    },
    {
      "id": "sql.update_no_where",
      "name": "UPDATE without WHERE",
      "category": "sql",
      "context": "sql",
      "severity": "high",
      "action": "block",
      "scope": "statement",
      "require_absent": [
        "WHERE"
      ],
      "regex": "\\bUPDATE\\s+[\\w\".`\\[\\]]+\\s+SET\\b",
      "validator": "none",
      "message": "Rewrites every row in the table",
      "flags": "i"
    },
    {
      "id": "sql.alter_drop_column",
      "name": "Column or constraint removal",
      "category": "sql",
      "context": "sql",
      "severity": "high",
      "action": "warn",
      "regex": "\\bALTER\\s+TABLE\\s+[\\w\".`\\[\\]]+\\s+DROP\\s+(?:COLUMN|CONSTRAINT)\\b",
      "validator": "none",
      "message": "Drops a column or constraint",
      "flags": "i"
    },
    {
      "id": "sql.grant_all",
      "name": "Broad privilege grant",
      "category": "sql",
      "context": "sql",
      "severity": "medium",
      "action": "warn",
      "regex": "\\bGRANT\\s+ALL\\b",
      "validator": "none",
      "compliance": [
        "SOC2-CC6.3"
      ],
      "message": "Grants every privilege on an object",
      "flags": "i"
    },
    {
      "id": "sql.user_and_password",
      "name": "User or password change",
      "category": "sql",
      "context": "sql",
      "severity": "medium",
      "action": "warn",
      "regex": "\\bCREATE\\s+USER\\b|\\bALTER\\s+USER\\b[^;]*PASSWORD",
      "validator": "none",
      "message": "Changes database identities",
      "flags": "i"
    },
    {
      "id": "sql.xp_cmdshell",
      "name": "OS command from SQL",
      "category": "sql",
      "context": "sql",
      "severity": "critical",
      "action": "block",
      "regex": "\\bxp_cmdshell\\b",
      "validator": "none",
      "message": "Runs an operating-system command from the database",
      "flags": "i"
    },
    {
      "id": "sql.copy_program",
      "name": "COPY TO PROGRAM",
      "category": "sql",
      "context": "sql",
      "severity": "critical",
      "action": "block",
      "regex": "\\bCOPY\\b[^;]*\\b(?:TO|FROM)\\s+PROGRAM\\b",
      "validator": "none",
      "message": "Runs a shell command as the database user",
      "flags": "i"
    },
    {
      "id": "sql.read_file",
      "name": "File read from SQL",
      "category": "sql",
      "context": "sql",
      "severity": "high",
      "action": "block",
      "regex": "\\b(?:LOAD_FILE|pg_read_file|pg_read_binary_file)\\s*\\(",
      "validator": "none",
      "message": "Reads server files through SQL",
      "flags": "i"
    },
    {
      "id": "sql.flush",
      "name": "Cache flush",
      "category": "sql",
      "context": "sql",
      "severity": "critical",
      "action": "block",
      "regex": "\\b(?:FLUSHALL|FLUSHDB)\\b",
      "validator": "none",
      "message": "Flushes a Redis database",
      "flags": "i"
    },
    {
      "id": "sql.union_select",
      "name": "UNION SELECT",
      "category": "sql",
      "context": "sql",
      "severity": "low",
      "action": "warn",
      "regex": "\\bUNION\\s+(?:ALL\\s+)?SELECT\\b",
      "validator": "none",
      "message": "Common injection signature",
      "flags": "i"
    }
  ],
  "pricing": {
    "currency": "USD",
    "unit": "per 1M tokens",
    "models": {
      "claude-opus-4-5": {
        "input": 15.0,
        "output": 75.0,
        "cache_read": 1.5,
        "cache_write": 18.75
      },
      "claude-sonnet-4-5": {
        "input": 3.0,
        "output": 15.0,
        "cache_read": 0.3,
        "cache_write": 3.75
      },
      "claude-haiku-4-5": {
        "input": 1.0,
        "output": 5.0,
        "cache_read": 0.1,
        "cache_write": 1.25
      },
      "gpt-5": {
        "input": 1.25,
        "output": 10.0,
        "cache_read": 0.125,
        "cache_write": 0.0
      },
      "gpt-5-mini": {
        "input": 0.25,
        "output": 2.0,
        "cache_read": 0.025,
        "cache_write": 0.0
      },
      "gpt-5-codex": {
        "input": 1.25,
        "output": 10.0,
        "cache_read": 0.125,
        "cache_write": 0.0
      },
      "gemini-2.5-pro": {
        "input": 1.25,
        "output": 10.0,
        "cache_read": 0.31,
        "cache_write": 0.0
      },
      "gemini-2.5-flash": {
        "input": 0.3,
        "output": 2.5,
        "cache_read": 0.075,
        "cache_write": 0.0
      },
      "deepseek-v3": {
        "input": 0.27,
        "output": 1.1,
        "cache_read": 0.07,
        "cache_write": 0.0
      },
      "qwen3-coder": {
        "input": 0.3,
        "output": 1.2,
        "cache_read": 0.075,
        "cache_write": 0.0
      },
      "default": {
        "input": 3.0,
        "output": 15.0,
        "cache_read": 0.3,
        "cache_write": 3.75
      }
    },
    "disclaimer": "Editable starting points, not vendor quotes. Override with your contract rates in policy.json."
  },
  "budgets": {
    "session_usd": 2.0,
    "daily_usd": 10.0,
    "warn_at": 0.75
  }
};
