from __future__ import annotations

import re
import sys
from typing import Any, List, Optional, Tuple

class Rule:
    """A secret-detection rule.

    regex     — compiled pattern; `group` selects the secret part
    keywords  — cheap lowercase pre-filter (any must occur in line)
    entropy   — minimum Shannon entropy of the secret (0 = off)
    family    — remediation family key
    """
    __slots__ = ("id", "name", "regex", "severity", "group", "keywords",
                 "entropy", "family", "custom")

    def __init__(self, rid: str, name: str, pattern: str, severity: str,
                 family: str = "generic", group: int = 0,
                 keywords: Optional[List[str]] = None, entropy: float = 0.0,
                 flags: int = 0, custom: bool = False) -> None:
        self.id = rid
        self.name = name
        self.regex = re.compile(pattern, flags)
        self.severity = severity
        self.group = group
        self.keywords = [k.lower() for k in (keywords or [])]
        self.entropy = entropy
        self.family = family
        self.custom = custom

    def prefilter(self, low_line: str) -> bool:
        if not self.keywords:
            return True
        return any(k in low_line for k in self.keywords)


_I = re.IGNORECASE


_Q = r"""['"`]?"""


_ASSIGN = r"""\s*(?:=|:=|:|=>|->|\bis\b)\s*"""


_RULE_SPECS: List[Tuple[Any, ...]] = [
    # id, name, pattern, severity, family, group, keywords, entropy, flags
    ("aws-access-key-id", "AWS Access Key ID",
     r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|A3T[A-Z0-9])[A-Z0-9]{16})\b",
     "critical", "aws", 1, ["akia", "asia", "agpa", "aida", "aroa", "aipa", "anpa", "anva", "a3t"], 0.0, 0),
    ("aws-secret-access-key", "AWS Secret Access Key",
     r"(?:aws)?_?(?:secret)_?(?:access)?_?key" + _Q + _ASSIGN + _Q + r"([A-Za-z0-9/+=]{40})" + _Q,
     "critical", "aws", 1, ["secret"], 3.5, _I),
    ("aws-session-token", "AWS Session Token",
     r"aws_?session_?token" + _Q + _ASSIGN + _Q + r"([A-Za-z0-9/+=]{100,})",
     "high", "aws", 1, ["session"], 0.0, _I),
    ("aws-mws-key", "Amazon MWS Auth Token",
     r"\b(amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
     "high", "aws", 1, ["amzn.mws"], 0.0, 0),
    ("github-pat", "GitHub Personal Access Token",
     r"\b(ghp_[A-Za-z0-9]{36})\b", "critical", "github", 1, ["ghp_"], 0.0, 0),
    ("github-fine-grained-pat", "GitHub Fine-grained PAT",
     r"\b(github_pat_[A-Za-z0-9_]{82})\b", "critical", "github", 1, ["github_pat_"], 0.0, 0),
    ("github-oauth", "GitHub OAuth Token",
     r"\b(gho_[A-Za-z0-9]{36})\b", "critical", "github", 1, ["gho_"], 0.0, 0),
    ("github-app-token", "GitHub App Token",
     r"\b((?:ghu|ghs)_[A-Za-z0-9]{36})\b", "critical", "github", 1, ["ghu_", "ghs_"], 0.0, 0),
    ("github-refresh-token", "GitHub Refresh Token",
     r"\b(ghr_[A-Za-z0-9]{36,76})\b", "high", "github", 1, ["ghr_"], 0.0, 0),
    ("gitlab-pat", "GitLab Personal Access Token",
     r"\b(glpat-[A-Za-z0-9_\-]{20})\b", "critical", "gitlab", 1, ["glpat-"], 0.0, 0),
    ("gitlab-pipeline-token", "GitLab Pipeline Trigger Token",
     r"\b(glptt-[0-9a-f]{40})\b", "high", "gitlab", 1, ["glptt-"], 0.0, 0),
    ("gitlab-runner-token", "GitLab Runner Registration Token",
     r"\b(GR1348941[A-Za-z0-9_\-]{20})\b", "high", "gitlab", 1, ["gr1348941"], 0.0, 0),
    ("slack-bot-token", "Slack Bot Token",
     r"\b(xoxb-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9]{24,34})\b", "critical", "slack", 1, ["xoxb-"], 0.0, 0),
    ("slack-user-token", "Slack User/Legacy Token",
     r"\b(xox[pare]-[0-9]{10,13}-[0-9]{10,13}[A-Za-z0-9\-]*)\b", "critical", "slack", 1,
     ["xoxp-", "xoxa-", "xoxr-", "xoxe-"], 0.0, 0),
    ("slack-app-token", "Slack App-level Token",
     r"\b(xapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+)\b", "high", "slack", 1, ["xapp-"], 0.0, _I),
    ("slack-webhook", "Slack Incoming Webhook",
     r"(https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9+/]{43,56})",
     "high", "slack", 1, ["hooks.slack.com"], 0.0, 0),
    ("stripe-secret-key", "Stripe Secret Key",
     r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b", "critical", "stripe", 1, ["_live_"], 0.0, 0),
    ("stripe-test-key", "Stripe Test Secret Key",
     r"\b((?:sk|rk)_test_[0-9a-zA-Z]{24,99})\b", "low", "stripe", 1, ["_test_"], 0.0, 0),
    ("stripe-webhook-secret", "Stripe Webhook Signing Secret",
     r"\b(whsec_[0-9a-zA-Z]{32,})\b", "high", "stripe", 1, ["whsec_"], 0.0, 0),
    ("google-api-key", "Google API Key",
     r"\b(AIza[0-9A-Za-z\-_]{35})\b", "high", "google", 1, ["aiza"], 0.0, 0),
    ("google-oauth-secret", "Google OAuth Client Secret",
     r"\b(GOCSPX-[0-9A-Za-z\-_]{28})\b", "critical", "google", 1, ["gocspx-"], 0.0, 0),
    ("google-oauth-client", "Google OAuth Client ID",
     r"\b([0-9]{8,14}-[a-z0-9]{32}\.apps\.googleusercontent\.com)\b", "low", "google", 1,
     ["googleusercontent"], 0.0, 0),
    ("gcp-service-account", "GCP Service Account Key (JSON)",
     r"(\"type\"\s*:\s*\"service_account\")", "critical", "google", 1, ["service_account"], 0.0, 0),
    ("firebase-url", "Firebase Database URL",
     r"\b([a-z0-9\-]+\.firebaseio\.com)\b", "info", "google", 1, ["firebaseio"], 0.0, 0),
    ("azure-storage-key", "Azure Storage Account Key",
     r"AccountKey=([A-Za-z0-9+/=]{86,88})", "critical", "azure", 1, ["accountkey="], 0.0, 0),
    ("azure-sas-token", "Azure SAS Token",
     r"[?&](sig=[A-Za-z0-9%+/=]{40,})", "high", "azure", 1, ["sig="], 0.0, 0),
    ("azure-client-secret", "Azure AD Client Secret",
     r"\b([A-Za-z0-9_~.\-]{3}8Q~[A-Za-z0-9_~.\-]{31,34})\b", "critical", "azure", 1, ["8q~"], 0.0, 0),
    ("private-key-rsa", "RSA Private Key",
     r"(-----BEGIN RSA PRIVATE KEY-----)", "critical", "privkey", 1, ["begin rsa private"], 0.0, 0),
    ("private-key-openssh", "OpenSSH Private Key",
     r"(-----BEGIN OPENSSH PRIVATE KEY-----)", "critical", "privkey", 1, ["begin openssh"], 0.0, 0),
    ("private-key-ec", "EC Private Key",
     r"(-----BEGIN EC PRIVATE KEY-----)", "critical", "privkey", 1, ["begin ec private"], 0.0, 0),
    ("private-key-dsa", "DSA Private Key",
     r"(-----BEGIN DSA PRIVATE KEY-----)", "critical", "privkey", 1, ["begin dsa"], 0.0, 0),
    ("private-key-pkcs8", "PKCS#8 Private Key",
     r"(-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----)", "critical", "privkey", 1,
     ["private key-----"], 0.0, 0),
    ("private-key-pgp", "PGP Private Key Block",
     r"(-----BEGIN PGP PRIVATE KEY BLOCK-----)", "critical", "privkey", 1, ["pgp private"], 0.0, 0),
    ("putty-private-key", "PuTTY Private Key",
     r"(PuTTY-User-Key-File-\d+:)", "critical", "privkey", 1, ["putty-user-key"], 0.0, 0),
    ("jwt", "JSON Web Token",
     r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{10,})\b",
     "medium", "jwt", 1, ["eyj"], 0.0, 0),
    ("url-credentials", "Password in URL",
     r"\b([a-z][a-z0-9+.\-]{1,20}://[^\s:/@'\"]{1,64}:([^\s@/'\"]{3,128})@[A-Za-z0-9.\-_]+)",
     "high", "url", 2, ["://"], 0.0, _I),
    ("basic-auth-header", "HTTP Basic Auth Header",
     r"Authorization" + _Q + r"\s*[:=]\s*" + _Q + r"Basic\s+([A-Za-z0-9+/]{12,}={0,2})",
     "high", "generic", 1, ["basic"], 0.0, _I),
    ("bearer-token", "Hard-coded Bearer Token",
     r"Authorization" + _Q + r"\s*[:=]\s*" + _Q + r"Bearer\s+([A-Za-z0-9_\-.=:/+]{20,})",
     "high", "generic", 1, ["bearer"], 3.0, _I),
    ("twilio-api-key", "Twilio API Key",
     r"\b(SK[0-9a-fA-F]{32})\b", "high", "twilio", 1, ["sk"], 3.0, 0),
    ("twilio-account-sid", "Twilio Account SID",
     r"\b(AC[a-f0-9]{32})\b", "low", "twilio", 1, ["ac"], 3.0, 0),
    ("sendgrid-api-key", "SendGrid API Key",
     r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", "critical", "generic", 1, ["sg."], 0.0, 0),
    ("mailgun-api-key", "Mailgun API Key",
     r"\b(key-[0-9a-zA-Z]{32})\b", "high", "generic", 1, ["key-"], 3.2, 0),
    ("mailchimp-api-key", "Mailchimp API Key",
     r"\b([0-9a-f]{32}-us[0-9]{1,2})\b", "high", "generic", 1, ["-us"], 0.0, 0),
    ("npm-token", "npm Access Token",
     r"\b(npm_[A-Za-z0-9]{36})\b", "critical", "registry", 1, ["npm_"], 0.0, 0),
    ("npmrc-auth", "npm _authToken in .npmrc",
     r"_authToken\s*=\s*([^\s$][^\s]{10,})", "high", "registry", 1, ["_authtoken"], 0.0, 0),
    ("pypi-token", "PyPI Upload Token",
     r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})\b", "critical", "registry", 1, ["pypi-"], 0.0, 0),
    ("rubygems-key", "RubyGems API Key",
     r"\b(rubygems_[a-f0-9]{48})\b", "high", "registry", 1, ["rubygems_"], 0.0, 0),
    ("nuget-key", "NuGet API Key",
     r"\b(oy2[a-z0-9]{43})\b", "high", "registry", 1, ["oy2"], 0.0, 0),
    ("dockerhub-pat", "Docker Hub PAT",
     r"\b(dckr_pat_[A-Za-z0-9_\-]{27})\b", "high", "registry", 1, ["dckr_pat_"], 0.0, 0),
    ("docker-config-auth", "Docker config auth blob",
     r"\"auth\"\s*:\s*\"([A-Za-z0-9+/]{16,}={0,2})\"", "high", "registry", 1, ["\"auth\""], 0.0, 0),
    ("heroku-api-key", "Heroku API Key",
     r"heroku[a-z_\-]*" + _Q + _ASSIGN + _Q +
     r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
     "high", "generic", 1, ["heroku"], 0.0, _I),
    ("digitalocean-token", "DigitalOcean Token",
     r"\b(do[opr]_v1_[a-f0-9]{64})\b", "critical", "generic", 1, ["dop_v1", "doo_v1", "dor_v1"], 0.0, 0),
    ("shopify-token", "Shopify Access Token",
     r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b", "high", "generic", 1, ["shpat_", "shpca_", "shppa_", "shpss_"], 0.0, 0),
    ("telegram-bot-token", "Telegram Bot Token",
     r"\b([0-9]{8,10}:AA[0-9A-Za-z_\-]{33})\b", "high", "generic", 1, [":aa"], 0.0, 0),
    ("discord-webhook", "Discord Webhook URL",
     r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{60,70})",
     "high", "generic", 1, ["discord"], 0.0, 0),
    ("discord-bot-token", "Discord Bot Token",
     r"\b([MN][A-Za-z\d]{23,25}\.[\w\-]{6}\.[\w\-]{27,38})\b", "high", "generic", 1, [], 4.0, 0),
    ("openai-api-key", "OpenAI API Key",
     r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b",
     "critical", "generic", 1, ["t3blbkfj"], 0.0, 0),
    ("anthropic-api-key", "Anthropic API Key",
     r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,})\b", "critical", "generic", 1, ["sk-ant-"], 0.0, 0),
    ("huggingface-token", "Hugging Face Token",
     r"\b(hf_[A-Za-z]{34})\b", "high", "generic", 1, ["hf_"], 3.5, 0),
    ("square-token", "Square Access Token",
     r"\b(EAAA[A-Za-z0-9_\-]{60})\b", "high", "generic", 1, ["eaaa"], 0.0, 0),
    ("facebook-token", "Facebook Access Token",
     r"\b(EAACEdEose0cBA[0-9A-Za-z]+)\b", "high", "generic", 1, ["eaacedeose0cba"], 0.0, 0),
    ("newrelic-key", "New Relic User/License Key",
     r"\b(NRAK-[A-Z0-9]{27})\b", "high", "generic", 1, ["nrak-"], 0.0, 0),
    ("datadog-api-key", "Datadog API Key",
     r"(?:datadog|dd)_?api_?key" + _Q + _ASSIGN + _Q + r"([a-f0-9]{32})", "high", "generic", 1,
     ["api"], 0.0, _I),
    ("atlassian-token", "Atlassian API Token",
     r"\b(ATATT3[A-Za-z0-9_\-=]{180,})\b", "high", "generic", 1, ["atatt3"], 0.0, 0),
    ("hashicorp-vault-token", "HashiCorp Vault Token",
     r"\b(hvs\.[A-Za-z0-9_\-]{24,})\b", "critical", "generic", 1, ["hvs."], 0.0, 0),
    ("terraform-cloud-token", "Terraform Cloud Token",
     r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70})\b", "critical", "generic", 1, ["atlasv1"], 0.0, 0),
    ("db-connection-string", "Database Connection String with Password",
     r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:/@]+:([^\s@/]{3,})@)",
     "high", "database", 2, ["postgres", "mysql", "mariadb", "mongodb", "redis", "amqp", "mssql"], 0.0, _I),
    ("jdbc-password", "JDBC URL with Password",
     r"jdbc:[a-z]+://[^\s]*[;?&]password=([^\s;&\"']{3,})", "high", "database", 1, ["jdbc:"], 0.0, _I),
    ("password-assignment", "Hard-coded Password",
     r"(?<!::)\b(?:pass(?:word|wd)?|pwd|passphrase|db_?pass(?:word)?)" + _Q + _ASSIGN +
     r"""(['"])([^'"\s$%{}<>]{6,128})\1""",
     "medium", "generic", 2, ["pass", "pwd"], 2.5, _I),
    ("generic-secret-assignment", "Generic Secret / API Key Assignment",
     r"\b(?:[a-z0-9_.\-]*(?:api[_.\-]?key|secret|token|auth[_.\-]?key|access[_.\-]?key|"
     r"client[_.\-]?secret|private[_.\-]?key|credentials?))" + _Q + _ASSIGN +
     r"""(['"]?)([A-Za-z0-9_\-+/=.~]{16,256})\1""",
     "medium", "generic", 2, ["key", "secret", "token", "credential", "auth"], 3.6, _I),
    ("htpasswd-hash", "htpasswd / crypt Password Hash",
     r"^[A-Za-z0-9_.\-]+:(\$(?:apr1|2[aby]|5|6)\$[./A-Za-z0-9$]{20,})", "medium", "generic", 1,
     ["$apr1$", "$2a$", "$2b$", "$2y$", "$5$", "$6$"], 0.0, 0),
    ("ssh-password-flag", "sshpass / CLI password flag",
     r"(?:sshpass\s+-p|--password[= ]|mysql\s+[^\n]*-p)(['\"]?[^\s'\"$-][^\s'\"]{5,})",
     "medium", "generic", 1, ["sshpass", "--password", "mysql"], 0.0, _I),
]


def _build_rules() -> List[Rule]:
    rules: List[Rule] = []
    for spec in _RULE_SPECS:
        rid, name, pat, sevr, fam, grp, kws, ent, flags = spec
        try:
            rules.append(Rule(rid, name, pat, sevr, fam, grp, kws, ent, flags))
        except re.error as e:  # pragma: no cover — guard against typos
            print(f"[!] rule {rid} failed to compile: {e}", file=sys.stderr)
    return rules


BUILTIN_RULES: List[Rule] = _build_rules()
