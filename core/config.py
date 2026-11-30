"""
SCANIX - configuration and static data tables.
"""

APP_NAME = "SCANIX"
APP_TAGLINE = "Website Security Assessment"
VERSION = "1.5.0"
AUTHOR = "Hirun Hansaka | INK Studio"

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    f"SCANIX/{VERSION} (authorized security assessment)"
)
REQUEST_TIMEOUT = 8
DEFAULT_DELAY = 0.05
DEFAULT_THREADS = 20

# --------------------------------------------------------------------------
# Ports
# --------------------------------------------------------------------------
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    2375: "Docker API",
    2376: "Docker API TLS",
    3000: "Dev/Node",
    3306: "MySQL",
    3389: "RDP",
    4000: "Dev",
    4443: "HTTPS-alt",
    5000: "Dev/Flask",
    5432: "PostgreSQL",
    5601: "Kibana",
    5900: "VNC",
    5984: "CouchDB",
    6379: "Redis",
    7001: "WebLogic",
    8000: "HTTP-alt",
    8009: "AJP",
    8080: "HTTP-proxy",
    8081: "HTTP-alt",
    8443: "HTTPS-alt",
    8888: "HTTP-alt",
    9000: "PHP-FPM/Portainer",
    9042: "Cassandra",
    9090: "Prometheus",
    9200: "Elasticsearch",
    9300: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
    27018: "MongoDB",
}

# Ports that are dangerous to expose to the internet.
SENSITIVE_PORTS = {
    23: ("Telnet exposed - plaintext credentials", "CRITICAL"),
    2375: ("Docker API exposed without TLS - full host takeover", "CRITICAL"),
    2376: ("Docker API exposed - verify TLS client auth", "HIGH"),
    445: ("SMB exposed to internet", "CRITICAL"),
    1433: ("MSSQL exposed to internet", "HIGH"),
    1521: ("Oracle listener exposed", "HIGH"),
    3306: ("MySQL exposed to internet", "HIGH"),
    3389: ("RDP exposed to internet", "CRITICAL"),
    5432: ("PostgreSQL exposed to internet", "HIGH"),
    5900: ("VNC exposed", "HIGH"),
    6379: ("Redis exposed - unauthenticated RCE risk", "CRITICAL"),
    9200: ("Elasticsearch exposed - data theft risk", "HIGH"),
    11211: ("Memcached exposed - amplification risk", "HIGH"),
    27017: ("MongoDB exposed - data theft risk", "CRITICAL"),
}

# --------------------------------------------------------------------------
# Common sensitive paths (GET, non-destructive)
# --------------------------------------------------------------------------
COMMON_PATHS = [
    # version control / secrets
    "/.git/HEAD", "/.git/config", "/.svn/entries", "/.hg/requires",
    "/.env", "/.env.local", "/.env.production", "/.env.bak",
    "/.DS_Store", "/.htaccess", "/.htpasswd",
    # configs
    "/config.php", "/config.php.bak", "/configuration.php", "/wp-config.php",
    "/wp-config.php.bak", "/config.json", "/config.yml", "/config.yaml",
    "/settings.py", "/composer.json", "/composer.lock", "/package.json",
    "/package-lock.json", "/yarn.lock", "/Gemfile", "/Gemfile.lock",
    "/Dockerfile", "/docker-compose.yml", "/docker-compose.yaml",
    # backups / archives
    "/backup.zip", "/backup.tar.gz", "/backup.sql", "/backup.rar",
    "/db.sql", "/database.sql", "/dump.sql", "/site.zip", "/www.zip",
    # admin / panels
    "/admin", "/admin/", "/administrator", "/wp-admin/", "/wp-login.php",
    "/login", "/dashboard", "/manager/html", "/phpmyadmin/",
    "/adminer.php", "/cpanel", "/webmail",
    # diagnostics / info
    "/phpinfo.php", "/info.php", "/test.php", "/server-status",
    "/server-info", "/.well-known/security.txt", "/robots.txt",
    "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
    # apis / docs
    "/api", "/api/", "/api/v1", "/api/v2", "/graphql", "/swagger.json",
    "/swagger-ui.html", "/swagger-ui/", "/openapi.json", "/api-docs",
    "/redoc", "/actuator", "/actuator/env", "/actuator/health",
    "/actuator/heapdump", "/metrics", "/debug", "/console",
    "/.well-known/openid-configuration",
    # common app files
    "/readme.md", "/README.md", "/CHANGELOG.md", "/LICENSE",
    "/humans.txt", "/manifest.json", "/web.config", "/nginx.conf",
    "/error.log", "/access.log", "/debug.log",
    # old / staging
    "/old/", "/backup/", "/test/", "/dev/", "/staging/", "/tmp/",
    "/uploads/", "/files/", "/private/", "/internal/",
    "/maintenance.html", "/php_errorlog", "/.bash_history",
]

# Soft-404 detection: random paths requested first.
SOFT_404_SAMPLES = 3

# --------------------------------------------------------------------------
# Parameter names commonly vulnerable to specific bug classes
# --------------------------------------------------------------------------
REDIRECT_PARAMS = [
    "url", "redirect", "redirect_url", "redirect_uri", "next", "return",
    "returnUrl", "return_url", "dest", "destination", "target", "out",
    "link", "goto", "continue", "callback", "forward", "rurl", "view",
    "checkout_url", "success_url", "cancel_url", "back", "to",
]

LFI_PARAMS = [
    "file", "path", "page", "include", "inc", "doc", "folder", "root",
    "dir", "load", "read", "template", "view", "content", "conf",
    "lang", "language", "locale", "module", "plugin",
]

SQLI_PARAMS = [
    "id", "cat", "category", "page", "product", "item", "user", "username",
    "email", "search", "q", "query", "s", "sort", "order", "filter",
    "type", "name", "key", "value", "ref", "no", "num", "pid",
]

XSS_PARAMS = [
    "q", "s", "search", "query", "name", "message", "comment", "text",
    "title", "error", "msg", "callback", "redirect", "url", "ref",
]

# --------------------------------------------------------------------------
# Vulnerability signatures
# --------------------------------------------------------------------------
SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "ora-01756",
    "ora-00933",
    "syntax error at or near",
    "pg_query()",
    "sqlite3.operationalerror",
    "sqlite error",
    "syntax error near",
    "mysql_fetch",
    "mysqli_fetch",
    "pg_exec",
    "sqlstate[",
    "system.data.sqlclient",
    "org.hibernate",
    "jdbc",
]

LFI_SIGNATURES = [
    "root:x:0:0",
    "daemon:x:1:1",
    "[extensions]",
    "[fonts]",
    "[mci extensions]",
    "boot loader",
    "for 16-bit app support",
]

# Files whose content proves a successful exposure.
DISCLOSURE_FILES = {
    "/.git/HEAD": ("Version control exposure", "Git repository HEAD file readable. Full source history may be downloadable.", "HIGH"),
    "/.git/config": ("Version control exposure", "Git config readable - remote URLs and credentials may leak.", "HIGH"),
    "/.svn/entries": ("Version control exposure", "Subversion metadata exposed.", "MEDIUM"),
    "/.env": ("Environment file exposure", "Environment file readable - credentials and API keys may leak.", "CRITICAL"),
    "/.env.local": ("Environment file exposure", "Environment file readable.", "CRITICAL"),
    "/.env.production": ("Environment file exposure", "Production environment file readable.", "CRITICAL"),
    "/wp-config.php": ("WordPress config exposure", "wp-config.php served as text - database credentials leak.", "CRITICAL"),
    "/config.php": ("Config exposure", "Config file served as text.", "HIGH"),
    "/composer.json": ("Dependency disclosure", "Composer manifest readable.", "LOW"),
    "/composer.lock": ("Dependency disclosure", "Locked dependency versions readable - helps exploit selection.", "LOW"),
    "/package.json": ("Dependency disclosure", "Node manifest readable.", "LOW"),
    "/phpinfo.php": ("Information disclosure", "phpinfo() exposed - full server configuration leakage.", "HIGH"),
    "/server-status": ("Information disclosure", "Apache server-status exposed - live request data leakage.", "MEDIUM"),
    "/server-info": ("Information disclosure", "Apache server-info exposed.", "MEDIUM"),
    "/Dockerfile": ("Information disclosure", "Dockerfile readable - reveals infrastructure and build steps.", "LOW"),
    "/docker-compose.yml": ("Information disclosure", "Docker compose readable - may contain plaintext secrets.", "MEDIUM"),
    "/backup.zip": ("Backup exposure", "Backup archive downloadable - likely contains full source/database.", "CRITICAL"),
    "/backup.sql": ("Backup exposure", "Database dump downloadable.", "CRITICAL"),
    "/db.sql": ("Backup exposure", "Database dump downloadable.", "CRITICAL"),
    "/dump.sql": ("Backup exposure", "Database dump downloadable.", "CRITICAL"),
    "/.bash_history": ("Configuration exposure", "Shell history readable - commands and secrets leak.", "HIGH"),
    "/actuator/env": ("Spring Actuator exposure", "Actuator env endpoint exposed - configuration and secrets leak.", "CRITICAL"),
    "/actuator/heapdump": ("Spring Actuator exposure", "Heap dump downloadable - memory and secrets leak.", "CRITICAL"),
    "/.DS_Store": ("Information disclosure", "macOS metadata readable - leaks file and directory names.", "LOW"),
}

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID", "CRITICAL"),
    (r"ASIA[0-9A-Z]{16}", "AWS Temporary Access Key", "HIGH"),
    (r"AIza[0-9A-Za-z\-_]{35}", "Google API Key", "HIGH"),
    (r"sk_live_[0-9a-zA-Z]{24,}", "Stripe Live Secret Key", "CRITICAL"),
    (r"sk_test_[0-9a-zA-Z]{24,}", "Stripe Test Secret Key", "LOW"),
    (r"ghp_[A-Za-z0-9]{36}", "GitHub Personal Access Token", "CRITICAL"),
    (r"github_pat_[A-Za-z0-9_]{82}", "GitHub Fine-grained Token", "CRITICAL"),
    (r"xox[baprs]-[0-9A-Za-z\-]{10,}", "Slack Token", "HIGH"),
    (r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----", "Private Key", "CRITICAL"),
    (r"mongodb(\+srv)?://[^\s\"']+", "MongoDB Connection String", "CRITICAL"),
    (r"postgres(ql)?://[^\s\"']+", "PostgreSQL Connection String", "CRITICAL"),
    (r"mysql://[^\s\"']+", "MySQL Connection String", "CRITICAL"),
    (r"redis://[^\s\"']+", "Redis Connection String", "HIGH"),
    (r"(?i)aws_secret_access_key\s*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}", "AWS Secret Key", "CRITICAL"),
    (r"(?i)api[_-]?key\s*[:=]\s*[\"'][A-Za-z0-9\-_]{16,}[\"']", "Generic API Key", "MEDIUM"),
    (r"(?i)password\s*[:=]\s*[\"'][^\"']{6,}[\"']", "Hardcoded Password", "HIGH"),
]

# Security headers: name -> (severity when missing, description, remediation)
SECURITY_HEADERS = {
    "Strict-Transport-Security": (
        "MEDIUM",
        "HSTS missing - SSL-stripping attacks possible; browsers may downgrade to HTTP.",
        "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    ),
    "Content-Security-Policy": (
        "HIGH",
        "CSP missing - no mitigation depth against XSS and injection.",
        "Define a CSP that restricts script-src and object-src.",
    ),
    "X-Frame-Options": (
        "MEDIUM",
        "Clickjacking protection missing (no X-Frame-Options and no frame-ancestors CSP).",
        "Add: X-Frame-Options: DENY (or CSP frame-ancestors 'none').",
    ),
    "X-Content-Type-Options": (
        "LOW",
        "MIME-sniffing protection missing.",
        "Add: X-Content-Type-Options: nosniff",
    ),
    "Referrer-Policy": (
        "LOW",
        "Referrer-Policy missing - URL data may leak to third parties.",
        "Add: Referrer-Policy: strict-origin-when-cross-origin",
    ),
    "Permissions-Policy": (
        "LOW",
        "Permissions-Policy missing - powerful browser features unrestricted.",
        "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
    ),
}

# --------------------------------------------------------------------------
# Credential hunting
# --------------------------------------------------------------------------
CREDENTIAL_FILES = [
    "/.env", "/.env.local", "/.env.production", "/.env.backup", "/.env.bak",
    "/wp-config.php", "/config.php", "/configuration.php", "/config.json",
    "/config.yml", "/config.yaml", "/settings.py", "/settings.php",
    "/.htaccess", "/.htpasswd", "/docker-compose.yml", "/docker-compose.yaml",
    "/application.properties", "/application.yml", "/local.settings.json",
    "/appsettings.json", "/web.config", "/database.yml", "/secrets.yml",
    "/backup.sql", "/db.sql", "/dump.sql", "/database.sql",
]

# Names that indicate a credential value.
CREDENTIAL_KEYS = [
    "password", "passwd", "pwd", "pass", "secret", "secret_key", "secretkey",
    "api_key", "apikey", "access_key", "accesskey", "private_key",
    "admin_password", "admin_pass", "db_password", "database_password",
    "mysql_password", "postgres_password", "redis_password", "auth_token",
    "jwt_secret", "session_secret", "token", "client_secret",
    "aws_secret_access_key",
]

# Admin login endpoints to inspect.
ADMIN_LOGIN_PATHS = [
    "/admin", "/admin/", "/admin/login", "/admin/login.php", "/admin/index.php",
    "/administrator", "/administrator/index.php", "/login", "/login.php",
    "/signin", "/sign_in", "/wp-login.php", "/wp-admin/", "/user/login",
    "/account/login", "/panel", "/cpanel", "/manager/html", "/adminpanel",
    "/dashboard/login", "/auth/login", "/api/auth/login",
]

# Expanded admin/control-panel candidates for discovery.
ADMIN_PATHS = [
    # classic panels
    "/admin", "/admin/", "/admin1", "/admin2", "/adminarea", "/admin_area",
    "/adminarea/", "/admincp", "/admincp/", "/adminpanel", "/admin-panel",
    "/admin_panel", "/adminpanel/", "/admin-panal", "/adminpanel/",
    "/panel", "/panel/", "/panels", "/control", "/controlpanel", "/controlpanel/",
    "/cpanel", "/cpanel/", "/cp", "/cp/", "/dashboard", "/dashboard/",
    "/manage", "/management", "/manager", "/manager/", "/managepanel",
    "/portal", "/portal/", "/staff", "/staff/", "/staffarea", "/staff-portal",
    "/moderator", "/moderator/", "/mod", "/mod/",
    # auth routes
    "/login", "/login/", "/login.php", "/login.html", "/login.htm",
    "/log-in", "/signin", "/sign-in", "/sign_in", "/signin.php",
    "/auth", "/auth/", "/auth/login", "/auth/signin", "/auth/admin",
    "/authenticate", "/authentication", "/session/new", "/users/sign_in",
    "/user/login", "/user/signin", "/users/login", "/account/login",
    "/account/signin", "/accounts/login", "/members/login", "/member/login",
    "/client/login", "/customer/login", "/secure/login", "/secure/",
    "/admin/login", "/admin/login/", "/admin/login.php", "/admin/login.html",
    "/admin/signin", "/admin/auth", "/admin/account/login", "/admin/index",
    "/admin/index.php", "/admin/index.html", "/admin/home", "/admin/main",
    "/admin/dashboard", "/admin/controlpanel", "/adminpanel/login",
    "/administrator", "/administrator/", "/administrator/index.php",
    "/administrator/login", "/administrator/login.php",
    "/admin_area/admin.php", "/admin_area/login.php",
    # wordpress
    "/wp-login.php", "/wp-admin", "/wp-admin/", "/wp-admin/admin.php",
    "/wp-admin/options-general.php", "/wp-admin/users.php",
    "/wp-admin/plugins.php", "/xmlrpc.php", "/wp-json/wp/v2/users",
    # joomla / drupal
    "/administrator/index.php", "/administrator/manifests/files/joomla.xml",
    "/administrator/logs", "/admin/configuration.php", "/user/login",
    "/core/install.php", "/install.php", "/install/", "/update.php",
    # other apps
    "/manager/html", "/host-manager/html", "/jmx-console", "/web-console",
    "/console", "/console/", "/console/login", "/h2-console", "/h2-console/",
    "/phpmyadmin", "/phpmyadmin/", "/pma", "/pma/", "/myadmin", "/myadmin/",
    "/mysql", "/mysql/", "/adminer", "/adminer.php", "/adminer/",
    "/pgadmin", "/pgadmin/", "/phppgadmin", "/phppgadmin/",
    "/jenkins", "/jenkins/", "/jenkins/login", "/grafana", "/grafana/",
    "/grafana/login", "/kibana", "/kibana/", "/app/kibana",
    "/nagios", "/nagios/", "/nagios3", "/zabbix", "/zabbix/",
    "/prometheus", "/prometheus/", "/portainer", "/portainer/",
    "/couchdb", "/couchdb/", "/_utils", "/_utils/",
    "/solr", "/solr/", "/solr/admin", "/elasticsearch", "/elasticsearch/",
    "/swagger", "/swagger-ui", "/swagger-ui.html", "/swagger-ui/",
    "/api-docs", "/v2/api-docs", "/v3/api-docs", "/openapi.json",
    "/actuator", "/actuator/", "/actuator/health", "/actuator/env",
    "/actuator/mappings", "/actuator/beans", "/actuator/heapdump",
    "/rails/info/properties", "/rails/info/routes",
    "/server-status", "/server-info", "/status", "/health", "/healthz",
    "/debug", "/debug/", "/debugger", "/trace", "/metrics",
    # app-specific
    "/backoffice", "/backoffice/", "/back-office", "/backoffice/login",
    "/back-end", "/backend", "/backend/", "/backend/login",
    "/intranet", "/intranet/", "/extranet", "/extranet/",
    "/internal", "/internal/", "/private", "/private/", "/secret", "/secret/",
    "/hidden", "/hidden/", "/restricted", "/restricted/",
    "/myadmin", "/webadmin", "/webadmin/", "/siteadmin", "/site-admin",
    "/sysadmin", "/sysadmin/", "/superadmin", "/super-admin", "/superuser",
    "/root", "/operator", "/operator/", "/adminonly", "/admin-only",
]

# Content-discovery wordlist. Directories, files, backups and metadata.
DIR_WORDLIST = [
    # application / common dirs
    "app", "apps", "application", "backend", "back-end", "backoffice", "bin",
    "build", "cache", "cgi-bin", "client", "clients", "cms", "code", "components",
    "config", "configs", "console", "core", "cron", "css", "data", "database",
    "db", "debug", "deploy", "deployment", "dev", "development", "dist", "docs",
    "download", "downloads", "dump", "dumps", "email", "en", "error", "errors",
    "files", "fonts", "forms", "forum", "help", "home", "html", "images", "img",
    "include", "includes", "inc", "install", "internal", "intranet", "js", "json",
    "lang", "languages", "lib", "libs", "log", "logs", "mail", "media", "member",
    "members", "migration", "mobile", "modules", "monitoring", "old", "old-site",
    "oldsite", "panel", "php", "private", "public", "reports", "resources",
    "scripts", "secret", "secure", "server", "setup", "src", "staging", "static",
    "stats", "status", "storage", "support", "system", "temp", "templates",
    "test", "testing", "tmp", "tools", "update", "uploads", "user", "users",
    "util", "utils", "vendor", "web", "webroot", "wp", "www", "wwwroot",
    # config / secret files
    ".env", ".env.local", ".env.dev", ".env.development", ".env.prod",
    ".env.production", ".env.staging", ".env.test", ".env.backup", ".env.bak",
    ".git/config", ".git/HEAD", ".gitignore", ".gitlab-ci.yml", ".htaccess",
    ".htpasswd", ".npmrc", ".dockerignore", ".editorconfig", ".eslintrc",
    "config.php", "config.php.bak", "config.php.old", "config.php~", "config.inc.php",
    "config.json", "config.js", "config.yml", "config.yaml", "config.xml",
    "config.rb", "config.toml", "configuration.php", "settings.php",
    "settings.json", "settings.py", "settings.yml", "local.settings.json",
    "appsettings.json", "appsettings.Development.json", "web.config",
    "application.properties", "application.yml", "application.yaml",
    "database.yml", "database.php", "db.php", "db.php.bak", "connect.php",
    "connection.php", "wp-config.php", "wp-config.php.bak", "wp-config.php.old",
    "wp-config-sample.php", "parameters.yml", "secrets.yml", "credentials.json",
    "service-account.json", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    # backups / archives
    "backup", "backup.sql", "backup.sql.gz", "backup.zip", "backup.tar",
    "backup.tar.gz", "backup.tgz", "backup.rar", "backup.7z", "backup.bak",
    "backups", "backups.zip", "db.sql", "db.sql.gz", "db.zip", "database.sql",
    "database.sql.gz", "database.zip", "dump.sql", "dump.sql.gz", "dump.zip",
    "site.zip", "site.tar.gz", "www.zip", "www.tar.gz", "web.zip",
    "files.zip", "source.zip", "src.zip", "public.zip", "html.zip",
    "old.zip", "test.zip", "temp.zip", "uploads.zip", "archive.zip",
    "mysql.sql", "data.sql", "data.zip", "export.sql", "import.sql",
    # logs / diagnostics
    "error.log", "errors.log", "debug.log", "access.log", "app.log",
    "application.log", "php_errorlog", "php_errors.log", "error_log",
    "logs/error.log", "logs/access.log", "storage/logs/laravel.log",
    "phpinfo.php", "info.php", "test.php", "phpinfo", "i.php", "p.php",
    "server-status", "server-info", "status", "health", "healthz", "metrics",
    # docs / metadata
    "README.md", "readme.md", "readme.txt", "README", "CHANGELOG.md",
    "CHANGELOG", "LICENSE", "LICENSE.txt", "TODO", "TODO.md", "NOTES.md",
    "robots.txt", "sitemap.xml", "sitemap.xml.gz", "sitemap_index.xml",
    "humans.txt", "security.txt", ".well-known/security.txt",
    "crossdomain.xml", "clientaccesspolicy.xml", "manifest.json",
    "package.json", "package-lock.json", "yarn.lock", "composer.json",
    "composer.lock", "Gemfile", "Gemfile.lock", "requirements.txt",
    "Pipfile", "Pipfile.lock", "poetry.lock", "go.mod", "go.sum",
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml", "Makefile",
    "Vagrantfile", "Procfile", "build.gradle", "pom.xml", "tsconfig.json",
    # API surface
    "api", "api/", "api/v1", "api/v2", "api/v3", "api/docs", "api/swagger",
    "api-docs", "swagger", "swagger.json", "swagger.yaml", "swagger-ui",
    "swagger-ui.html", "openapi.json", "openapi.yaml", "graphql", "graphiql",
    "graphql/console", "rest", "v1", "v2", "rpc", "soap", "wsdl",
    "actuator", "actuator/env", "actuator/health", "actuator/info",
    "actuator/mappings", "actuator/beans", "actuator/configprops",
    "actuator/heapdump", "actuator/threaddump", "actuator/httptrace",
    # admin and auth (discovery, not login testing)
    "admin", "administrator", "adminpanel", "admin-panel", "admin_area",
    "backoffice", "cpanel", "controlpanel", "dashboard", "login", "signin",
    "register", "signup", "logout", "password", "reset", "forgot-password",
    "auth", "oauth", "sso", "saml", "session", "sessions",
    # common app scaffolding
    "wordpress", "wp-content", "wp-includes", "wp-json", "xmlrpc.php",
    "joomla", "components", "modules", "plugins", "templates", "media",
    "drupal", "sites", "sites/default", "sites/default/files",
    "typo3", "typo3conf", "fileadmin", "uploads",
    "magento", "media", "skin", "js", "downloader",
    "phpmyadmin", "pma", "adminer", "adminer.php", "myadmin",
    "jenkins", "grafana", "kibana", "prometheus", "portainer", "nagios",
    "zabbix", "solr", "elasticsearch", "_utils", "_cat", "h2-console",
    "jmx-console", "web-console", "manager", "host-manager",
    # mobile / misc
    "app.apk", "app.ipa", "mobile.apk", "download.apk", "client.apk",
    "sitemap", "feed", "rss", "atom", "search", "sitemap.xml",
    "favicon.ico", "apple-touch-icon.png", "logo.png", "icon.png",
    # version control leftovers
    ".svn/entries", ".svn/wc.db", ".hg/requires", ".bzr/README",
    "CVS/Entries", "WEB-INF/web.xml", "META-INF/MANIFEST.MF",
    # cloud / infra
    ".aws/credentials", ".azure/credentials", ".config/gcloud/credentials.db",
    "terraform.tfstate", "terraform.tfstate.backup", "kubeconfig",
    ".kube/config", "helm/values.yaml", "ansible.cfg", "inventory",
    "id_rsa.pub", "known_hosts", "authorized_keys",
]

# Subdomain discovery prefixes.
SUBDOMAIN_WORDLIST = [
    "www", "mail", "email", "webmail", "smtp", "pop", "imap", "mx", "ns1", "ns2",
    "dns", "ftp", "sftp", "ssh", "vpn", "remote", "gateway", "proxy", "firewall",
    "admin", "administrator", "panel", "dashboard", "manage", "management",
    "portal", "intranet", "extranet", "internal", "corp", "office", "staff",
    "dev", "development", "develop", "staging", "stage", "test", "testing",
    "qa", "uat", "demo", "beta", "alpha", "preview", "sandbox", "lab",
    "api", "api-v1", "api-v2", "api1", "api2", "rest", "graphql", "ws",
    "app", "apps", "mobile", "m", "web", "www2", "www3", "static", "assets",
    "cdn", "media", "img", "images", "files", "download", "uploads",
    "blog", "shop", "store", "pay", "payments", "checkout", "billing",
    "secure", "ssl", "login", "auth", "sso", "id", "account", "accounts",
    "support", "help", "docs", "wiki", "status", "monitor", "monitoring",
    "grafana", "kibana", "jenkins", "git", "gitlab", "github", "bitbucket",
    "ci", "cd", "build", "deploy", "registry", "docker", "k8s", "kubernetes",
    "db", "database", "mysql", "postgres", "redis", "mongo", "elastic",
    "backup", "backups", "old", "oldsite", "legacy", "archive", "v1", "v2",
    "server", "host", "node1", "node2", "web1", "web2", "lb", "edge",
]

# Tokens that make a discovered URL interesting.
INTERESTING_TOKENS = [
    "admin", "login", "signin", "auth", "dashboard", "panel", "manage",
    "control", "backup", "db", "sql", "dump", "config", "env", "secret",
    "private", "internal", "debug", "test", "dev", "staging", "api",
    "user", "account", "password", "token", "key", "upload", "swagger",
    "graphql", "actuator", "phpinfo", "install", "setup", "console",
]

BACKUP_SUFFIXES = [
    ".bak", ".old", ".orig", ".save", ".swp", ".tmp", "~", ".copy",
    ".1", ".2", ".backup", ".sql", ".zip", ".tar.gz", ".tgz", ".rar", ".7z",
]

# --------------------------------------------------------------------------
# OPSEC
# --------------------------------------------------------------------------
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36 Edg/123.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
]

TOR_SOCKS = "socks5h://127.0.0.1:9050"
TOR_BUNDLE_VERSION = "16.0.1"
TOR_BUNDLE_URL = (
    "https://dist.torproject.org/torbrowser/"
    f"{TOR_BUNDLE_VERSION}/tor-expert-bundle-windows-x86_64-{TOR_BUNDLE_VERSION}.tar.gz"
)
# From sha256sums-signed-build.txt for the pinned version above.
TOR_BUNDLE_SHA256 = "9eed3c3ff1fe43df034ce360196c9ec95472560d77ff55614d0cd5120edea27b"
IP_CHECK_URL = "https://api.ipify.org?format=json"
TOR_CHECK_URL = "https://check.torproject.org/api/ip"

# Patterns to redact from reports (when --redact is enabled).
REDACT_KEYS = (
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "access_key", "private_key", "auth", "session", "cookie",
)

# Default credentials, tested ONLY against the user's own systems.
DEFAULT_CREDENTIALS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "admin123"),
    ("admin", "123456"),
    ("admin", "12345678"),
    ("admin", "letmein"),
    ("admin", "admin@123"),
    ("administrator", "administrator"),
    ("administrator", "password"),
    ("root", "root"),
    ("test", "test"),
    ("guest", "guest"),
]

# Body markers that indicate a successful authenticated session.
LOGIN_SUCCESS_MARKERS = [
    "logout", "log out", "sign out", "dashboard", "welcome back",
    "my account", "profile", "control panel", "administration",
]

# Body markers that indicate a rejected attempt.
LOGIN_FAILURE_MARKERS = [
    "invalid password", "invalid username", "incorrect password",
    "incorrect username", "wrong password", "login failed", "authentication failed",
    "bad credentials", "access denied", "invalid credentials", "try again",
    "username or password", "does not match",
]
