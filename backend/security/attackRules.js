const severityRank = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

const HONEYPOT_PATHS = [
  '/admin/config.bak',
  '/admin/.env',
  '/phpmyadmin',
  '/wp-admin/setup-config.php',
  '/api/legacy/exec',
  '/debug/console',
  '/.git/config',
  '/server-status',
  '/.svn/entries',
  '/.hg/hgrc',
  '/backup.zip',
  '/db.sql',
  '/wp-config.php.bak'
];

const attackRules = [
  {
    id: 'SQLI-001',
    attackType: 'SQL Injection',
    category: 'Injection',
    severity: 'critical',
    baseScore: 88,
    description: 'Detects UNION SELECT based SQL injection attempts.',
    patterns: [
      /\bunion\s+(all\s+)?select\b/i,
      /union(?:all)?select/i
    ]
  },
  {
    id: 'SQLI-002',
    attackType: 'SQL Injection',
    category: 'Injection',
    severity: 'critical',
    baseScore: 84,
    description: 'Detects stacked SQL statements that try to modify database structure or data.',
    patterns: [
      /;\s*(drop|delete|insert|update|alter|truncate)\b/i,
      /\b(drop|delete|insert|alter|truncate)\s+(table|from|into|database)\b/i,
      /\bupdate\s+[a-z0-9_`"]+\s+set\b/i
    ]
  },
  {
    id: 'SQLI-003',
    attackType: 'SQL Injection',
    category: 'Injection',
    severity: 'critical',
    baseScore: 86,
    description: 'Detects boolean SQL injection conditions.',
    patterns: [
      /(\bor\b|\band\b)\s+['"]?\d+['"]?\s*=\s*['"]?\d+['"]?/i,
      /'\s*(or|and)\s*'[^']*'\s*=\s*'[^']*/i,
      /["']\s*(or|and)\s+["']?[a-z0-9_]+["']?\s*=\s*["']?[a-z0-9_]+/i,
      /\bor\s+true\b/i,
      /\band\s+false\b/i
    ]
  },
  {
    id: 'SQLI-004',
    attackType: 'SQL Injection',
    category: 'Injection',
    severity: 'high',
    baseScore: 78,
    description: 'Detects database-specific extraction, delay, and file access functions.',
    patterns: [
      /\bextractvalue\s*\(/i,
      /\bupdatexml\s*\(/i,
      /\bsleep\s*\(/i,
      /\bbenchmark\s*\(/i,
      /\bpg_sleep\s*\(/i,
      /\bwaitfor\s+delay\b/i,
      /\bload_file\s*\(/i,
      /\binto\s+outfile\b/i,
      /\binformation_schema\b/i
    ]
  },
  {
    id: 'SQLI-005',
    attackType: 'SQL Injection',
    category: 'Injection',
    severity: 'high',
    baseScore: 74,
    description: 'Detects SQL query fragments while avoiding ordinary English sentences.',
    patterns: [
      /\bselect\s+\*\s+from\s+[a-z0-9_`".]+/i,
      /\bselect\s+[a-z0-9_`".]+\s*,\s*[a-z0-9_`".]+[\s\S]{0,80}\bfrom\s+[a-z0-9_`".]+/i,
      /\bselect\s+(count|concat|substring|substr|version|database|user|schema)\s*\(/i,
      /\bselect\s+@@[a-z0-9_]+/i,
      /\binsert\s+into\s+[a-z0-9_`".]+\s*\(/i,
      /\bdelete\s+from\s+[a-z0-9_`".]+/i,
      /\bdrop\s+table\s+[a-z0-9_`".]+/i,
      /\bgroup\s+by\b[\s\S]{0,80}\bhaving\b/i
    ]
  },
  {
    id: 'SQLI-006',
    attackType: 'SQL Injection',
    category: 'Injection',
    severity: 'medium',
    baseScore: 66,
    description: 'Detects common SQL comment and terminator probes.',
    patterns: [
      /'\s*--/i,
      /"\s*--/i,
      /'\s*#/i,
      /"\s*#/i,
      /\/\*!?\d*[\s\S]*?\*\//i
    ]
  },
  {
    id: 'XSS-001',
    attackType: 'XSS',
    category: 'Client-Side Injection',
    severity: 'high',
    baseScore: 82,
    description: 'Detects script tag injection.',
    patterns: [
      /<script\b[^>]*>[\s\S]*?<\/script>/i,
      /<script\b[^>]*>/i,
      /<\s*script/i,
      /script>alert/i
    ]
  },
  {
    id: 'XSS-002',
    attackType: 'XSS',
    category: 'Client-Side Injection',
    severity: 'high',
    baseScore: 78,
    description: 'Detects JavaScript event-handler based XSS payloads.',
    patterns: [
      /<[^>]+\son\w+\s*=\s*["']?[^"'>]+/i,
      /<img\b[^>]*onerror\s*=/i,
      /<svg\b[^>]*onload\s*=/i,
      /\bonerror\s*=/i,
      /\bonload\s*=/i,
      /\bonmouseover\s*=/i
    ]
  },
  {
    id: 'XSS-003',
    attackType: 'XSS',
    category: 'Client-Side Injection',
    severity: 'high',
    baseScore: 76,
    description: 'Detects dangerous JavaScript URLs and browser object access.',
    patterns: [
      /javascript\s*:/i,
      /\bdocument\.cookie\b/i,
      /\bdocument\.location\b/i,
      /\bwindow\.location\b/i,
      /\blocalstorage\b/i,
      /\bsessionstorage\b/i
    ]
  },
  {
    id: 'XSS-004',
    attackType: 'XSS',
    category: 'Client-Side Injection',
    severity: 'medium',
    baseScore: 62,
    description: 'Detects proof-of-concept JavaScript functions when they appear in executable-looking input.',
    patterns: [
      /<[^>]*>\s*(alert|prompt|confirm)\s*\(/i,
      /(javascript\s*:|on\w+\s*=)[\s\S]{0,80}\b(alert|prompt|confirm)\s*\(/i,
      /\b(alert|prompt|confirm)\s*\([^)]{0,120}\)\s*<\/script>/i
    ]
  },
  {
    id: 'XSS-005',
    attackType: 'XSS',
    category: 'Client-Side Injection',
    severity: 'high',
    baseScore: 78,
    description: 'Detects HTML features often used to hide executable browser payloads.',
    patterns: [
      /srcdoc\s*=/i,
      /data\s*:\s*text\/html/i,
      /<iframe\b/i,
      /<object\b/i,
      /<embed\b/i,
      /<meta\b[^>]*http-equiv\s*=/i
    ]
  },
  {
    id: 'TRAV-001',
    attackType: 'Path Traversal',
    category: 'File Access',
    severity: 'critical',
    baseScore: 88,
    description: 'Detects directory traversal using slash or backslash variants.',
    patterns: [
      /\.\.\//i,
      /\.\.\\/i,
      /\.\.%2f/i,
      /\.\.%5c/i,
      /%2e%2e%2f/i,
      /%2e%2e%5c/i,
      /\.\.\/\.\.\//i,
      /\.\.\\\.\.\\/i
    ]
  },
  {
    id: 'TRAV-002',
    attackType: 'Path Traversal',
    category: 'File Access',
    severity: 'critical',
    baseScore: 90,
    description: 'Detects access attempts to sensitive operating system files.',
    patterns: [
      /\/etc\/passwd/i,
      /\/etc\/shadow/i,
      /\/proc\/self\/environ/i,
      /\/proc\/version/i,
      /\/var\/log\//i,
      /windows\/system32/i,
      /c:\/windows/i,
      /boot\.ini/i,
      /win\.ini/i,
      /web\.config/i
    ]
  },
  {
    id: 'TRAV-003',
    attackType: 'Path Traversal',
    category: 'File Access',
    severity: 'high',
    baseScore: 78,
    description: 'Detects encoded or null-byte file path manipulation.',
    patterns: [
      /%00/i,
      /\x00/i,
      /\.(php|asp|aspx|jsp)%00/i,
      /\.\.\/.*\.(env|ini|conf|config|sql|bak|old)/i,
      /\/\.(env|git|svn|hg)\b/i
    ]
  },
  {
    id: 'CMD-001',
    attackType: 'Command Injection',
    category: 'Injection',
    severity: 'critical',
    baseScore: 92,
    description: 'Detects shell metacharacters followed by system commands.',
    patterns: [
      /[;&|`]\s*(bash|sh|cmd|cmd\.exe|powershell|pwsh|wget|curl|nc|netcat|python|python3|perl|ruby)\b/i,
      /(\||;|&&|\|\|)\s*(cat|type|ls|dir|whoami|id|uname|ifconfig|ipconfig|net\s+user)\b/i
    ]
  },
  {
    id: 'CMD-002',
    attackType: 'Command Injection',
    category: 'Injection',
    severity: 'critical',
    baseScore: 90,
    description: 'Detects command substitution and reverse shell patterns.',
    patterns: [
      /\$\([^)]+\)/i,
      /`[^`]+`/i,
      /\bbash\s+-i\b/i,
      /\/bin\/sh\b/i,
      /\/bin\/bash\b/i,
      /\/dev\/tcp\/\d{1,3}/i
    ]
  },
  {
    id: 'CMD-003',
    attackType: 'Command Injection',
    category: 'Injection',
    severity: 'high',
    baseScore: 78,
    description: 'Detects scripting interpreter execution from input.',
    patterns: [
      /\bpython\s+-c\b/i,
      /\bpython3\s+-c\b/i,
      /\bperl\s+-e\b/i,
      /\bruby\s+-e\b/i,
      /\bpowershell\s+(-command|-enc|-encodedcommand)\b/i,
      /\bnode\s+-e\b/i
    ]
  },
  {
    id: 'CMD-004',
    attackType: 'Command Injection',
    category: 'Injection',
    severity: 'high',
    baseScore: 76,
    description: 'Detects common command-output probes.',
    patterns: [
      /[;&|]\s*echo\s+[a-z0-9_-]{3,}/i,
      /[;&|]\s*printf\s+/i,
      /[;&|]\s*sleep\s+\d+/i,
      /[;&|]\s*timeout\s+\d+/i
    ]
  },
  {
    id: 'NOSQL-001',
    attackType: 'NoSQL Injection',
    category: 'Injection',
    severity: 'high',
    baseScore: 78,
    description: 'Detects MongoDB operator injection.',
    patterns: [
      /\{\s*"\$where"\s*:/i,
      /\{\s*"\$gt"\s*:/i,
      /\{\s*"\$lt"\s*:/i,
      /\{\s*"\$ne"\s*:/i,
      /\{\s*"\$regex"\s*:/i,
      /\{\s*"\$nin"\s*:/i,
      /\{\s*"\$in"\s*:/i,
      /(^|["'{,\s])\$where\b/i,
      /(^|["'{,\s])\$gt\b/i,
      /(^|["'{,\s])\$lt\b/i,
      /(^|["'{,\s])\$ne\b/i,
      /(^|["'{,\s])\$regex\b/i,
      /(^|["'{,\s])\$nin\b/i,
      /(^|["'{,\s])\$in\b/i
    ]
  },
  {
    id: 'NOSQL-002',
    attackType: 'NoSQL Injection',
    category: 'Injection',
    severity: 'high',
    baseScore: 74,
    description: 'Detects JavaScript based NoSQL where function payloads.',
    patterns: [
      /\$where\s*:\s*function/i,
      /this\.[a-z0-9_]+\s*==/i,
      /\bfunction\s*\(\s*\)\s*\{/i
    ]
  },
  {
    id: 'LDAP-001',
    attackType: 'LDAP Injection',
    category: 'Injection',
    severity: 'high',
    baseScore: 74,
    description: 'Detects LDAP filter manipulation.',
    patterns: [
      /\*\)\s*\(/i,
      /\)\s*\|\s*\(/i,
      /\)\s*&\s*\(/i,
      /\(uid=\*\)/i,
      /\*\)\(objectclass=\*/i,
      /\(\|\(/i,
      /\(&\(/i
    ]
  },
  {
    id: 'LDAP-002',
    attackType: 'LDAP Injection',
    category: 'Injection',
    severity: 'medium',
    baseScore: 65,
    description: 'Detects objectClass-based LDAP probing.',
    patterns: [
      /\(\s*objectclass\s*=/i,
      /\(\s*userpassword\s*=/i,
      /\(\s*samaccountname\s*=/i
    ]
  },
  {
    id: 'SSTI-001',
    attackType: 'SSTI',
    category: 'Template Injection',
    severity: 'critical',
    baseScore: 86,
    description: 'Detects server-side template expressions with executable or introspection behavior.',
    patterns: [
      /\{\{[\s\S]{0,200}(__|constructor|class|mro|bases|subclasses|globals|config|request|self|import|eval|exec|system|popen|process)[\s\S]{0,200}\}\}/i,
      /\{\{[\s\S]{0,120}(\*|\+|-|\/|\(|\)|\[|\])[\s\S]{0,120}\}\}/i,
      /\{%[\s\S]{0,200}(for|if|set|include|import|extends|with)[\s\S]{0,200}%\}/i,
      /\$\{[\s\S]{0,120}(\*|\+|-|\/|\(|\)|\[|\]|constructor|process|eval|exec)[\s\S]{0,120}\}/i,
      /<%=?[\s\S]{0,120}(\*|\+|-|\/|\(|\)|\[|\]|system|exec|eval)[\s\S]{0,120}%>/i
    ]
  },
  {
    id: 'SSTI-002',
    attackType: 'SSTI',
    category: 'Template Injection',
    severity: 'critical',
    baseScore: 90,
    description: 'Detects object traversal used in template exploitation.',
    patterns: [
      /__class__/i,
      /__bases__/i,
      /__mro__/i,
      /__globals__/i,
      /__subclasses__/i,
      /\bconstructor\.constructor\b/i,
      /\bprocess\.mainmodule\b/i,
      /\bself\.__init__/i,
      /\bconfig\.__class__/i
    ]
  },
  {
    id: 'SSTI-003',
    attackType: 'SSTI',
    category: 'Template Injection',
    severity: 'high',
    baseScore: 78,
    description: 'Detects common SSTI proof-of-concept arithmetic payloads.',
    patterns: [
      /\{\{\s*7\s*\*\s*7\s*\}\}/i,
      /\$\{\s*7\s*\*\s*7\s*\}/i,
      /<%=\s*7\s*\*\s*7\s*%>/i
    ]
  },
  {
    id: 'XXE-001',
    attackType: 'XXE',
    category: 'XML External Entity',
    severity: 'critical',
    baseScore: 92,
    description: 'Detects XML external entity declarations.',
    patterns: [
      /<!doctype\s+[^>]*\[/i,
      /<!entity\s+[^>]*system/i,
      /<!entity\s+[^>]*public/i,
      /<!entity\s+\w+/i
    ]
  },
  {
    id: 'XXE-002',
    attackType: 'XXE',
    category: 'XML External Entity',
    severity: 'critical',
    baseScore: 88,
    description: 'Detects dangerous URI schemes used in XXE payloads.',
    patterns: [
      /file:\/\//i,
      /php:\/\//i,
      /expect:\/\//i,
      /gopher:\/\//i,
      /dict:\/\//i
    ]
  },
  {
    id: 'UPLOAD-001',
    attackType: 'File Upload Abuse',
    category: 'Malicious Upload',
    severity: 'high',
    baseScore: 82,
    description: 'Detects dangerous uploaded file extensions.',
    patterns: [
      /\.(php|php5|phtml|jsp|asp|aspx|exe|sh|bat|cmd|dll|py|rb)\b/i,
      /\.(php|phtml|jsp|aspx)\.(jpg|jpeg|png|gif|txt)\b/i
    ]
  },
  {
    id: 'UPLOAD-002',
    attackType: 'File Upload Abuse',
    category: 'Malicious Upload',
    severity: 'high',
    baseScore: 84,
    description: 'Detects web shell and executable code fragments in uploaded content.',
    patterns: [
      /<\?php/i,
      /<%[@=!]?/i,
      /<jsp:/i,
      /\b(webshell|backdoor)\b/i,
      /\b(eval|exec|system|passthru|shell_exec|proc_open|popen)\s*\(/i
    ]
  }
];

module.exports = {
  attackRules,
  HONEYPOT_PATHS,
  severityRank
};