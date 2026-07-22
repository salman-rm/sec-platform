/**
 * lib/vulnKB.js — Vulnerability Knowledge Base
 *
 * Embedded KB — no Firestore read latency. Covers:
 *   - Risky open ports (FTP, Telnet, RDP, etc.)
 *   - Outdated / vulnerable software banners
 *   - SSL/TLS issues (expired, expiring, self-signed)
 *   - Admin panels exposed to the internet
 *   - Missing security HTTP headers
 *   - High-severity CVE classes (NoSQL/SQL injection, RCE, etc.)
 *
 * Arabic descriptions are written in plain Gulf Arabic for business owners
 * who are NOT technically experienced.
 *
 * Exports:
 *   lookupKB(type)               → single KB entry or null
 *   enrichFindings(scanData)     → adds .kb to each finding
 *   enrichDiff(diff)             → adds .kb to each change in a compareScans() result
 */

// ── Knowledge Base Entries ────────────────────────────────────────────────────

export const KB = {

  // ── Dangerous open ports ──────────────────────────────────────────────────

  'port_21_ftp': {
    vulnerabilityType: 'port_21_ftp',
    severity:          'high',
    title_en:          'FTP Port Open (Port 21)',
    title_ar:          'منفذ FTP مفتوح (المنفذ 21)',
    description_en:    'FTP (File Transfer Protocol) transmits data and credentials in plain text with no encryption. Attackers can intercept login credentials and files using a simple packet sniffer on the same network.',
    description_ar:    'هذا البرنامج يرسل كلمات السر والملفات على الإنترنت بدون تشفير، يعني أي شخص على نفس الشبكة يقدر يشوف كل شيء. خطر جداً.',
    remediationSteps:  [
      'Disable FTP service if not actively used',
      'Replace FTP with SFTP (SSH File Transfer Protocol) or FTPS',
      'If FTP is required, restrict access by IP whitelist in firewall rules',
      'Enforce strong passwords and disable anonymous login',
    ],
    remediationSteps_ar: [
      'أوقف خدمة FTP إذا ما تحتاجها',
      'استخدم SFTP بدلاً منها — نفس الشيء بس بتشفير',
      'إذا لازم تبقى، قيّدها على عناوين IP معروفة فقط',
      'تأكد من كلمات سر قوية وأوقف الدخول بدون كلمة سر',
    ],
    referenceLinks: [
      'https://owasp.org/www-community/vulnerabilities/Cleartext_Transmission_of_Sensitive_Information',
      'https://www.cisa.gov/sites/default/files/publications/Top%2015%20Routinely%20Exploited%20Vulnerabilities.pdf',
    ],
    citraControl: 'CC-3.1',
    cbkControl:   'A.10.1',
  },

  'port_23_telnet': {
    vulnerabilityType: 'port_23_telnet',
    severity:          'critical',
    title_en:          'Telnet Port Open (Port 23)',
    title_ar:          'منفذ Telnet مفتوح (المنفذ 23)',
    description_en:    'Telnet is an obsolete remote administration protocol that transmits all data—including usernames and passwords—in unencrypted plain text. It has been superseded by SSH since the 1990s and should never be exposed.',
    description_ar:    'Telnet برنامج قديم جداً للتحكم بالسيرفرات عن بُعد، المشكلة إنه يرسل كل شيء بدون تشفير — اسم المستخدم وكلمة السر وكل الأوامر. أي هاكر على الشبكة يقدر يشوف كل شيء. لازم يُغلق فوراً.',
    remediationSteps:  [
      'Immediately disable the Telnet service',
      'Use SSH (port 22) for all remote administration',
      'Block port 23 at the firewall level even if the service is disabled',
    ],
    remediationSteps_ar: [
      'أوقف خدمة Telnet فوراً',
      'استخدم SSH (المنفذ 22) للتحكم عن بُعد',
      'اسكر المنفذ 23 في الجدار الناري حتى لو الخدمة متوقفة',
    ],
    referenceLinks: [
      'https://nvd.nist.gov/vuln-metrics/cvss',
      'https://www.ietf.org/rfc/rfc4252.txt',
    ],
    citraControl: 'CC-3.1',
    cbkControl:   'A.10.1',
  },

  'port_3389_rdp': {
    vulnerabilityType: 'port_3389_rdp',
    severity:          'critical',
    title_en:          'RDP Port Open to Internet (Port 3389)',
    title_ar:          'منفذ RDP مكشوف على الإنترنت (المنفذ 3389)',
    description_en:    'RDP (Remote Desktop Protocol) exposed to the internet is one of the most exploited attack vectors. It enables BlueKeep, DejaBlue, and numerous credential-stuffing attacks. Ransomware groups frequently pivot through exposed RDP.',
    description_ar:    'هذا المنفذ يسمح بالتحكم الكامل في الجهاز عن بُعد. لما يكون مكشوف على الإنترنت، المخترقون يجربون كلمات سر كثيرة عليه تلقائياً، وكثير من هجمات الفدية (Ransomware) تبدأ من هنا. خطر جداً.',
    remediationSteps:  [
      'Block RDP from the public internet at the firewall immediately',
      'Use a VPN as a gateway before allowing RDP access',
      'Enable Network Level Authentication (NLA)',
      'Apply all Windows security updates, especially KB4499175, KB4512516',
      'Consider moving to a Zero Trust access solution',
    ],
    remediationSteps_ar: [
      'اسكر هذا المنفذ من الإنترنت في الجدار الناري فوراً',
      'استخدم VPN للوصول — بعدها تقدر تفتح RDP',
      'فعّل خاصية NLA في إعدادات Windows',
      'ثبّت آخر تحديثات الأمان لـ Windows',
    ],
    referenceLinks: [
      'https://www.cisa.gov/news-events/alerts/2020/08/31/critical-vulnerabilities-microsoft-remote-desktop-protocol-rdp',
    ],
    citraControl: 'CC-3.1',
    cbkControl:   'A.11.2',
  },

  'port_5900_vnc': {
    vulnerabilityType: 'port_5900_vnc',
    severity:          'critical',
    title_en:          'VNC Port Open to Internet (Port 5900)',
    title_ar:          'منفذ VNC مكشوف على الإنترنت (المنفذ 5900)',
    description_en:    'VNC (Virtual Network Computing) provides full graphical desktop access. When exposed to the internet, it is frequently targeted by automated scanners and may allow unauthenticated access if misconfigured.',
    description_ar:    'هذا المنفذ يعطي أي شخص سيطرة كاملة على الشاشة والماوس والكيبورد عن بُعد. إذا كان مكشوف على الإنترنت، المخترقون يقدرون يتحكمون في جهازك مباشرة.',
    remediationSteps:  [
      'Block port 5900 at the firewall — restrict to localhost only',
      'Never expose VNC directly to the internet',
      'Use SSH tunneling if remote graphical access is needed',
      'Set a strong VNC password (min 8 characters)',
    ],
    remediationSteps_ar: [
      'اسكر المنفذ 5900 في الجدار الناري فوراً',
      'لا تكشف VNC على الإنترنت أبداً',
      'استخدم SSH Tunnel إذا تحتاج وصول بعيد',
    ],
    referenceLinks: [],
    citraControl: 'CC-3.1',
    cbkControl:   'A.11.2',
  },

  'port_27017_mongodb': {
    vulnerabilityType: 'port_27017_mongodb',
    severity:          'critical',
    title_en:          'MongoDB Exposed to Internet (Port 27017)',
    title_ar:          'قاعدة بيانات MongoDB مكشوفة على الإنترنت (المنفذ 27017)',
    description_en:    'MongoDB running without authentication on a public IP allows anyone to read, modify, or delete the entire database without credentials. Thousands of organizations have lost data this way.',
    description_ar:    'قاعدة البيانات مكشوفة على الإنترنت بدون كلمة سر! أي شخص في العالم يقدر يفتح قاعدة بياناتك ويقرأ كل شيء فيها أو يمسحها. هذه مشكلة خطيرة جداً.',
    remediationSteps:  [
      'Immediately bind MongoDB to 127.0.0.1 (localhost only) in mongod.conf',
      'Enable authentication: security.authorization: enabled',
      'Block port 27017 at the firewall/security group',
      'Rotate all credentials immediately',
      'Audit recent access logs for unauthorized reads/writes',
    ],
    remediationSteps_ar: [
      'فوراً: غيّر إعداد bind_ip في MongoDB ليكون 127.0.0.1 فقط',
      'فعّل المصادقة في ملف إعداد MongoDB',
      'اسكر المنفذ 27017 في الجدار الناري',
      'غيّر كلمات سر قاعدة البيانات كلها',
      'راجع سجلات الدخول للتأكد ما أحد وصل',
    ],
    referenceLinks: [
      'https://www.mongodb.com/docs/manual/administration/security-checklist/',
    ],
    citraControl: 'CC-4.2',
    cbkControl:   'A.12.1',
  },

  'port_6379_redis': {
    vulnerabilityType: 'port_6379_redis',
    severity:          'critical',
    title_en:          'Redis Exposed to Internet (Port 6379)',
    title_ar:          'قاعدة بيانات Redis مكشوفة على الإنترنت (المنفذ 6379)',
    description_en:    'Redis with no authentication exposed on the internet allows attackers to read all cached data, write SSH keys to the server, and achieve remote code execution. This is a well-documented attack path.',
    description_ar:    'Redis قاعدة بيانات مؤقتة. لما تكون مكشوفة بدون كلمة سر، المخترقون يقدرون يقرأون كل البيانات المخزنة فيها، وفي بعض الحالات يتحكمون في السيرفر كامل.',
    remediationSteps:  [
      'Bind Redis to 127.0.0.1 by setting bind 127.0.0.1 in redis.conf',
      'Set requirepass in redis.conf with a strong password',
      'Block port 6379 at the firewall',
      'Disable CONFIG command in production: rename-command CONFIG ""',
    ],
    remediationSteps_ar: [
      'قيّد Redis على 127.0.0.1 فقط في ملف الإعداد',
      'ضع كلمة سر قوية في إعداد requirepass',
      'اسكر المنفذ 6379 في الجدار الناري',
    ],
    referenceLinks: [
      'https://redis.io/docs/manual/security/',
    ],
    citraControl: 'CC-4.2',
    cbkControl:   'A.12.1',
  },

  'port_445_smb': {
    vulnerabilityType: 'port_445_smb',
    severity:          'critical',
    title_en:          'SMB Port Open to Internet (Port 445)',
    title_ar:          'منفذ SMB مكشوف على الإنترنت (المنفذ 445)',
    description_en:    'SMB (Server Message Block) should never be exposed to the internet. EternalBlue (MS17-010), the exploit used in WannaCry ransomware, targets this port. It allows remote code execution on unpatched Windows systems.',
    description_ar:    'هذا المنفذ استخدمه فيروس WannaCry الشهير في 2017 وأصاب مئات الآلاف من الأجهزة حول العالم. يجب إغلاقه من الإنترنت فوراً.',
    remediationSteps:  [
      'Block ports 445 and 139 at the perimeter firewall immediately',
      'Apply MS17-010 patch if not already done',
      'Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false',
      'SMB should only be used on internal/trusted networks',
    ],
    remediationSteps_ar: [
      'اسكر المنافذ 445 و 139 في الجدار الناري فوراً',
      'ثبّت تحديث الأمان MS17-010',
      'أوقف SMBv1 من إعدادات Windows',
    ],
    referenceLinks: [
      'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2017-0144',
    ],
    citraControl: 'CC-3.1',
    cbkControl:   'A.12.6',
  },

  'port_9200_elasticsearch': {
    vulnerabilityType: 'port_9200_elasticsearch',
    severity:          'critical',
    title_en:          'Elasticsearch Exposed to Internet (Port 9200)',
    title_ar:          'قاعدة بيانات Elasticsearch مكشوفة على الإنترنت (المنفذ 9200)',
    description_en:    'Elasticsearch without authentication exposed publicly allows anyone to query, export, modify, or delete all indexed data. Billions of records have been leaked through misconfigured Elasticsearch instances.',
    description_ar:    'Elasticsearch قاعدة بيانات ضخمة. لما تكون مكشوفة بدون حماية، أي شخص يقدر يحمّل كل البيانات اللي فيها. حصلت تسريبات ضخمة بسبب هذه المشكلة.',
    remediationSteps:  [
      'Enable X-Pack security: xpack.security.enabled: true',
      'Bind to localhost or internal network IP only',
      'Block port 9200 and 9300 at the firewall',
      'Configure TLS for all Elasticsearch communications',
    ],
    remediationSteps_ar: [
      'فعّل الأمان (X-Pack) في إعداد Elasticsearch',
      'قيّده على الشبكة الداخلية فقط',
      'اسكر المنفذ 9200 في الجدار الناري',
    ],
    referenceLinks: [
      'https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html',
    ],
    citraControl: 'CC-4.2',
    cbkControl:   'A.12.1',
  },

  // ── SSL / TLS Issues ──────────────────────────────────────────────────────

  'ssl_expired': {
    vulnerabilityType: 'ssl_expired',
    severity:          'high',
    title_en:          'SSL Certificate Expired',
    title_ar:          'شهادة الأمان SSL انتهت',
    description_en:    'The SSL/TLS certificate has passed its expiry date. Browsers will show a security warning to all visitors, which destroys trust and may block access. Search engines may also penalize the site.',
    description_ar:    'شهادة الأمان الخاصة بموقعك انتهت. الآن كل شخص يفتح موقعك يشوف رسالة تحذير حمراء تقول "هذا الموقع غير آمن". هذا يطرد الزوار ويضر بثقة العملاء.',
    remediationSteps:  [
      'Renew the SSL certificate immediately from your certificate authority',
      'Configure automatic renewal using tools like Certbot (Let\'s Encrypt)',
      'Set up monitoring alerts 30 days before expiry',
      'After renewal, restart your web server (nginx/apache) to load the new certificate',
    ],
    remediationSteps_ar: [
      'جدّد شهادة SSL فوراً من مزود الخدمة',
      'فعّل التجديد التلقائي باستخدام Let\'s Encrypt',
      'اضبط تنبيهات قبل 30 يوم من انتهاء الصلاحية',
      'بعد التجديد، أعد تشغيل الخادم لتفعيل الشهادة الجديدة',
    ],
    referenceLinks: [
      'https://letsencrypt.org/docs/faq/',
    ],
    citraControl: 'CC-5.2',
    cbkControl:   'A.10.1',
  },

  'ssl_expiring_soon': {
    vulnerabilityType: 'ssl_expiring_soon',
    severity:          'medium',
    title_en:          'SSL Certificate Expiring Soon',
    title_ar:          'شهادة الأمان SSL ستنتهي قريباً',
    description_en:    'The SSL certificate will expire within 30 days. If not renewed in time, visitors will see security warnings and HTTPS will stop working.',
    description_ar:    'شهادة أمان موقعك ستنتهي خلال 30 يوم. إذا ما جددتها قبل الموعد، سيرى الزوار رسالة خطأ أمني.',
    remediationSteps:  [
      'Renew the SSL certificate before it expires',
      'Set up automated renewal with Let\'s Encrypt / Certbot',
      'Test renewal in a staging environment first',
    ],
    remediationSteps_ar: [
      'جدّد الشهادة قبل انتهاء صلاحيتها',
      'فعّل التجديد التلقائي',
    ],
    referenceLinks: ['https://letsencrypt.org/'],
    citraControl: 'CC-5.2',
    cbkControl:   'A.10.1',
  },

  'ssl_self_signed': {
    vulnerabilityType: 'ssl_self_signed',
    severity:          'medium',
    title_en:          'Self-Signed SSL Certificate',
    title_ar:          'شهادة SSL موقّعة ذاتياً',
    description_en:    'A self-signed certificate is not trusted by browsers and cannot be verified by a trusted third party. Users will see browser warnings and must manually accept the risk.',
    description_ar:    'الشهادة الحالية "موقّعة ذاتياً" يعني أنت وقّعت لنفسك. المتصفحات لا تثق بها وتعرض تحذيراً للزوار. استخدم شهادة من جهة موثوقة مثل Let\'s Encrypt (مجانية).',
    remediationSteps:  [
      'Replace with a certificate from a trusted CA (Let\'s Encrypt is free)',
      'Self-signed certs are acceptable only for internal/dev environments',
    ],
    remediationSteps_ar: [
      'استبدلها بشهادة من جهة موثوقة (Let\'s Encrypt مجانية)',
      'الشهادات الذاتية مقبولة فقط للبيئات الداخلية والتطوير',
    ],
    referenceLinks: ['https://letsencrypt.org/'],
    citraControl: 'CC-5.2',
    cbkControl:   'A.10.1',
  },

  // ── Exposed Admin Panels ──────────────────────────────────────────────────

  'admin_panel_exposed': {
    vulnerabilityType: 'admin_panel_exposed',
    severity:          'high',
    title_en:          'Admin Panel Exposed to Internet',
    title_ar:          'لوحة التحكم مكشوفة على الإنترنت',
    description_en:    'An admin panel or control interface is accessible from the public internet. This significantly increases the attack surface and enables targeted credential attacks.',
    description_ar:    'لوحة تحكم الموقع أو السيرفر مكشوفة ويقدر أي شخص على الإنترنت يوصلها ويحاول يدخل عليها. المخترقون يبحثون تلقائياً عن هذه اللوحات.',
    remediationSteps:  [
      'Restrict admin panel access by IP whitelist',
      'Move admin panel to a non-standard URL',
      'Enable 2-factor authentication on the admin login',
      'Consider placing admin panel behind a VPN',
      'Set up account lockout after failed login attempts',
    ],
    remediationSteps_ar: [
      'قيّد الوصول على عناوين IP محددة فقط في الجدار الناري',
      'غيّر رابط لوحة التحكم من /admin إلى رابط غير معروف',
      'فعّل المصادقة الثنائية (2FA)',
      'ضع لوحة التحكم خلف VPN',
      'اضبط قفل الحساب بعد عدة محاولات دخول فاشلة',
    ],
    referenceLinks: [
      'https://owasp.org/www-project-top-ten/2017/A5_2017-Broken_Access_Control',
    ],
    citraControl: 'CC-6.1',
    cbkControl:   'A.9.4',
  },

  // ── Missing Security Headers ──────────────────────────────────────────────

  'missing_security_headers': {
    vulnerabilityType: 'missing_security_headers',
    severity:          'medium',
    title_en:          'Missing HTTP Security Headers',
    title_ar:          'ترويسات الأمان HTTP مفقودة',
    description_en:    'The web server is missing important HTTP security headers (such as Content-Security-Policy, X-Frame-Options, Strict-Transport-Security). These headers protect against XSS, clickjacking, and protocol downgrade attacks.',
    description_ar:    'الموقع لا يرسل بعض الإعدادات الأمانية الضرورية للمتصفح. هذا يجعله عرضة لهجمات مثل سرقة المحتوى وخداع المتصفح.',
    remediationSteps:  [
      'Add Content-Security-Policy header to restrict resource loading',
      'Add Strict-Transport-Security: max-age=31536000; includeSubDomains',
      'Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking',
      'Add X-Content-Type-Options: nosniff',
      'Add Referrer-Policy: no-referrer-when-downgrade',
    ],
    remediationSteps_ar: [
      'أضف ترويسات الأمان في إعداد خادم الويب (nginx/apache)',
      'فعّل HSTS لإجبار الاتصال المشفر',
      'أضف حماية ضد هجمات Clickjacking',
    ],
    referenceLinks: [
      'https://securityheaders.com/',
      'https://owasp.org/www-project-secure-headers/',
    ],
    citraControl: 'CC-5.2',
    cbkControl:   'A.14.2',
  },

  // ── Outdated Software ─────────────────────────────────────────────────────

  'outdated_software': {
    vulnerabilityType: 'outdated_software',
    severity:          'high',
    title_en:          'Outdated Software / Service Banner Detected',
    title_ar:          'برنامج قديم وغير محدّث',
    description_en:    'The server is running an outdated version of software that may contain known, publicly-disclosed vulnerabilities. Attackers use banner grabbing to identify and target unpatched systems.',
    description_ar:    'السيرفر يشغّل نسخة قديمة من برنامج معروف فيها ثغرات اكتُشفت. المخترقون يستخدمون هذه المعلومات للهجوم على أنظمة غير محدّثة.',
    remediationSteps:  [
      'Update the affected software to the latest stable version',
      'Check for CVEs affecting the current version on nvd.nist.gov',
      'Subscribe to vendor security advisories',
      'Consider hiding version information from banners (version_tokens, ServerTokens Prod)',
      'Implement a regular patching schedule (monthly minimum)',
    ],
    remediationSteps_ar: [
      'حدّث البرنامج إلى أحدث إصدار متاح',
      'ابحث عن الثغرات المعروفة في الإصدار الحالي على nvd.nist.gov',
      'اشترك في نشرات الأمان لمزود البرنامج',
      'اخفِ معلومات الإصدار من ردود السيرفر',
      'ضع جدولاً شهرياً لتثبيت التحديثات',
    ],
    referenceLinks: [
      'https://nvd.nist.gov/',
      'https://owasp.org/www-project-dependency-check/',
    ],
    citraControl: 'CC-7.1',
    cbkControl:   'A.12.6',
  },

  // ── CVE classes ───────────────────────────────────────────────────────────

  'cve_critical': {
    vulnerabilityType: 'cve_critical',
    severity:          'critical',
    title_en:          'Critical CVE Detected (CVSS ≥ 9.0)',
    title_ar:          'ثغرة أمنية بالغة الخطورة (CVSS ≥ 9.0)',
    description_en:    'A critical-severity CVE with a CVSS score of 9.0 or higher has been detected. At this score, the vulnerability is typically remotely exploitable with no authentication required, often leading to full system compromise.',
    description_ar:    'اكتُشفت ثغرة بالغة الخطورة في الأنظمة الخاصة بك. درجتها 9 أو أكثر من 10، وهذا يعني أن المخترق يقدر يستغلها من الإنترنت مباشرة بدون احتياج لكلمة سر، وربما يتحكم في الجهاز كامل.',
    remediationSteps:  [
      'Apply the vendor patch immediately — do not delay',
      'If a patch is unavailable, apply mitigations from the CVE advisory',
      'Isolate the affected system from the network if actively exploited',
      'Monitor system logs for signs of compromise',
      'Check for Indicators of Compromise (IOCs) listed in the CVE report',
    ],
    remediationSteps_ar: [
      'ثبّت التحديث الأمني فوراً ولا تتأخر',
      'إذا ما في تحديث، طبّق التدابير البديلة من تقرير الثغرة',
      'إذا الثغرة تُستغل الآن، افصل الجهاز من الشبكة مؤقتاً',
      'راقب سجلات النظام لأي نشاط غير عادي',
    ],
    referenceLinks: [
      'https://nvd.nist.gov/',
      'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
    ],
    citraControl: 'CC-7.1',
    cbkControl:   'A.12.6',
  },

  'cve_high': {
    vulnerabilityType: 'cve_high',
    severity:          'high',
    title_en:          'High-Severity CVE Detected (CVSS 7.0–8.9)',
    title_ar:          'ثغرة أمنية عالية الخطورة (CVSS 7.0–8.9)',
    description_en:    'A high-severity CVE has been identified. These vulnerabilities often allow privilege escalation, data exfiltration, or remote code execution under certain conditions.',
    description_ar:    'اكتُشفت ثغرة خطيرة في أحد البرامج على سيرفرك. هذا النوع من الثغرات يمكن للمخترق استغلاله للوصول إلى البيانات أو التحكم في الجهاز في ظروف معينة.',
    remediationSteps:  [
      'Review the CVE advisory and apply the recommended patch',
      'Assess whether the vulnerable component is reachable from the internet',
      'Prioritize patching within 7 days',
    ],
    remediationSteps_ar: [
      'راجع تفاصيل الثغرة وثبّت التحديث المقابل',
      'تحقق هل المكوّن المتأثر مكشوف على الإنترنت',
      'حدّد بأسرع من 7 أيام',
    ],
    referenceLinks: ['https://nvd.nist.gov/'],
    citraControl: 'CC-7.1',
    cbkControl:   'A.12.6',
  },

  // ── Port 80 / 443 ─────────────────────────────────────────────────────────

  'port_80_http_only': {
    vulnerabilityType: 'port_80_http_only',
    severity:          'medium',
    title_en:          'HTTP Only — No HTTPS Redirect (Port 80)',
    title_ar:          'الموقع يعمل بـ HTTP فقط بدون تشفير',
    description_en:    'The web server is serving content over unencrypted HTTP without redirecting to HTTPS. All data exchanged including login credentials, cookies, and personal information can be intercepted.',
    description_ar:    'الموقع يرسل البيانات بدون تشفير. أي شخص على نفس الشبكة (مثل واي فاي المقهى) يقدر يرى كل ما يرسله الزوار، بما في ذلك كلمات السر.',
    remediationSteps:  [
      'Install an SSL certificate and enable HTTPS',
      'Redirect all HTTP traffic to HTTPS (301 redirect)',
      'Enable HSTS header to enforce HTTPS',
      'Let\'s Encrypt provides free SSL certificates',
    ],
    remediationSteps_ar: [
      'ثبّت شهادة SSL وفعّل HTTPS',
      'اعمل إعادة توجيه من HTTP إلى HTTPS تلقائياً',
      'Let\'s Encrypt يوفر شهادات SSL مجانية',
    ],
    referenceLinks: ['https://letsencrypt.org/'],
    citraControl: 'CC-5.2',
    cbkControl:   'A.10.1',
  },

  'port_8080_http_alt': {
    vulnerabilityType: 'port_8080_http_alt',
    severity:          'medium',
    title_en:          'HTTP Alternative Port Open (Port 8080)',
    title_ar:          'منفذ HTTP بديل مفتوح (المنفذ 8080)',
    description_en:    'Port 8080 is commonly used for development web servers, admin panels, or proxy services. When exposed publicly, it may reveal internal applications or unauthenticated admin interfaces.',
    description_ar:    'المنفذ 8080 يُستخدم عادة لتطبيقات الويب الداخلية أو لوحات الإدارة. وجوده مكشوف على الإنترنت قد يكشف واجهات إدارية غير محمية.',
    remediationSteps:  [
      'Determine what service is running on port 8080',
      'Block port 8080 from public internet access if not needed',
      'Ensure the service has proper authentication',
      'Move admin interfaces to a private network or VPN',
    ],
    remediationSteps_ar: [
      'اعرف أي خدمة تعمل على المنفذ 8080',
      'اسكره من الإنترنت إذا ما تحتاجه خارجياً',
      'تأكد من وجود كلمة سر للوصول',
    ],
    referenceLinks: [],
    citraControl: 'CC-3.1',
    cbkControl:   'A.11.2',
  },
};

// ── Lookup helpers ────────────────────────────────────────────────────────────

/**
 * Return a KB entry by exact vulnerabilityType key.
 * Returns null if not found.
 */
export function lookupKB(type) {
  return KB[type] || null;
}

/**
 * Try to infer a KB key from a port number.
 */
export function portToKBKey(port) {
  const map = {
    21:    'port_21_ftp',
    23:    'port_23_telnet',
    3389:  'port_3389_rdp',
    5900:  'port_5900_vnc',
    27017: 'port_27017_mongodb',
    6379:  'port_6379_redis',
    445:   'port_445_smb',
    139:   'port_445_smb',
    9200:  'port_9200_elasticsearch',
    9300:  'port_9200_elasticsearch',
    8080:  'port_8080_http_alt',
    8888:  'port_8080_http_alt',
    80:    'port_80_http_only',
  };
  return map[Number(port)] || null;
}

// ── Enrich scan findings with KB data ────────────────────────────────────────

/**
 * Attach KB guidance to each finding in a scan result.
 * Works with the shape returned by /api/shodan.
 *
 * @param {Object} scanData  - Raw scan result
 * @returns {Object}         - scanData with .findings[] enriched with .kb
 */
export function enrichFindings(scanData) {
  const findings = [];

  // Open port findings
  for (const port of (scanData.ports || [])) {
    const kbKey = portToKBKey(port);
    const entry = kbKey ? KB[kbKey] : null;
    const risk  = entry?.severity || (port < 1024 ? 'low' : 'info');

    findings.push({
      type:    'open_port',
      port,
      risk,
      product: (scanData.services || []).find(s => Number(s.port) === port)?.product || null,
      kb:      entry ? { key: kbKey, ...entry } : null,
    });
  }

  // SSL findings
  for (const cert of (scanData.sslCerts || [])) {
    if (cert.expired) {
      findings.push({ type: 'ssl_expired',      port: cert.port, risk: 'high',   cert, kb: KB['ssl_expired'] });
    } else if (cert.expiringSoon) {
      findings.push({ type: 'ssl_expiring_soon', port: cert.port, risk: 'medium', cert, kb: KB['ssl_expiring_soon'] });
    } else if (cert.selfSigned) {
      findings.push({ type: 'ssl_self_signed',   port: cert.port, risk: 'medium', cert, kb: KB['ssl_self_signed'] });
    }
  }

  // CVE findings
  for (const [cve, data] of Object.entries(scanData.vulns || {})) {
    const cvss    = typeof data === 'object' ? (data.cvss || 0) : 0;
    const kbKey   = cvss >= 9 ? 'cve_critical' : cvss >= 7 ? 'cve_high' : null;
    const risk    = cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : 'medium';
    findings.push({
      type:    'cve',
      cve,
      cvss,
      summary: typeof data === 'object' ? data.summary : null,
      risk,
      kb:      kbKey ? KB[kbKey] : null,
    });
  }

  return { ...scanData, findings };
}

/**
 * Attach KB guidance to each change in a compareScans() diff result.
 */
export function enrichDiff(diff) {
  return {
    ...diff,
    newPorts: diff.newPorts.map(p => {
      const kbKey = portToKBKey(p.port);
      return { ...p, kb: kbKey ? KB[kbKey] : null };
    }),
    sslChanges: diff.sslChanges.map(s => {
      let kbKey = null;
      if (s.type === 'newly_expired')   kbKey = 'ssl_expired';
      if (s.type === 'expiring_soon')   kbKey = 'ssl_expiring_soon';
      if (s.type === 'new_cert')        kbKey = 'ssl_self_signed'; // will be null unless self-signed
      return { ...s, kb: kbKey ? KB[kbKey] : null };
    }),
    newCVEs: diff.newCVEs.map(c => {
      const kbKey = (c.cvss ?? 0) >= 9 ? 'cve_critical' : (c.cvss ?? 0) >= 7 ? 'cve_high' : null;
      return { ...c, kb: kbKey ? KB[kbKey] : null };
    }),
  };
}

/**
 * Get all KB entries for a given severity level.
 */
export function kbBySeverity(severity) {
  return Object.values(KB).filter(e => e.severity === severity);
}
