/**
 * SEC Platform — Protection Engine
 * Generates detailed, actionable protection plans from scan data.
 * Each action has: priority, category, title, description, impact, steps, commands, effort, time estimate.
 */

// ── Port playbook ─────────────────────────────────────────────────────────────

const PORT_PLAYBOOK = {
  21: {
    risk: 'critical',
    en: {
      title: 'Disable FTP — Switch to SFTP',
      description: 'FTP transmits credentials and data in plaintext. Any attacker on the network can capture logins and files.',
      impact: 'Complete credential theft, data interception, server takeover.',
      steps: ['Stop and disable the FTP service', 'Block port 21 at the firewall', 'Migrate file transfers to SFTP or FTPS', 'Update any scripts or cron jobs using FTP'],
      commands: ['sudo systemctl stop vsftpd && sudo systemctl disable vsftpd', 'sudo ufw deny 21/tcp', '# Use SFTP instead: sftp user@your-server'],
      effort: 'moderate', time: '30 min',
    },
    ar: {
      title: 'تعطيل FTP والتحول لـ SFTP',
      description: 'بروتوكول FTP يُرسل بيانات الدخول والملفات بدون تشفير — أي مهاجم على الشبكة يستطيع اعتراضها.',
      impact: 'سرقة كاملة لكلمات المرور، اعتراض البيانات، اختراق الخادم.',
      steps: ['أوقف خدمة FTP وعطّلها', 'احجب المنفذ 21 من جدار الحماية', 'انتقل لاستخدام SFTP أو FTPS', 'حدّث أي سكريبتات تستخدم FTP'],
      commands: ['sudo systemctl stop vsftpd && sudo systemctl disable vsftpd', 'sudo ufw deny 21/tcp', '# استخدم SFTP بدلاً منه: sftp user@your-server'],
      effort: 'moderate', time: '30 دقيقة',
    },
  },
  22: {
    risk: 'medium',
    en: {
      title: 'Harden SSH Configuration',
      description: 'SSH is exposed to the internet — susceptible to brute-force attacks. Default config is often insecure.',
      impact: 'Brute-force login, unauthorized root access.',
      steps: ['Disable root login over SSH', 'Switch to key-based authentication only', 'Change SSH to a non-standard port (e.g. 2222)', 'Enable fail2ban to block repeated failed logins', 'Allow SSH only from known IP ranges'],
      commands: ['sudo nano /etc/ssh/sshd_config', '# Set: PermitRootLogin no', '# Set: PasswordAuthentication no', '# Set: Port 2222', 'sudo systemctl restart sshd', 'sudo apt install fail2ban && sudo systemctl enable fail2ban'],
      effort: 'quick', time: '20 min',
    },
    ar: {
      title: 'تقوية إعدادات SSH',
      description: 'SSH مكشوف للإنترنت — عرضة لهجمات التخمين. الإعدادات الافتراضية غالباً غير آمنة.',
      impact: 'تخمين كلمات المرور، وصول غير مصرح به كـ root.',
      steps: ['عطّل تسجيل الدخول كـ root عبر SSH', 'استخدم المصادقة بالمفتاح فقط', 'غيّر منفذ SSH لمنفذ غير افتراضي مثل 2222', 'فعّل fail2ban لمنع التخمين المتكرر', 'اسمح بـ SSH من نطاق IP محدد فقط'],
      commands: ['sudo nano /etc/ssh/sshd_config', '# اضبط: PermitRootLogin no', '# اضبط: PasswordAuthentication no', '# اضبط: Port 2222', 'sudo systemctl restart sshd', 'sudo apt install fail2ban && sudo systemctl enable fail2ban'],
      effort: 'quick', time: '20 دقيقة',
    },
  },
  23: {
    risk: 'critical',
    en: {
      title: 'Disable Telnet Immediately',
      description: 'Telnet is completely unencrypted — passwords, commands, and all data are visible in plaintext. It was deprecated decades ago.',
      impact: 'Instant credential compromise, remote command execution.',
      steps: ['Stop and disable Telnet', 'Block port 23 at the firewall', 'Replace with SSH for remote access'],
      commands: ['sudo systemctl stop telnet && sudo systemctl disable telnet', 'sudo ufw deny 23/tcp', '# Use SSH: ssh user@your-server'],
      effort: 'quick', time: '10 min',
    },
    ar: {
      title: 'تعطيل Telnet فوراً',
      description: 'Telnet بلا تشفير تماماً — كلمات المرور والأوامر وكل البيانات مرئية بالنص الصريح.',
      impact: 'سرقة فورية لبيانات الدخول، تنفيذ أوامر عن بُعد.',
      steps: ['أوقف Telnet وعطّله نهائياً', 'احجب المنفذ 23 من جدار الحماية', 'استخدم SSH للوصول عن بُعد'],
      commands: ['sudo systemctl stop telnet && sudo systemctl disable telnet', 'sudo ufw deny 23/tcp', '# استخدم SSH: ssh user@your-server'],
      effort: 'quick', time: '10 دقائق',
    },
  },
  25: {
    risk: 'high',
    en: {
      title: 'Secure SMTP — Configure SPF, DKIM, DMARC',
      description: 'Open SMTP can be used for spam relay. Missing email authentication records allow domain spoofing.',
      impact: 'Your domain used for spam campaigns, phishing emails sent in your name.',
      steps: ['Restrict SMTP relay to authenticated users only', 'Add SPF record to DNS: v=spf1 include:your-provider ~all', 'Configure DKIM signing for outbound email', 'Add DMARC record: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com', 'Block port 25 externally if not a mail server'],
      commands: ['# In DNS, add TXT record:', '# SPF: v=spf1 include:sendgrid.net ~all', '# DMARC: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com'],
      effort: 'moderate', time: '1 hour',
    },
    ar: {
      title: 'تأمين SMTP وإعداد SPF وDKIM وDMARC',
      description: 'SMTP المفتوح قابل للاستغلال لإرسال البريد العشوائي. غياب سجلات المصادقة يسمح بانتحال هويتك.',
      impact: 'استخدام نطاقك في حملات البريد المزعج، إرسال رسائل تصيّد باسمك.',
      steps: ['قيّد SMTP للمستخدمين المصادق عليهم فقط', 'أضف سجل SPF في DNS', 'أعدّ توقيع DKIM للبريد الصادر', 'أضف سجل DMARC للحماية من الانتحال', 'احجب المنفذ 25 خارجياً إن لم تكن خادم بريد'],
      commands: ['# في DNS، أضف TXT record:', '# SPF: v=spf1 include:sendgrid.net ~all', '# DMARC: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com'],
      effort: 'moderate', time: '1 ساعة',
    },
  },
  80: {
    risk: 'medium',
    en: {
      title: 'Force HTTPS — Redirect Port 80 to 443',
      description: 'HTTP serves content without encryption. Users can be intercepted and data can be modified in transit (MITM attacks).',
      impact: 'Cookie theft, session hijacking, content injection.',
      steps: ['Install and configure SSL certificate (Let\'s Encrypt is free)', 'Set up HTTP to HTTPS redirect in web server config', 'Add HSTS header to enforce HTTPS in browsers', 'Update all internal links to use https://'],
      commands: ['sudo apt install certbot python3-certbot-nginx', 'sudo certbot --nginx -d yourdomain.com', '# Nginx redirect:', 'server { listen 80; return 301 https://$host$request_uri; }'],
      effort: 'quick', time: '30 min',
    },
    ar: {
      title: 'إجبار HTTPS — تحويل المنفذ 80 لـ 443',
      description: 'HTTP يُقدّم المحتوى بدون تشفير — يمكن اعتراض المستخدمين وتعديل البيانات أثناء النقل.',
      impact: 'سرقة الكوكيز، اختطاف الجلسات، حقن محتوى ضار.',
      steps: ['ثبّت شهادة SSL (Let\'s Encrypt مجانية)', 'أعدّ تحويل HTTP لـ HTTPS في إعدادات خادم الويب', 'أضف HSTS header لإجبار المتصفحات على HTTPS', 'حدّث جميع الروابط الداخلية لتستخدم https://'],
      commands: ['sudo apt install certbot python3-certbot-nginx', 'sudo certbot --nginx -d yourdomain.com', '# تحويل Nginx:', 'server { listen 80; return 301 https://$host$request_uri; }'],
      effort: 'quick', time: '30 دقيقة',
    },
  },
  135: { risk: 'critical', en: { title: 'Block RPC/DCOM Port 135', description: 'Windows RPC endpoint mapper exposed to internet. Exploited by worms and lateral movement tools.', impact: 'Remote code execution, ransomware propagation.', steps: ['Block port 135 at firewall immediately', 'Restrict to internal network only', 'Review Windows RPC configuration'], commands: ['sudo ufw deny 135/tcp', '# Windows: netsh advfirewall firewall add rule name="Block RPC" dir=in action=block protocol=tcp localport=135'], effort: 'quick', time: '10 min' }, ar: { title: 'حجب منفذ RPC/DCOM 135', description: 'منفذ Windows RPC مكشوف للإنترنت — تستغله الديدان وأدوات الانتشار الجانبي.', impact: 'تنفيذ كود عن بُعد، انتشار برامج الفدية.', steps: ['احجب المنفذ 135 فوراً من جدار الحماية', 'قيّده للشبكة الداخلية فقط', 'راجع إعدادات Windows RPC'], commands: ['# Windows Firewall:', 'netsh advfirewall firewall add rule name="Block RPC" dir=in action=block protocol=tcp localport=135'], effort: 'quick', time: '10 دقائق' } },
  139: { risk: 'critical', en: { title: 'Block NetBIOS Port 139', description: 'NetBIOS over TCP exposed. Used in EternalBlue exploit and SMB-based ransomware attacks.', impact: 'WannaCry-style ransomware, credential relay attacks.', steps: ['Block port 139 at firewall', 'Disable NetBIOS over TCP/IP on network adapters', 'Audit Windows file sharing settings'], commands: ['# Windows: Disable NetBIOS in Network Adapter → TCP/IP → Advanced → WINS'], effort: 'quick', time: '15 min' }, ar: { title: 'حجب منفذ NetBIOS 139', description: 'NetBIOS مكشوف — يُستخدم في ثغرة EternalBlue وهجمات الفدية عبر SMB.', impact: 'هجمات فدية من نوع WannaCry، هجمات relay لسرقة بيانات الدخول.', steps: ['احجب المنفذ 139 من جدار الحماية', 'عطّل NetBIOS على مهايئات الشبكة', 'راجع إعدادات مشاركة الملفات في Windows'], commands: ['# Windows: عطّل NetBIOS من إعدادات الشبكة → TCP/IP → Advanced → WINS'], effort: 'quick', time: '15 دقيقة' } },
  445: {
    risk: 'critical',
    en: {
      title: 'Block SMB Port 445 Externally',
      description: 'SMB exposed to internet — the same vector as WannaCry ransomware (EternalBlue exploit, MS17-010).',
      impact: 'Ransomware infection, lateral movement, credential theft via NTLM relay.',
      steps: ['Block port 445 at perimeter firewall immediately', 'Patch MS17-010 if on Windows', 'Disable SMBv1 protocol', 'Audit shared folders and permissions', 'Enable SMB signing to prevent relay attacks'],
      commands: ['# Block externally (Linux/iptables):', 'sudo ufw deny 445/tcp', '# Windows — disable SMBv1:', 'Set-SmbServerConfiguration -EnableSMB1Protocol $false', 'Set-SmbServerConfiguration -RequireSecuritySignature $true'],
      effort: 'quick', time: '15 min',
    },
    ar: {
      title: 'حجب SMB المنفذ 445 خارجياً',
      description: 'SMB مكشوف للإنترنت — نفس ثغرة WannaCry (EternalBlue، MS17-010).',
      impact: 'إصابة ببرامج الفدية، انتشار جانبي، سرقة بيانات الدخول عبر NTLM relay.',
      steps: ['احجب المنفذ 445 فوراً من جدار الحماية الخارجي', 'ثبّت تصحيح MS17-010 إن كنت تستخدم Windows', 'عطّل بروتوكول SMBv1', 'راجع المجلدات المشتركة والصلاحيات', 'فعّل SMB signing للحماية من هجمات relay'],
      commands: ['# احجب خارجياً:', 'sudo ufw deny 445/tcp', '# Windows — عطّل SMBv1:', 'Set-SmbServerConfiguration -EnableSMB1Protocol $false', 'Set-SmbServerConfiguration -RequireSecuritySignature $true'],
      effort: 'quick', time: '15 دقيقة',
    },
  },
  1433: { risk: 'critical', en: { title: 'Restrict MSSQL to Localhost', description: 'SQL Server accessible from internet. Database servers should never be publicly exposed.', impact: 'Direct SQL injection from internet, data exfiltration, database destruction.', steps: ['Block port 1433 at firewall', 'Bind SQL Server to localhost only', 'Enable SQL Server authentication logging', 'Review SA account and disable if unused'], commands: ['sudo ufw deny 1433/tcp', '# SQL Server: bind to 127.0.0.1 in SQL Server Configuration Manager'], effort: 'quick', time: '20 min' }, ar: { title: 'تقييد MSSQL على Localhost', description: 'قاعدة بيانات SQL Server مكشوفة للإنترنت — يجب ألا تكون قواعد البيانات عامة أبداً.', impact: 'حقن SQL مباشر من الإنترنت، سرقة البيانات، تدمير قاعدة البيانات.', steps: ['احجب المنفذ 1433 من جدار الحماية', 'اربط SQL Server بـ localhost فقط', 'فعّل تسجيل مصادقة SQL Server', 'راجع حساب SA وعطّله إن لم يُستخدم'], commands: ['sudo ufw deny 1433/tcp', '# اربط بـ localhost في SQL Server Configuration Manager'], effort: 'quick', time: '20 دقيقة' } },
  3306: { risk: 'critical', en: { title: 'Restrict MySQL to Localhost', description: 'MySQL database accessible from internet. A publicly exposed database is a critical vulnerability.', impact: 'Direct database access, credential brute-force, data theft.', steps: ['Block port 3306 at firewall', 'Edit my.cnf to bind to 127.0.0.1', 'Review MySQL user accounts and remove anonymous users', 'Use SSH tunneling for remote database access'], commands: ['sudo ufw deny 3306/tcp', 'sudo nano /etc/mysql/my.cnf', '# Add: bind-address = 127.0.0.1', 'sudo systemctl restart mysql', 'mysql -u root -e "DELETE FROM mysql.user WHERE User=\'\';"'], effort: 'quick', time: '15 min' }, ar: { title: 'تقييد MySQL على Localhost', description: 'قاعدة بيانات MySQL مكشوفة للإنترنت — ثغرة حرجة.', impact: 'وصول مباشر لقاعدة البيانات، تخمين بيانات الدخول، سرقة البيانات.', steps: ['احجب المنفذ 3306 من جدار الحماية', 'عدّل my.cnf للربط بـ 127.0.0.1 فقط', 'راجع حسابات MySQL واحذف المستخدمين المجهولين', 'استخدم SSH tunneling للوصول البعيد لقاعدة البيانات'], commands: ['sudo ufw deny 3306/tcp', 'sudo nano /etc/mysql/my.cnf', '# أضف: bind-address = 127.0.0.1', 'sudo systemctl restart mysql'], effort: 'quick', time: '15 دقيقة' } },
  3389: {
    risk: 'critical',
    en: {
      title: 'Restrict RDP Behind VPN',
      description: 'Remote Desktop exposed to internet. RDP is the #1 ransomware entry point — constantly attacked by brute-force bots.',
      impact: 'Ransomware delivery, complete server takeover, data theft.',
      steps: ['Block port 3389 externally at the firewall', 'Deploy a VPN — only allow RDP from VPN IP range', 'Enable Network Level Authentication (NLA)', 'Use strong passwords and account lockout policy', 'Enable RDP logging and monitor for unusual logins'],
      commands: ['sudo ufw deny 3389/tcp', '# Windows firewall rule (allow only VPN subnet):', 'netsh advfirewall firewall add rule name="RDP VPN Only" dir=in action=allow protocol=tcp localport=3389 remoteip=10.0.0.0/8'],
      effort: 'moderate', time: '1 hour',
    },
    ar: {
      title: 'تقييد RDP خلف VPN',
      description: 'سطح المكتب البعيد مكشوف للإنترنت — RDP هو نقطة الدخول الأولى لبرامج الفدية.',
      impact: 'تسليم برامج الفدية، استيلاء كامل على الخادم، سرقة البيانات.',
      steps: ['احجب المنفذ 3389 خارجياً من جدار الحماية', 'نشر VPN — اسمح بـ RDP من نطاق IP الـ VPN فقط', 'فعّل Network Level Authentication (NLA)', 'استخدم كلمات مرور قوية وسياسة قفل الحسابات', 'فعّل تسجيل أحداث RDP وراقب عمليات الدخول'],
      commands: ['# Windows Firewall (السماح لـ VPN subnet فقط):', 'netsh advfirewall firewall add rule name="RDP VPN Only" dir=in action=allow protocol=tcp localport=3389 remoteip=10.0.0.0/8'],
      effort: 'moderate', time: '1 ساعة',
    },
  },
  5432: { risk: 'critical', en: { title: 'Restrict PostgreSQL to Localhost', description: 'PostgreSQL exposed to internet. Database ports should never be publicly accessible.', impact: 'Data exfiltration, SQL injection, database destruction.', steps: ['Block port 5432 at firewall', 'Edit postgresql.conf: listen_addresses = \'localhost\'', 'Review pg_hba.conf access rules', 'Use SSH tunnel for remote access'], commands: ['sudo ufw deny 5432/tcp', 'sudo nano /etc/postgresql/*/main/postgresql.conf', '# Set: listen_addresses = \'localhost\'', 'sudo systemctl restart postgresql'], effort: 'quick', time: '15 min' }, ar: { title: 'تقييد PostgreSQL على Localhost', description: 'PostgreSQL مكشوف للإنترنت — منافذ قواعد البيانات يجب ألا تكون عامة.', impact: 'سرقة البيانات، حقن SQL، تدمير قاعدة البيانات.', steps: ['احجب المنفذ 5432 من جدار الحماية', 'عدّل postgresql.conf: listen_addresses = \'localhost\'', 'راجع قواعد pg_hba.conf', 'استخدم SSH tunnel للوصول البعيد'], commands: ['sudo ufw deny 5432/tcp', '# Set: listen_addresses = \'localhost\''], effort: 'quick', time: '15 دقيقة' } },
  5900: { risk: 'critical', en: { title: 'Restrict VNC — Use VPN or SSH Tunnel', description: 'VNC exposed to internet. Many VNC servers have weak authentication or known exploits.', impact: 'Unauthorized remote desktop access, screen capture, complete control.', steps: ['Block port 5900 at firewall', 'Access VNC only through SSH tunnel: ssh -L 5900:localhost:5900 user@server', 'Enable VNC password authentication', 'Consider replacing with a more secure remote desktop solution'], commands: ['sudo ufw deny 5900/tcp', '# Access via SSH tunnel:', 'ssh -L 5900:localhost:5900 user@your-server', '# Then connect VNC to: localhost:5900'], effort: 'quick', time: '20 min' }, ar: { title: 'تقييد VNC — استخدم VPN أو SSH Tunnel', description: 'VNC مكشوف للإنترنت. كثير من خوادم VNC لديها مصادقة ضعيفة.', impact: 'وصول غير مصرح للشاشة والسيطرة الكاملة على الجهاز.', steps: ['احجب المنفذ 5900 من جدار الحماية', 'ادخل VNC عبر SSH tunnel فقط', 'فعّل مصادقة كلمة مرور VNC', 'فكّر في استبداله بحل أكثر أماناً'], commands: ['sudo ufw deny 5900/tcp', '# الوصول عبر SSH tunnel:', 'ssh -L 5900:localhost:5900 user@your-server'], effort: 'quick', time: '20 دقيقة' } },
  6379: { risk: 'critical', en: { title: 'Secure Redis — Bind to Localhost', description: 'Redis exposed to internet without authentication is trivially exploitable. Attackers can read/write all cached data.', impact: 'Data theft, server backdoor via Redis CONFIG SET, malware execution.', steps: ['Block port 6379 at firewall', 'Edit redis.conf: bind 127.0.0.1', 'Enable Redis authentication: requirepass your-strong-password', 'Disable dangerous commands: rename-command CONFIG ""', 'Run Redis as non-root user'], commands: ['sudo ufw deny 6379/tcp', 'sudo nano /etc/redis/redis.conf', '# Set: bind 127.0.0.1', '# Set: requirepass YourStrongPassword', 'sudo systemctl restart redis'], effort: 'quick', time: '20 min' }, ar: { title: 'تأمين Redis — الربط بـ Localhost', description: 'Redis مكشوف بدون مصادقة — يسهل استغلاله للوصول لجميع البيانات المخزنة مؤقتاً.', impact: 'سرقة البيانات، زرع باب خلفي، تنفيذ برمجيات خبيثة.', steps: ['احجب المنفذ 6379 من جدار الحماية', 'عدّل redis.conf: bind 127.0.0.1', 'فعّل كلمة مرور: requirepass your-strong-password', 'عطّل الأوامر الخطيرة', 'شغّل Redis بمستخدم غير root'], commands: ['sudo ufw deny 6379/tcp', '# Set: bind 127.0.0.1', '# Set: requirepass YourStrongPassword', 'sudo systemctl restart redis'], effort: 'quick', time: '20 دقيقة' } },
  27017: { risk: 'critical', en: { title: 'Secure MongoDB — Enable Authentication', description: 'MongoDB exposed without authentication. Countless databases have been wiped and held for ransom through this vector.', impact: 'Complete data theft or destruction, ransom demands.', steps: ['Block port 27017 at firewall', 'Enable MongoDB authentication', 'Create admin user with strong password', 'Bind MongoDB to localhost', 'Enable TLS for MongoDB connections'], commands: ['sudo ufw deny 27017/tcp', 'sudo nano /etc/mongod.conf', '# Set: net.bindIp: 127.0.0.1', '# Set: security.authorization: enabled', 'sudo systemctl restart mongod'], effort: 'moderate', time: '45 min' }, ar: { title: 'تأمين MongoDB — تفعيل المصادقة', description: 'MongoDB مكشوف بدون مصادقة — آلاف قواعد البيانات تم مسحها وطلب فدية عبر هذه الثغرة.', impact: 'سرقة أو تدمير كامل للبيانات، طلب فدية.', steps: ['احجب المنفذ 27017 من جدار الحماية', 'فعّل مصادقة MongoDB', 'أنشئ مستخدم admin بكلمة مرور قوية', 'اربط MongoDB بـ localhost', 'فعّل TLS لاتصالات MongoDB'], commands: ['sudo ufw deny 27017/tcp', '# Set: net.bindIp: 127.0.0.1', '# Set: security.authorization: enabled', 'sudo systemctl restart mongod'], effort: 'moderate', time: '45 دقيقة' } },
  8080: { risk: 'medium', en: { title: 'Secure Alternate HTTP Port 8080', description: 'Alternate HTTP port often runs dev/staging servers with weak configs, default credentials, or debug interfaces.', impact: 'Unintended API/admin exposure, debug endpoint access.', steps: ['Verify if this service should be public-facing', 'Remove default credentials', 'Disable debug/development modes', 'Add authentication if not present', 'Consider moving to standard port 443 with SSL'], commands: ['# Verify what is running:', 'curl -I http://your-server:8080', '# Check for default admin interfaces'], effort: 'moderate', time: '30 min' }, ar: { title: 'تأمين منفذ HTTP البديل 8080', description: 'منفذ HTTP البديل غالباً يشغّل خوادم تطوير بإعدادات ضعيفة أو بيانات دخول افتراضية.', impact: 'كشف غير مقصود لـ API أو واجهات إدارة.', steps: ['تحقق هل هذه الخدمة يجب أن تكون عامة', 'احذف بيانات الدخول الافتراضية', 'عطّل أوضاع التطوير والتشخيص', 'أضف مصادقة إن لم تكن موجودة'], commands: ['curl -I http://your-server:8080'], effort: 'moderate', time: '30 دقيقة' } },
};

// ── SSL recommendation generator ──────────────────────────────────────────────

function sslActions(sslCerts, isAr) {
  const actions = [];
  sslCerts.forEach(cert => {
    if (cert.expired) {
      actions.push({
        id: `ssl-expired-${cert.port}`,
        category: 'ssl',
        priority: 'critical',
        title: isAr ? `شهادة SSL منتهية الصلاحية — المنفذ ${cert.port}` : `SSL Certificate Expired — Port ${cert.port}`,
        description: isAr
          ? `الشهادة انتهت في ${cert.expires}. الزوار يرون تحذيرات الأمان في المتصفح ومعظمهم يغادر.`
          : `Certificate expired on ${cert.expires}. Visitors see browser security warnings and most will leave.`,
        impact: isAr ? 'فقدان ثقة العملاء، تراجع تصنيف Google، انقطاع الاتصالات المشفرة.' : 'Customer trust loss, Google ranking drop, encrypted connection failures.',
        steps: isAr
          ? ['جدّد الشهادة فوراً من مزود SSL', 'استخدم Let\'s Encrypt للشهادات المجانية التلقائية', 'فعّل التجديد التلقائي لمنع تكرار المشكلة']
          : ['Renew certificate immediately from SSL provider', 'Use Let\'s Encrypt for free automatic certificates', 'Enable auto-renewal to prevent this from recurring'],
        commands: ['sudo certbot renew', '# Or: sudo certbot --nginx -d yourdomain.com', '# Enable auto-renewal:', 'sudo crontab -e', '# Add: 0 12 * * * /usr/bin/certbot renew --quiet'],
        effort: 'quick',
        time: isAr ? '20 دقيقة' : '20 min',
      });
    }
    if (cert.expiringSoon && !cert.expired) {
      actions.push({
        id: `ssl-expiring-${cert.port}`,
        category: 'ssl',
        priority: 'high',
        title: isAr ? `شهادة SSL تنتهي قريباً — المنفذ ${cert.port}` : `SSL Certificate Expiring Soon — Port ${cert.port}`,
        description: isAr
          ? `الشهادة تنتهي في ${cert.expires}. جدّدها الآن قبل أن تتحول لمشكلة.`
          : `Certificate expires on ${cert.expires}. Renew now before it becomes a problem.`,
        impact: isAr ? 'انقطاع الخدمة وتحذيرات المتصفح لو انتهت.' : 'Service outage and browser warnings if it expires.',
        steps: isAr
          ? ['جدّد الشهادة قبل انتهائها بأسبوع على الأقل', 'فعّل التجديد التلقائي']
          : ['Renew certificate at least 1 week before expiry', 'Enable automatic renewal'],
        commands: ['sudo certbot renew --force-renewal', '# Check renewal status:', 'sudo certbot certificates'],
        effort: 'quick',
        time: isAr ? '15 دقيقة' : '15 min',
      });
    }
    if (cert.selfSigned) {
      actions.push({
        id: `ssl-selfsigned-${cert.port}`,
        category: 'ssl',
        priority: 'medium',
        title: isAr ? `شهادة SSL ذاتية التوقيع — المنفذ ${cert.port}` : `Self-Signed SSL Certificate — Port ${cert.port}`,
        description: isAr
          ? 'الشهادة غير صادرة من جهة موثوقة. المتصفحات تُظهر تحذيرات وتدفع المستخدمين للمغادرة.'
          : 'Certificate is not from a trusted authority. Browsers show warnings that push users away.',
        impact: isAr ? 'تحذيرات المتصفح، انعدام الثقة، رفض بعض البرامج للاتصال.' : 'Browser warnings, loss of trust, rejected connections from strict clients.',
        steps: isAr
          ? ['احصل على شهادة موقّعة من CA موثوق (Let\'s Encrypt مجانية)', 'ثبّت الشهادة الجديدة وأزل الذاتية التوقيع']
          : ['Obtain a certificate from a trusted CA (Let\'s Encrypt is free)', 'Install new cert and remove self-signed one'],
        commands: ['sudo certbot --nginx -d yourdomain.com', '# Or for Apache:', 'sudo certbot --apache -d yourdomain.com'],
        effort: 'quick',
        time: isAr ? '20 دقيقة' : '20 min',
      });
    }
  });
  return actions;
}

// ── CVE recommendation generator ──────────────────────────────────────────────

function cveActions(vulns, isAr) {
  return Object.entries(vulns)
    .map(([cve, info]) => {
      const cvss    = typeof info === 'object' ? (info.cvss || 0) : 0;
      const summary = typeof info === 'object' ? (info.summary || '') : '';
      const priority = cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low';

      return {
        id: `cve-${cve}`,
        category: 'cve',
        priority,
        cvss,
        cve,
        title: isAr ? `تصحيح الثغرة ${cve} (CVSS ${cvss})` : `Patch ${cve} (CVSS ${cvss})`,
        description: summary || (isAr ? `ثغرة أمنية معروفة بدرجة CVSS ${cvss}/10` : `Known security vulnerability with CVSS score ${cvss}/10`),
        impact: isAr
          ? cvss >= 9 ? 'خطر حرج — استغلال عن بُعد ممكن، احتمال اختراق كامل للنظام.'
          : cvss >= 7 ? 'خطر عالٍ — يمكن الاستغلال لرفع الصلاحيات أو تنفيذ كود.'
          : 'خطر متوسط — يمكن استغلاله في هجمات مركّبة.'
          : cvss >= 9 ? 'Critical — remote exploitation possible, complete system compromise risk.'
          : cvss >= 7 ? 'High — can be exploited for privilege escalation or code execution.'
          : 'Medium — exploitable as part of a chained attack.',
        steps: isAr
          ? ['حدّد البرنامج المتأثر من اسم الـ CVE', 'ابحث عن التصحيح في الموقع الرسمي للمورّد', 'طبّق التصحيح في بيئة اختبار أولاً', 'طبّق التصحيح في الإنتاج وتحقق من عمل الخدمات', 'أعد الفحص للتأكد من إغلاق الثغرة']
          : ['Identify the affected software from the CVE name', 'Find the patch on the vendor\'s official advisory page', 'Apply the patch in a test environment first', 'Apply to production and verify services are running', 'Re-scan to confirm the vulnerability is patched'],
        commands: [`# Search: https://nvd.nist.gov/vuln/detail/${cve}`, '# Or: https://www.cvedetails.com/cve/' + cve, '# Update packages: sudo apt update && sudo apt upgrade -y'],
        effort: cvss >= 7 ? 'moderate' : 'quick',
        time: isAr ? (cvss >= 7 ? '1-2 ساعة' : '30 دقيقة') : (cvss >= 7 ? '1-2 hours' : '30 min'),
      };
    })
    .sort((a, b) => b.cvss - a.cvss);
}

// ── General hardening recommendations ────────────────────────────────────────

function generalActions(scanData, isAr) {
  const actions = [];
  const portNums = (scanData.openPorts || []).map(p => p.port);

  // Too many open ports
  if (portNums.length > 10) {
    actions.push({
      id: 'general-too-many-ports',
      category: 'config',
      priority: 'high',
      title: isAr ? `${portNums.length} منفذ مفتوح — قلّل سطح الهجوم` : `${portNums.length} Open Ports — Reduce Attack Surface`,
      description: isAr
        ? 'عدد كبير من المنافذ المفتوحة يعني مساحة هجوم أكبر. كل منفذ مفتوح هو نقطة دخول محتملة.'
        : 'Large number of open ports means a bigger attack surface. Each open port is a potential entry point.',
      impact: isAr ? 'زيادة احتمالية الاستغلال لثغرات في الخدمات.' : 'Increased chance of service exploitation.',
      steps: isAr
        ? ['راجع كل منفذ وتحقق هل الخدمة ضرورية', 'أوقف الخدمات غير المستخدمة', 'استخدم جدار حماية للسماح فقط بالمنافذ الضرورية', 'وثّق الغرض من كل منفذ مفتوح']
        : ['Review each port and verify if the service is necessary', 'Stop unused services', 'Use a firewall to allow only required ports', 'Document the purpose of each open port'],
      commands: ['# List all listening services:', 'ss -tulpn', '# Disable unused: sudo systemctl disable <service>', '# UFW allow only needed ports:', 'sudo ufw default deny incoming', 'sudo ufw allow 443/tcp && sudo ufw allow 22/tcp', 'sudo ufw enable'],
      effort: 'moderate',
      time: isAr ? '1-2 ساعة' : '1-2 hours',
    });
  }

  // No HTTPS (no 443 but has 80)
  if (portNums.includes(80) && !portNums.includes(443)) {
    actions.push({
      id: 'general-no-ssl',
      category: 'ssl',
      priority: 'high',
      title: isAr ? 'لا يوجد HTTPS — موقعك غير مشفر' : 'No HTTPS — Your Site is Unencrypted',
      description: isAr
        ? 'لا يوجد منفذ 443 مفتوح. جميع البيانات بين المستخدم وخادمك ترسل بدون تشفير.'
        : 'Port 443 is not open. All data between users and your server travels unencrypted.',
      impact: isAr ? 'Google يخفّض تصنيفك، المتصفحات تُظهر "غير آمن"، سرقة البيانات ممكنة.' : 'Google lowers your ranking, browsers show "Not Secure", data theft is possible.',
      steps: isAr
        ? ['احصل على شهادة SSL مجانية من Let\'s Encrypt', 'ثبّت الشهادة على خادم الويب', 'أعد تحويل كل حركة HTTP لـ HTTPS', 'فعّل HSTS للحماية الدائمة']
        : ['Get a free SSL certificate from Let\'s Encrypt', 'Install it on your web server', 'Redirect all HTTP traffic to HTTPS', 'Enable HSTS for permanent protection'],
      commands: ['sudo apt install certbot python3-certbot-nginx', 'sudo certbot --nginx -d yourdomain.com', '# Auto-renewal is set up automatically'],
      effort: 'quick',
      time: isAr ? '30 دقيقة' : '30 min',
    });
  }

  return actions;
}

// ── Priority ordering ─────────────────────────────────────────────────────────

const PRIO_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

// ── Main export ───────────────────────────────────────────────────────────────

export function generateProtectionPlan(scanData, isAr) {
  if (!scanData) return [];

  const actions = [];

  // Port-based actions
  (scanData.openPorts || []).forEach(p => {
    const play = PORT_PLAYBOOK[p.port];
    if (play) {
      const lang = isAr ? play.ar : play.en;
      actions.push({
        id: `port-${p.port}`,
        category: 'port',
        priority: play.risk,
        port: p.port,
        ...lang,
      });
    }
  });

  // SSL actions
  actions.push(...sslActions(scanData.sslCerts || [], isAr));

  // CVE actions
  actions.push(...cveActions(scanData.vulns || {}, isAr));

  // General hardening
  actions.push(...generalActions(scanData, isAr));

  // Sort by priority then category
  return actions.sort((a, b) => {
    const pd = (PRIO_ORDER[a.priority] ?? 3) - (PRIO_ORDER[b.priority] ?? 3);
    if (pd !== 0) return pd;
    return (a.category === 'cve' ? 1 : 0) - (b.category === 'cve' ? 1 : 0);
  });
}

export function protectionStats(actions) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  actions.forEach(a => { if (counts[a.priority] !== undefined) counts[a.priority]++; });
  return counts;
}
