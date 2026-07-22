/**
 * SEC Platform — Security Playbook Definitions
 * Pre-built incident response procedures for common attack scenarios.
 *
 * Each playbook has:
 *  - id, icon, type, severity
 *  - title / description (en + ar)
 *  - steps[]: { id, label(en+ar), description(en+ar), command?:{linux, windows, note} }
 *  - mitre: ATT&CK technique IDs relevant to this scenario
 */

export const PLAYBOOKS = [
  // ── 1. Block Malicious IP ──────────────────────────────────────────────────
  {
    id:       'block-ip',
    icon:     '🚫',
    type:     'network',
    severity: 'high',
    title:    { en: 'Block Malicious IP',         ar: 'حجب IP خبيث' },
    desc:     { en: 'Isolate and block a confirmed malicious IP address at the network perimeter and endpoint levels.', ar: 'عزل وحجب عنوان IP خبيث مؤكد على مستوى محيط الشبكة والأجهزة.' },
    mitre:    ['T1090', 'T1071', 'T1583.004'],
    steps: [
      { id: 's1', label: { en: 'Confirm malicious verdict',      ar: 'تأكيد الحكم بالخطورة'      }, desc: { en: 'Cross-check IP in OTX, AbuseIPDB, and Shodan before blocking.',                   ar: 'تحقق من العنوان في OTX وAbuseIPDB وShodan قبل الحجب.' },
        cmd: { linux: 'curl -G https://api.abuseipdb.com/api/v2/check --data-urlencode "ipAddress=<IP>" -H "Key: $ABUSEIPDB_KEY" -H "Accept: application/json"', windows: 'Invoke-WebRequest -Uri "https://api.abuseipdb.com/api/v2/check?ipAddress=<IP>" -Headers @{Key="$env:ABUSEIPDB_KEY"; Accept="application/json"}', note: 'Replace <IP> with the target address.' } },
      { id: 's2', label: { en: 'Block at firewall',              ar: 'الحجب في جدار الحماية'     }, desc: { en: 'Add a DROP rule for inbound/outbound traffic to/from the IP.',                    ar: 'أضف قاعدة DROP للحركة الواردة والصادرة من/إلى IP.' },
        cmd: { linux: 'sudo iptables -I INPUT  -s <IP> -j DROP\nsudo iptables -I OUTPUT -d <IP> -j DROP\nsudo iptables-save > /etc/iptables/rules.v4', windows: 'netsh advfirewall firewall add rule name="Block <IP>" dir=in  action=block remoteip=<IP>\nnetsh advfirewall firewall add rule name="Block <IP>" dir=out action=block remoteip=<IP>', note: 'Replace <IP> with the malicious IP address.' } },
      { id: 's3', label: { en: 'Check for existing connections', ar: 'فحص الاتصالات الحالية'     }, desc: { en: 'Identify active sessions with the malicious IP and terminate them.',               ar: 'اكتشف الجلسات النشطة مع العنوان الخبيث وأنهِها.' },
        cmd: { linux: 'ss -tnp | grep <IP>\nsudo tcpkill -9 host <IP>', windows: 'netstat -ano | findstr <IP>', note: 'Terminate connections using process ID from the output.' } },
      { id: 's4', label: { en: 'Add to blocklist/watchlist',     ar: 'إضافة لقائمة الحظر'        }, desc: { en: 'Add the IP to your permanent blocklist and threat intel watchlist.',               ar: 'أضف العنوان لقائمة الحجب الدائمة وقائمة مراقبة التهديدات.' } },
      { id: 's5', label: { en: 'Document and notify',            ar: 'التوثيق والإخطار'          }, desc: { en: 'Log the block action with timestamp, source, and context. Notify the security team.', ar: 'سجّل إجراء الحجب مع الطابع الزمني والسياق. أخطر الفريق الأمني.' } },
    ],
  },

  // ── 2. Malware Detection & Response ───────────────────────────────────────
  {
    id:       'malware-response',
    icon:     '🦠',
    type:     'endpoint',
    severity: 'critical',
    title:    { en: 'Malware Detection & Containment',    ar: 'كشف البرمجية الخبيثة والاحتواء' },
    desc:     { en: 'Contain, analyze, and remediate a malware infection on an endpoint.', ar: 'احتواء وتحليل ومعالجة إصابة برمجية خبيثة على جهاز.' },
    mitre:    ['T1204.002', 'T1027', 'T1055', 'T1486'],
    steps: [
      { id: 's1', label: { en: 'Isolate the infected host',       ar: 'عزل الجهاز المصاب'          }, desc: { en: 'Disconnect the host from the network immediately to prevent lateral movement.',    ar: 'افصل الجهاز عن الشبكة فوراً لمنع الانتشار الأفقي.' },
        cmd: { linux: '# Disable all network interfaces\nsudo ip link set eth0 down\nsudo ip link set wlan0 down', windows: '# Disable network adapter\nDisable-NetAdapter -Name "*" -Confirm:$false', note: 'Keep only a management interface if needed for forensics.' } },
      { id: 's2', label: { en: 'Identify the malware process',    ar: 'تحديد عملية البرمجية'       }, desc: { en: 'Find suspicious processes using resource monitoring and process tree analysis.',    ar: 'ابحث عن العمليات المشبوهة باستخدام مراقبة الموارد وتحليل شجرة العمليات.' },
        cmd: { linux: 'ps aux --sort=-%cpu | head -20\nls -la /proc/$(pgrep -f suspicious)/exe\nlsof -p <PID>', windows: 'Get-Process | Sort-Object CPU -Descending | Select-Object -First 20\nGet-WmiObject Win32_Process | Select-Object Name, ProcessId, CommandLine | Format-List', note: 'Look for processes with unusual names, paths, or parent processes.' } },
      { id: 's3', label: { en: 'Capture memory/disk image',       ar: 'التقاط صورة الذاكرة'        }, desc: { en: 'Take a forensic snapshot before removing anything (volatile evidence first).',     ar: 'التقط صورة جنائية قبل إزالة أي شيء (الأدلة المتقلبة أولاً).' },
        cmd: { linux: 'sudo dd if=/dev/mem of=/tmp/memory.img bs=1M 2>/dev/null\nsudo dd if=/dev/sda of=/tmp/disk.img bs=4M', windows: '# Use WinPmem or Magnet RAM Capture for memory\n# Run: winpmem_mini_x64_rc2.exe memory.img', note: 'Use RAM Capture tools (Magnet, Belkasoft) for Windows memory acquisition.' } },
      { id: 's4', label: { en: 'Kill malicious process',          ar: 'إنهاء العملية الخبيثة'      }, desc: { en: 'Terminate the malware process and its children.',                                 ar: 'أنهِ عملية البرمجية وكل العمليات التابعة لها.' },
        cmd: { linux: 'sudo kill -9 <PID>\nsudo pkill -9 -P <PID>', windows: 'Stop-Process -Id <PID> -Force\nGet-WmiObject Win32_Process | Where-Object {$_.ParentProcessId -eq <PID>} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }', note: 'Get PID from step 2.' } },
      { id: 's5', label: { en: 'Remove malicious files',          ar: 'حذف الملفات الخبيثة'        }, desc: { en: 'Delete identified malware files, registry keys, and persistence mechanisms.',     ar: 'احذف ملفات البرمجية ومفاتيح السجل وآليات الثبات.' },
        cmd: { linux: 'sudo rm -rf /path/to/malware\nsudo find / -name "malware_pattern*" -delete 2>/dev/null', windows: 'Remove-Item "C:\\path\\to\\malware" -Force -Recurse\nreg delete "HKLM\\Software\\MalwareKey" /f', note: 'Check startup folders, scheduled tasks, and registry Run keys.' } },
      { id: 's6', label: { en: 'Run full AV scan',                ar: 'تشغيل فحص مضاد الفيروسات'   }, desc: { en: 'Run a deep antivirus scan to find any remaining artifacts.',                     ar: 'شغّل فحصاً عميقاً بمضاد الفيروسات لإيجاد أي بقايا.' },
        cmd: { linux: 'sudo clamscan -r / --bell -i 2>/dev/null | tee /tmp/clamav-report.txt', windows: 'Start-MpScan -ScanType FullScan', note: 'Use multiple AV engines if possible (MDE, Malwarebytes, etc.).' } },
      { id: 's7', label: { en: 'Reset credentials',              ar: 'إعادة ضبط كلمات المرور'     }, desc: { en: 'Reset all credentials that may have been exposed on the infected system.',         ar: 'أعد ضبط جميع بيانات الاعتماد التي ربما تعرضت على الجهاز المصاب.' } },
      { id: 's8', label: { en: 'Restore from clean backup',       ar: 'استعادة نسخة احتياطية نظيفة'}, desc: { en: 'If system is heavily compromised, restore from a known-clean backup.',             ar: 'إذا كان النظام مخترقاً بشدة، استعد من نسخة احتياطية نظيفة موثوقة.' } },
    ],
  },

  // ── 3. Phishing Response ───────────────────────────────────────────────────
  {
    id:       'phishing-response',
    icon:     '🎣',
    type:     'email',
    severity: 'high',
    title:    { en: 'Phishing Attack Response',          ar: 'الاستجابة لهجوم التصيد الاحتيالي' },
    desc:     { en: 'Handle a phishing campaign targeting your organization — from initial detection to remediation.', ar: 'التعامل مع حملة تصيد احتيالي تستهدف مؤسستك — من الكشف حتى المعالجة.' },
    mitre:    ['T1566', 'T1598', 'T1566.002'],
    steps: [
      { id: 's1', label: { en: 'Collect the phishing email',       ar: 'جمع بريد التصيد'            }, desc: { en: 'Forward the email as an attachment to preserve headers. Do NOT click any links.',  ar: 'أرسل البريد كمرفق للحفاظ على الترويسات. لا تضغط أي روابط.' } },
      { id: 's2', label: { en: 'Analyze email headers',             ar: 'تحليل ترويسات البريد'       }, desc: { en: 'Extract sender IP, SPF/DKIM/DMARC status, and routing path.',                    ar: 'استخرج IP المرسل وحالة SPF/DKIM/DMARC ومسار التوجيه.' },
        cmd: { linux: "python3 -c \"import email,sys; msg=email.message_from_file(open('phish.eml')); [print(k,':',v) for k,v in msg.items()]\"", windows: 'Get-Content phish.eml | Select-String "X-Originating-IP|Received:|Authentication-Results:"', note: 'Use MX Toolbox Email Header Analyzer for a quick web-based analysis.' } },
      { id: 's3', label: { en: 'Extract and analyze IOCs',          ar: 'استخراج وتحليل IOCs'       }, desc: { en: 'Extract URLs, domains, IPs, and file hashes from the email for threat intel lookup.', ar: 'استخرج URLs والدومينات وعناوين IP وهاشات الملفات للبحث في استخبارات التهديدات.' } },
      { id: 's4', label: { en: 'Block phishing domain/URL',         ar: 'حجب دومين التصيد'          }, desc: { en: 'Add the phishing domain/URL to DNS blocklist, email gateway, and proxy filter.',   ar: 'أضف دومين التصيد إلى قوائم الحجب: DNS والبوابة البريدية وفلتر البروكسي.' },
        cmd: { linux: '# Add to /etc/hosts for local blocking\necho "0.0.0.0 phishing-domain.com" | sudo tee -a /etc/hosts', windows: 'Add-Content -Path "C:\\Windows\\System32\\drivers\\etc\\hosts" -Value "0.0.0.0 phishing-domain.com"', note: 'Also block at DNS level using your DNS security solution.' } },
      { id: 's5', label: { en: 'Identify and notify recipients',    ar: 'تحديد وإخطار المستلمين'    }, desc: { en: 'Identify all users who received the phishing email and notify them immediately.',   ar: 'حدد جميع المستخدمين الذين استلموا البريد الاحتيالي وأخطرهم فوراً.' } },
      { id: 's6', label: { en: 'Check if credentials were entered', ar: 'فحص ما إذا أُدخلت بيانات' }, desc: { en: 'Check logs for any users who may have visited the phishing site and entered credentials.', ar: 'افحص السجلات بحثاً عن أي مستخدمين زاروا الموقع وأدخلوا بياناتهم.' } },
      { id: 's7', label: { en: 'Reset affected credentials',        ar: 'إعادة ضبط بيانات المتضررين'}, desc: { en: 'Force password reset for all users who may have entered credentials on the phishing site.', ar: 'أجبر إعادة ضبط كلمة المرور لكل مستخدم قد يكون أدخل بياناته على الموقع.' } },
      { id: 's8', label: { en: 'Report to abuse channels',          ar: 'الإبلاغ عبر قنوات مكافحة الإساءة' }, desc: { en: 'Report the phishing site to Google Safe Browsing, PhishTank, and the hosting provider.', ar: 'أبلّغ عن الموقع إلى Google Safe Browsing وPhishTank ومزود الاستضافة.' } },
    ],
  },

  // ── 4. Ransomware Response ─────────────────────────────────────────────────
  {
    id:       'ransomware-response',
    icon:     '💀',
    type:     'endpoint',
    severity: 'critical',
    title:    { en: 'Ransomware Attack Response',        ar: 'الاستجابة لهجوم الفدية' },
    desc:     { en: 'Emergency response procedures for a ransomware attack — from detection to recovery.', ar: 'إجراءات الاستجابة الطارئة لهجوم فدية — من الكشف حتى الاسترداد.' },
    mitre:    ['T1486', 'T1490', 'T1489', 'T1021.002'],
    steps: [
      { id: 's1', label: { en: '🔴 IMMEDIATELY: Isolate all infected systems', ar: '🔴 فوراً: عزل جميع الأجهزة المصابة' }, desc: { en: 'Disconnect ALL potentially infected systems from the network. Do NOT shut them down (preserve evidence).', ar: 'افصل جميع الأجهزة المحتمل إصابتها من الشبكة. لا تطفئها (للحفاظ على الأدلة).' } },
      { id: 's2', label: { en: 'Identify patient zero',             ar: 'تحديد مصدر الإصابة'        }, desc: { en: 'Determine the initial infection vector and first infected system.',                ar: 'حدد نقطة الدخول الأولى والجهاز الأول الذي أُصيب.' } },
      { id: 's3', label: { en: 'Preserve forensic evidence',        ar: 'حفظ الأدلة الجنائية'       }, desc: { en: 'Capture memory dumps, event logs, and system images before any remediation.',     ar: 'التقط صور الذاكرة وسجلات الأحداث وصور الأنظمة قبل أي معالجة.' },
        cmd: { linux: 'sudo journalctl --since="2 hours ago" > /tmp/events.log\nsudo dmesg > /tmp/kernel.log', windows: 'wevtutil epl System system.evtx\nwevtutil epl Application app.evtx\nwevtutil epl Security security.evtx', note: 'These logs are critical for identifying the attack chain.' } },
      { id: 's4', label: { en: 'Identify ransomware variant',       ar: 'تحديد نوع برمجية الفدية'   }, desc: { en: 'Upload a sample to ID Ransomware (id-ransomware.malwarehunterteam.com) to identify the variant.', ar: 'ارفع نموذجاً إلى id-ransomware.malwarehunterteam.com لتحديد النوع.' } },
      { id: 's5', label: { en: 'Check for decryptors',              ar: 'البحث عن أدوات فك التشفير' }, desc: { en: 'Check No More Ransom project (nomoreransom.org) for free decryption tools.',        ar: 'افحص مشروع No More Ransom (nomoreransom.org) للبحث عن أدوات فك تشفير مجانية.' } },
      { id: 's6', label: { en: 'Notify relevant parties',           ar: 'إخطار الأطراف المعنية'     }, desc: { en: 'Notify management, legal, IT, and if required by law, regulatory bodies and affected customers.', ar: 'أخطر الإدارة والقانونيين وتقنية المعلومات، وإذا لزم قانوناً: الجهات التنظيمية والعملاء.' } },
      { id: 's7', label: { en: 'Restore from clean backups',        ar: 'الاستعادة من نسخ احتياطية' }, desc: { en: 'Restore systems from backups ONLY after confirming the backups are not infected and the attack vector is closed.', ar: 'استعد الأنظمة من النسخ الاحتياطية فقط بعد التأكد من نظافتها وإغلاق نقطة الدخول.' } },
      { id: 's8', label: { en: 'Harden and monitor',               ar: 'التقوية والمراقبة'          }, desc: { en: 'Patch the entry point, enable EDR, segment networks, and implement offline backups.', ar: 'رقّع نقطة الدخول، فعّل EDR، اعزل الشبكات، ونفّذ نسخاً احتياطياً غير متصل بالإنترنت.' } },
    ],
  },

  // ── 5. Data Leak Response ──────────────────────────────────────────────────
  {
    id:       'data-leak-response',
    icon:     '💧',
    type:     'data',
    severity: 'critical',
    title:    { en: 'Data Leak / Exfiltration Response',  ar: 'الاستجابة لتسريب البيانات' },
    desc:     { en: 'Detect, contain, and respond to unauthorized data exfiltration.', ar: 'كشف وتقييد والاستجابة للتسريب غير المصرح به للبيانات.' },
    mitre:    ['T1041', 'T1048', 'T1052', 'T1537'],
    steps: [
      { id: 's1', label: { en: 'Confirm and scope the leak',        ar: 'تأكيد نطاق التسريب'        }, desc: { en: 'Determine what data was leaked, the time window, and approximate volume.',         ar: 'حدد البيانات المسرَّبة والنافذة الزمنية والحجم التقريبي.' } },
      { id: 's2', label: { en: 'Block exfiltration channel',        ar: 'حجب قناة التسريب'          }, desc: { en: 'Block the outbound IP/domain/port being used for data exfiltration.',              ar: 'احجب IP/دومين/منفذ الصادر المستخدم في التسريب.' },
        cmd: { linux: 'sudo iptables -I OUTPUT -d <EXFIL_IP> -j DROP\nsudo iptables -I FORWARD -d <EXFIL_IP> -j DROP', windows: 'netsh advfirewall firewall add rule name="Block Exfil" dir=out action=block remoteip=<EXFIL_IP>', note: 'Identify exfiltration destination from network logs first.' } },
      { id: 's3', label: { en: 'Identify the data classification',  ar: 'تحديد تصنيف البيانات'      }, desc: { en: 'Classify leaked data (PII, financial, trade secrets) to determine notification obligations.', ar: 'صنّف البيانات المسرَّبة (بيانات شخصية، مالية، أسرار تجارية) لتحديد إلزامات الإخطار.' } },
      { id: 's4', label: { en: 'Preserve and collect evidence',     ar: 'حفظ وجمع الأدلة'           }, desc: { en: 'Collect network flow logs, DLP alerts, and access logs for forensic analysis.',     ar: 'اجمع سجلات تدفق الشبكة وتنبيهات DLP وسجلات الوصول للتحليل الجنائي.' } },
      { id: 's5', label: { en: 'Notify legal and compliance',       ar: 'إخطار القانوني والامتثال'  }, desc: { en: 'Engage legal team immediately. Data breaches may require mandatory reporting (GDPR, PDPL, etc.).',ar: 'أخطر الفريق القانوني فوراً. خروقات البيانات قد تستوجب إبلاغاً إلزامياً.' } },
      { id: 's6', label: { en: 'Rotate all exposed credentials',    ar: 'تغيير جميع بيانات الاعتماد'}, desc: { en: 'Rotate API keys, passwords, certificates, and tokens that may have been in the leaked data.', ar: 'غيّر مفاتيح API وكلمات المرور والشهادات والرموز التي قد تكون في البيانات المسرَّبة.' } },
    ],
  },

  // ── 6. DDoS / DoS Mitigation ──────────────────────────────────────────────
  {
    id:       'ddos-mitigation',
    icon:     '🌊',
    type:     'network',
    severity: 'high',
    title:    { en: 'DDoS / DoS Attack Mitigation',      ar: 'التعامل مع هجوم حجب الخدمة' },
    desc:     { en: 'Detect and mitigate denial-of-service attacks targeting your infrastructure.', ar: 'كشف وتخفيف هجمات حجب الخدمة التي تستهدف بنيتك التحتية.' },
    mitre:    ['T1498', 'T1499', 'T1583.005'],
    steps: [
      { id: 's1', label: { en: 'Identify attack type and source',   ar: 'تحديد نوع الهجوم ومصدره'  }, desc: { en: 'Determine whether it\'s volumetric, protocol, or application-layer DDoS.',          ar: 'حدد نوع الهجوم: حجمي أم بروتوكولي أم على طبقة التطبيق.' },
        cmd: { linux: 'sudo tcpdump -i eth0 -c 1000 -w /tmp/attack.pcap\nnetstat -ntu | awk \'{print $5}\' | cut -d: -f1 | sort | uniq -c | sort -rn | head -20', windows: 'netstat -ano | findstr ESTABLISHED | Select-Object -First 50', note: 'Look for SYN flood, UDP flood, HTTP flood patterns.' } },
      { id: 's2', label: { en: 'Enable rate limiting',              ar: 'تفعيل تحديد معدل الطلبات' }, desc: { en: 'Apply rate limiting at the load balancer, firewall, and application level.',        ar: 'طبّق تحديد المعدل على موازن الحمل وجدار الحماية ومستوى التطبيق.' },
        cmd: { linux: 'sudo iptables -A INPUT -p tcp --dport 80 -m limit --limit 25/minute --limit-burst 100 -j ACCEPT\nsudo iptables -A INPUT -p tcp --dport 80 -j DROP', windows: 'netsh http add iplisten ipaddress=::', note: 'Adjust limits based on normal traffic baseline.' } },
      { id: 's3', label: { en: 'Block attacking IP ranges',         ar: 'حجب نطاقات IP المهاجِمة'   }, desc: { en: 'Identify and block the IP ranges sending attack traffic.',                         ar: 'حدد واحجب نطاقات IP التي ترسل حركة الهجوم.' },
        cmd: { linux: 'sudo iptables -I INPUT -s <ATTACK_CIDR> -j DROP\n# Or with ipset for large lists:\nsudo ipset create blocklist hash:ip\nsudo ipset add blocklist <IP>\nsudo iptables -I INPUT -m set --match-set blocklist src -j DROP', windows: 'netsh advfirewall firewall add rule name="DDoS Block" dir=in action=block remoteip=<CIDR>', note: 'Use /16 or /24 CIDR blocks for volume attacks from specific ranges.' } },
      { id: 's4', label: { en: 'Enable CDN/DDoS protection',        ar: 'تفعيل حماية CDN'           }, desc: { en: 'Route traffic through Cloudflare, AWS Shield, or Akamai DDoS protection.',          ar: 'حوّل الحركة عبر Cloudflare أو AWS Shield أو Akamai للحماية من DDoS.' } },
      { id: 's5', label: { en: 'Contact ISP / upstream provider',   ar: 'التواصل مع مزود الخدمة'   }, desc: { en: 'For large volumetric attacks, request upstream filtering from your ISP.',           ar: 'للهجمات الحجمية الكبيرة، اطلب تصفية المنبع من مزود خدمة الإنترنت.' } },
      { id: 's6', label: { en: 'Post-attack analysis',              ar: 'التحليل بعد الهجوم'        }, desc: { en: 'Analyze attack patterns to improve defenses. Document attack timeline, peak traffic, and attack type.', ar: 'حلّل أنماط الهجوم لتحسين الدفاعات. وثّق الجدول الزمني وذروة الحركة والنوع.' } },
    ],
  },

  // ── 7. Credential Compromise ───────────────────────────────────────────────
  {
    id:       'credential-compromise',
    icon:     '🔑',
    type:     'identity',
    severity: 'critical',
    title:    { en: 'Compromised Credentials Response',  ar: 'الاستجابة لاختراق بيانات الاعتماد' },
    desc:     { en: 'Handle confirmed credential compromise — account takeover, password leak, or unauthorized access.', ar: 'التعامل مع اختراق بيانات الاعتماد المؤكد — استيلاء على الحساب، تسريب كلمات مرور، أو وصول غير مصرح.' },
    mitre:    ['T1110', 'T1078', 'T1555', 'T1040'],
    steps: [
      { id: 's1', label: { en: 'Disable compromised account',       ar: 'تعطيل الحساب المخترق'      }, desc: { en: 'Immediately disable the affected account to prevent further unauthorized access.',  ar: 'عطّل الحساب المتأثر فوراً لمنع أي وصول غير مصرح إضافي.' },
        cmd: { linux: 'sudo usermod -L <username>\nsudo usermod -e 1 <username>  # Expire account', windows: 'Disable-ADAccount -Identity <username>\nSet-ADAccountExpiration -Identity <username> -DateTime (Get-Date)', note: 'Document the time of disable for audit purposes.' } },
      { id: 's2', label: { en: 'Review recent account activity',    ar: 'مراجعة نشاط الحساب الأخير'}, desc: { en: 'Review login history, API calls, data access, and config changes made by the account.', ar: 'راجع سجل تسجيل الدخول وطلبات API والوصول للبيانات والتغييرات المُجراة بالحساب.' } },
      { id: 's3', label: { en: 'Revoke all active sessions/tokens', ar: 'إلغاء جميع الجلسات'        }, desc: { en: 'Invalidate all active sessions, OAuth tokens, and API keys associated with the account.', ar: 'ألغِ جميع الجلسات النشطة ورموز OAuth ومفاتيح API المرتبطة بالحساب.' } },
      { id: 's4', label: { en: 'Check for privilege escalation',    ar: 'فحص رفع الصلاحيات'         }, desc: { en: 'Verify no new admin accounts were created or permissions elevated during the compromise window.', ar: 'تحقق من عدم إنشاء حسابات مشرف جديدة أو رفع صلاحيات خلال فترة الاختراق.' } },
      { id: 's5', label: { en: 'Force password reset + MFA',        ar: 'إعادة ضبط إجبارية + MFA'  }, desc: { en: 'Force a strong password reset and enable MFA on all accounts, prioritizing privileged ones.', ar: 'فرض إعادة ضبط كلمة مرور قوية وتفعيل MFA على جميع الحسابات، خاصة المميزة.' } },
      { id: 's6', label: { en: 'Identify the credential leak source', ar: 'تحديد مصدر تسريب البيانات'}, desc: { en: 'Determine if credentials were leaked via phishing, data breach, malware, or weak passwords.', ar: 'حدد ما إذا سُرِّبت البيانات عبر تصيد أو خرق بيانات أو برمجية خبيثة أو كلمة مرور ضعيفة.' } },
    ],
  },

  // ── 8. Unauthorized Access / Intrusion ────────────────────────────────────
  {
    id:       'intrusion-response',
    icon:     '🚪',
    type:     'network',
    severity: 'critical',
    title:    { en: 'Unauthorized Access / Intrusion',    ar: 'الوصول غير المصرح / الاختراق' },
    desc:     { en: 'Respond to confirmed unauthorized access or intrusion attempt on your systems.', ar: 'الاستجابة لوصول غير مصرح مؤكد أو محاولة اختراق لأنظمتك.' },
    mitre:    ['T1190', 'T1021', 'T1078', 'T1059'],
    steps: [
      { id: 's1', label: { en: 'Confirm intrusion and scope',       ar: 'تأكيد الاختراق ونطاقه'     }, desc: { en: 'Confirm the intrusion is real (not a false positive) and identify affected systems.',ar: 'تأكد أن الاختراق حقيقي (وليس إيجابي زائف) وحدد الأنظمة المتأثرة.' } },
      { id: 's2', label: { en: 'Preserve attacker artifacts',       ar: 'حفظ آثار المهاجم'           }, desc: { en: 'Before taking defensive action, capture logs, network traffic, and running processes.',ar: 'قبل اتخاذ إجراء دفاعي، التقط السجلات وحركة الشبكة والعمليات الجارية.' },
        cmd: { linux: 'sudo netstat -tulpn > /tmp/connections.txt\nsudo ps auxf > /tmp/processes.txt\nwho > /tmp/logged_in.txt\nlast > /tmp/login_history.txt', windows: 'netstat -b > connections.txt\nGet-Process > processes.txt\nquery user > logged_in.txt', note: 'Capture this evidence BEFORE blocking the attacker — it may be needed for prosecution.' } },
      { id: 's3', label: { en: 'Terminate attacker sessions',       ar: 'إنهاء جلسات المهاجم'       }, desc: { en: 'Identify and kill active attacker sessions.',                                     ar: 'حدد وأنهِ الجلسات النشطة للمهاجم.' },
        cmd: { linux: 'sudo pkill -KILL -u <attacker_user>\n# Or kill specific session:\npkill -9 -t <tty>', windows: 'query session\nreset session <ID>', note: 'Get session ID from who/query session output.' } },
      { id: 's4', label: { en: 'Close the entry point',             ar: 'إغلاق نقطة الدخول'         }, desc: { en: 'Patch the vulnerability or configuration weakness that allowed the intrusion.',   ar: 'رقّع الثغرة أو الضعف في الإعداد الذي سمح بالاختراق.' } },
      { id: 's5', label: { en: 'Full system audit',                 ar: 'مراجعة شاملة للنظام'        }, desc: { en: 'Audit all changes made during the intrusion window: new users, files, cron jobs, services, registry.', ar: 'راجع جميع التغييرات خلال فترة الاختراق: مستخدمون جدد، ملفات، جداول مهام، خدمات، سجل.' } },
      { id: 's6', label: { en: 'Threat hunt for persistence',       ar: 'البحث عن آليات الثبات'     }, desc: { en: 'Search for backdoors, web shells, scheduled tasks, and other persistence mechanisms.', ar: 'ابحث عن أبواب خلفية وweb shells والمهام المجدولة وآليات ثبات أخرى.' },
        cmd: { linux: '# Check cron jobs\ncrontab -l; ls -la /etc/cron*\n# Check new users\nawk -F: \'$3 >= 1000 {print}\' /etc/passwd\n# Check SUID binaries\nfind / -perm -4000 2>/dev/null', windows: '# Check scheduled tasks\nschtasks /query /fo LIST /v\n# Check startup items\nGet-CimInstance Win32_StartupCommand\n# Check new local users\nGet-LocalUser', note: 'Focus on changes made during the intrusion time window.' } },
    ],
  },
];

export const PLAYBOOK_TYPES = [
  { value: 'all',      en: 'All',      ar: 'الكل'       },
  { value: 'network',  en: 'Network',  ar: 'شبكة'       },
  { value: 'endpoint', en: 'Endpoint', ar: 'جهاز'        },
  { value: 'email',    en: 'Email',    ar: 'بريد'        },
  { value: 'data',     en: 'Data',     ar: 'بيانات'      },
  { value: 'identity', en: 'Identity', ar: 'هوية'        },
];

export const SEVERITY_META = {
  critical: { color: 'text-red-400',    bg: 'bg-red-500/10 border-red-500/20'       },
  high:     { color: 'text-orange-400', bg: 'bg-orange-500/10 border-orange-500/20' },
  medium:   { color: 'text-yellow-400', bg: 'bg-yellow-500/10 border-yellow-500/20' },
  low:      { color: 'text-green-400',  bg: 'bg-green-500/10 border-green-500/20'   },
};
