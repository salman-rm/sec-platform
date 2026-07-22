/**
 * MITRE ATT&CK Framework Mapping
 * Maps ports, IOC types, tags, verdicts, and CVE patterns to ATT&CK Tactics & Techniques
 * Reference: https://attack.mitre.org
 */

// ── Tactic color palette ──────────────────────────────────────────────────────

export const TACTIC_COLORS = {
  'Reconnaissance':       { color: 'text-blue-400',    bg: 'bg-blue-500/10 border-blue-500/20'       },
  'Resource Development': { color: 'text-indigo-400',  bg: 'bg-indigo-500/10 border-indigo-500/20'   },
  'Initial Access':       { color: 'text-red-400',     bg: 'bg-red-500/10 border-red-500/20'         },
  'Execution':            { color: 'text-orange-400',  bg: 'bg-orange-500/10 border-orange-500/20'   },
  'Persistence':          { color: 'text-yellow-400',  bg: 'bg-yellow-500/10 border-yellow-500/20'   },
  'Privilege Escalation': { color: 'text-amber-400',   bg: 'bg-amber-500/10 border-amber-500/20'     },
  'Defense Evasion':      { color: 'text-purple-400',  bg: 'bg-purple-500/10 border-purple-500/20'   },
  'Credential Access':    { color: 'text-pink-400',    bg: 'bg-pink-500/10 border-pink-500/20'       },
  'Discovery':            { color: 'text-cyan-400',    bg: 'bg-cyan-500/10 border-cyan-500/20'       },
  'Lateral Movement':     { color: 'text-teal-400',    bg: 'bg-teal-500/10 border-teal-500/20'       },
  'Collection':           { color: 'text-green-400',   bg: 'bg-green-500/10 border-green-500/20'     },
  'Command and Control':  { color: 'text-red-400',     bg: 'bg-red-500/10 border-red-500/20'         },
  'Exfiltration':         { color: 'text-orange-500',  bg: 'bg-orange-600/10 border-orange-600/20'   },
  'Impact':               { color: 'text-rose-400',    bg: 'bg-rose-500/10 border-rose-500/20'       },
};

// ── Port → ATT&CK Techniques ─────────────────────────────────────────────────

const PORT_MAP = {
  20:    [{ id: 'T1048',     tactic: 'Exfiltration',         name: 'Exfiltration Over Alternative Protocol (FTP-Data)', url: 'https://attack.mitre.org/techniques/T1048/' }],
  21:    [{ id: 'T1021.004', tactic: 'Lateral Movement',     name: 'Remote Services: FTP',                              url: 'https://attack.mitre.org/techniques/T1021/004/' }],
  22:    [{ id: 'T1021.004', tactic: 'Lateral Movement',     name: 'Remote Services: SSH',                              url: 'https://attack.mitre.org/techniques/T1021/004/' },
          { id: 'T1110',     tactic: 'Credential Access',    name: 'Brute Force (SSH)',                                  url: 'https://attack.mitre.org/techniques/T1110/' }],
  23:    [{ id: 'T1021.004', tactic: 'Lateral Movement',     name: 'Remote Services: Telnet (Cleartext)',               url: 'https://attack.mitre.org/techniques/T1021/004/' }],
  25:    [{ id: 'T1071.003', tactic: 'Command and Control',  name: 'Application Layer Protocol: Mail (SMTP)',           url: 'https://attack.mitre.org/techniques/T1071/003/' }],
  53:    [{ id: 'T1071.004', tactic: 'Command and Control',  name: 'Application Layer Protocol: DNS',                   url: 'https://attack.mitre.org/techniques/T1071/004/' },
          { id: 'T1568.002', tactic: 'Command and Control',  name: 'Dynamic Resolution: Domain Generation Algorithms',  url: 'https://attack.mitre.org/techniques/T1568/002/' }],
  80:    [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing Application (HTTP)',          url: 'https://attack.mitre.org/techniques/T1190/' }],
  110:   [{ id: 'T1071.003', tactic: 'Command and Control',  name: 'Application Layer Protocol: Mail (POP3)',           url: 'https://attack.mitre.org/techniques/T1071/003/' }],
  111:   [{ id: 'T1210',     tactic: 'Lateral Movement',     name: 'Exploitation of Remote Services (RPC/NFS)',         url: 'https://attack.mitre.org/techniques/T1210/' }],
  135:   [{ id: 'T1021.003', tactic: 'Lateral Movement',     name: 'Remote Services: Distributed COM (DCOM)',           url: 'https://attack.mitre.org/techniques/T1021/003/' }],
  137:   [{ id: 'T1135',     tactic: 'Discovery',            name: 'Network Share Discovery (NetBIOS)',                  url: 'https://attack.mitre.org/techniques/T1135/' }],
  139:   [{ id: 'T1021.002', tactic: 'Lateral Movement',     name: 'Remote Services: SMB/Windows Admin Shares',        url: 'https://attack.mitre.org/techniques/T1021/002/' }],
  143:   [{ id: 'T1071.003', tactic: 'Command and Control',  name: 'Application Layer Protocol: Mail (IMAP)',           url: 'https://attack.mitre.org/techniques/T1071/003/' }],
  161:   [{ id: 'T1040',     tactic: 'Credential Access',    name: 'Network Sniffing (SNMP Community Strings)',         url: 'https://attack.mitre.org/techniques/T1040/' }],
  389:   [{ id: 'T1018',     tactic: 'Discovery',            name: 'Remote System Discovery (LDAP)',                    url: 'https://attack.mitre.org/techniques/T1018/' }],
  443:   [{ id: 'T1071.001', tactic: 'Command and Control',  name: 'Application Layer Protocol: Web (HTTPS)',           url: 'https://attack.mitre.org/techniques/T1071/001/' },
          { id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing Application (HTTPS)',         url: 'https://attack.mitre.org/techniques/T1190/' }],
  445:   [{ id: 'T1021.002', tactic: 'Lateral Movement',     name: 'Remote Services: SMB/Windows Admin Shares',        url: 'https://attack.mitre.org/techniques/T1021/002/' },
          { id: 'T1210',     tactic: 'Lateral Movement',     name: 'Exploitation of Remote Services (EternalBlue)',     url: 'https://attack.mitre.org/techniques/T1210/' }],
  512:   [{ id: 'T1021',     tactic: 'Lateral Movement',     name: 'Remote Services (rexec)',                           url: 'https://attack.mitre.org/techniques/T1021/' }],
  514:   [{ id: 'T1021',     tactic: 'Lateral Movement',     name: 'Remote Services (rsh - Cleartext)',                 url: 'https://attack.mitre.org/techniques/T1021/' }],
  636:   [{ id: 'T1018',     tactic: 'Discovery',            name: 'Remote System Discovery (LDAPS)',                   url: 'https://attack.mitre.org/techniques/T1018/' }],
  1433:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (MSSQL)',                 url: 'https://attack.mitre.org/techniques/T1190/' }],
  1521:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (Oracle DB)',             url: 'https://attack.mitre.org/techniques/T1190/' }],
  2049:  [{ id: 'T1135',     tactic: 'Discovery',            name: 'Network Share Discovery (NFS)',                     url: 'https://attack.mitre.org/techniques/T1135/' }],
  2375:  [{ id: 'T1610',     tactic: 'Defense Evasion',      name: 'Deploy Container (Docker API - Unauthenticated)',   url: 'https://attack.mitre.org/techniques/T1610/' }],
  3306:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (MySQL)',                 url: 'https://attack.mitre.org/techniques/T1190/' }],
  3389:  [{ id: 'T1021.001', tactic: 'Lateral Movement',     name: 'Remote Desktop Protocol (RDP)',                     url: 'https://attack.mitre.org/techniques/T1021/001/' },
          { id: 'T1110.001', tactic: 'Credential Access',    name: 'Brute Force: Password Guessing (RDP)',              url: 'https://attack.mitre.org/techniques/T1110/001/' }],
  4444:  [{ id: 'T1571',     tactic: 'Command and Control',  name: 'Non-Standard Port (Common Backdoor/Meterpreter)',   url: 'https://attack.mitre.org/techniques/T1571/' }],
  5432:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (PostgreSQL)',            url: 'https://attack.mitre.org/techniques/T1190/' }],
  5900:  [{ id: 'T1021.005', tactic: 'Lateral Movement',     name: 'Remote Services: VNC',                              url: 'https://attack.mitre.org/techniques/T1021/005/' }],
  5985:  [{ id: 'T1021.006', tactic: 'Lateral Movement',     name: 'Remote Services: Windows Remote Management (WinRM)',url: 'https://attack.mitre.org/techniques/T1021/006/' }],
  6379:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (Redis - Unauthenticated)',url: 'https://attack.mitre.org/techniques/T1190/' }],
  8080:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing Application (HTTP Alt)',      url: 'https://attack.mitre.org/techniques/T1190/' }],
  8443:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing Application (HTTPS Alt)',     url: 'https://attack.mitre.org/techniques/T1190/' }],
  8888:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (Jupyter Notebook)',      url: 'https://attack.mitre.org/techniques/T1190/' }],
  9200:  [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (Elasticsearch)',         url: 'https://attack.mitre.org/techniques/T1190/' }],
  27017: [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (MongoDB - Unauthenticated)', url: 'https://attack.mitre.org/techniques/T1190/' }],
  50000: [{ id: 'T1190',     tactic: 'Initial Access',       name: 'Exploit Public-Facing App (SAP)',                   url: 'https://attack.mitre.org/techniques/T1190/' }],
};

// ── IOC Type → ATT&CK Techniques ─────────────────────────────────────────────

const IOC_TYPE_MAP = {
  ip: [
    { id: 'T1071',     tactic: 'Command and Control',  name: 'Application Layer Protocol (C2 via IP)',       url: 'https://attack.mitre.org/techniques/T1071/' },
    { id: 'T1090',     tactic: 'Command and Control',  name: 'Proxy (IP Proxy/Anonymizer)',                  url: 'https://attack.mitre.org/techniques/T1090/' },
    { id: 'T1583.004', tactic: 'Resource Development', name: 'Acquire Infrastructure: Server',               url: 'https://attack.mitre.org/techniques/T1583/004/' },
  ],
  domain: [
    { id: 'T1568',     tactic: 'Command and Control',  name: 'Dynamic Resolution (Malicious Domain)',        url: 'https://attack.mitre.org/techniques/T1568/' },
    { id: 'T1566.002', tactic: 'Initial Access',       name: 'Phishing: Spearphishing Link',                 url: 'https://attack.mitre.org/techniques/T1566/002/' },
    { id: 'T1583.001', tactic: 'Resource Development', name: 'Acquire Infrastructure: Domains',              url: 'https://attack.mitre.org/techniques/T1583/001/' },
  ],
  sha256: [
    { id: 'T1204.002', tactic: 'Execution',            name: 'User Execution: Malicious File',               url: 'https://attack.mitre.org/techniques/T1204/002/' },
    { id: 'T1027',     tactic: 'Defense Evasion',      name: 'Obfuscated Files or Information',              url: 'https://attack.mitre.org/techniques/T1027/' },
    { id: 'T1588.001', tactic: 'Resource Development', name: 'Obtain Capabilities: Malware',                 url: 'https://attack.mitre.org/techniques/T1588/001/' },
  ],
  sha1: [
    { id: 'T1204.002', tactic: 'Execution',            name: 'User Execution: Malicious File',               url: 'https://attack.mitre.org/techniques/T1204/002/' },
    { id: 'T1027',     tactic: 'Defense Evasion',      name: 'Obfuscated Files or Information',              url: 'https://attack.mitre.org/techniques/T1027/' },
  ],
  md5: [
    { id: 'T1204.002', tactic: 'Execution',            name: 'User Execution: Malicious File',               url: 'https://attack.mitre.org/techniques/T1204/002/' },
    { id: 'T1036',     tactic: 'Defense Evasion',      name: 'Masquerading (File Spoofing)',                  url: 'https://attack.mitre.org/techniques/T1036/' },
  ],
};

// ── Tag/Keyword → ATT&CK Techniques ──────────────────────────────────────────

const TAG_MAP = {
  ransomware:    [{ id: 'T1486',     tactic: 'Impact',               name: 'Data Encrypted for Impact',                   url: 'https://attack.mitre.org/techniques/T1486/' },
                  { id: 'T1490',     tactic: 'Impact',               name: 'Inhibit System Recovery',                     url: 'https://attack.mitre.org/techniques/T1490/' }],
  botnet:        [{ id: 'T1583.005', tactic: 'Resource Development', name: 'Acquire Infrastructure: Botnet',              url: 'https://attack.mitre.org/techniques/T1583/005/' },
                  { id: 'T1499',     tactic: 'Impact',               name: 'Endpoint Denial of Service',                  url: 'https://attack.mitre.org/techniques/T1499/' }],
  miner:         [{ id: 'T1496',     tactic: 'Impact',               name: 'Resource Hijacking (Cryptominer)',             url: 'https://attack.mitre.org/techniques/T1496/' }],
  cryptominer:   [{ id: 'T1496',     tactic: 'Impact',               name: 'Resource Hijacking (Cryptominer)',             url: 'https://attack.mitre.org/techniques/T1496/' }],
  phishing:      [{ id: 'T1566',     tactic: 'Initial Access',       name: 'Phishing',                                    url: 'https://attack.mitre.org/techniques/T1566/' },
                  { id: 'T1598',     tactic: 'Reconnaissance',       name: 'Phishing for Information',                    url: 'https://attack.mitre.org/techniques/T1598/' }],
  scanner:       [{ id: 'T1595',     tactic: 'Reconnaissance',       name: 'Active Scanning',                              url: 'https://attack.mitre.org/techniques/T1595/' }],
  scan:          [{ id: 'T1595',     tactic: 'Reconnaissance',       name: 'Active Scanning',                              url: 'https://attack.mitre.org/techniques/T1595/' }],
  bruteforce:    [{ id: 'T1110',     tactic: 'Credential Access',    name: 'Brute Force',                                  url: 'https://attack.mitre.org/techniques/T1110/' }],
  'brute-force': [{ id: 'T1110',     tactic: 'Credential Access',    name: 'Brute Force',                                  url: 'https://attack.mitre.org/techniques/T1110/' }],
  c2:            [{ id: 'T1071',     tactic: 'Command and Control',  name: 'Application Layer Protocol',                   url: 'https://attack.mitre.org/techniques/T1071/' }],
  'command and control': [{ id: 'T1071', tactic: 'Command and Control', name: 'Application Layer Protocol',               url: 'https://attack.mitre.org/techniques/T1071/' }],
  trojan:        [{ id: 'T1204.002', tactic: 'Execution',            name: 'User Execution: Malicious File',               url: 'https://attack.mitre.org/techniques/T1204/002/' },
                  { id: 'T1055',     tactic: 'Defense Evasion',      name: 'Process Injection',                            url: 'https://attack.mitre.org/techniques/T1055/' }],
  spyware:       [{ id: 'T1056',     tactic: 'Collection',           name: 'Input Capture (Keylogger/Spyware)',            url: 'https://attack.mitre.org/techniques/T1056/' },
                  { id: 'T1113',     tactic: 'Collection',           name: 'Screen Capture',                               url: 'https://attack.mitre.org/techniques/T1113/' }],
  tor:           [{ id: 'T1090.003', tactic: 'Command and Control',  name: 'Proxy: Multi-hop Proxy (Tor)',                 url: 'https://attack.mitre.org/techniques/T1090/003/' }],
  proxy:         [{ id: 'T1090',     tactic: 'Command and Control',  name: 'Proxy',                                        url: 'https://attack.mitre.org/techniques/T1090/' }],
  ddos:          [{ id: 'T1498',     tactic: 'Impact',               name: 'Network Denial of Service (DDoS)',             url: 'https://attack.mitre.org/techniques/T1498/' }],
  exfiltration:  [{ id: 'T1041',     tactic: 'Exfiltration',         name: 'Exfiltration Over C2 Channel',                 url: 'https://attack.mitre.org/techniques/T1041/' }],
  exploit:       [{ id: 'T1203',     tactic: 'Execution',            name: 'Exploitation for Client Execution',            url: 'https://attack.mitre.org/techniques/T1203/' }],
  backdoor:      [{ id: 'T1505',     tactic: 'Persistence',          name: 'Server Software Component (Backdoor)',         url: 'https://attack.mitre.org/techniques/T1505/' }],
  webshell:      [{ id: 'T1505.003', tactic: 'Persistence',          name: 'Server Software Component: Web Shell',         url: 'https://attack.mitre.org/techniques/T1505/003/' }],
  stealer:       [{ id: 'T1555',     tactic: 'Credential Access',    name: 'Credentials from Password Stores',             url: 'https://attack.mitre.org/techniques/T1555/' }],
  keylogger:     [{ id: 'T1056.001', tactic: 'Collection',           name: 'Input Capture: Keylogging',                    url: 'https://attack.mitre.org/techniques/T1056/001/' }],
  rat:           [{ id: 'T1219',     tactic: 'Command and Control',  name: 'Remote Access Software (RAT)',                 url: 'https://attack.mitre.org/techniques/T1219/' }],
  worm:          [{ id: 'T1080',     tactic: 'Lateral Movement',     name: 'Taint Shared Content (Worm)',                  url: 'https://attack.mitre.org/techniques/T1080/' }],
  rootkit:       [{ id: 'T1014',     tactic: 'Defense Evasion',      name: 'Rootkit',                                      url: 'https://attack.mitre.org/techniques/T1014/' }],
  adware:        [{ id: 'T1204',     tactic: 'Execution',            name: 'User Execution',                               url: 'https://attack.mitre.org/techniques/T1204/' }],
};

// ── Verdict → additional techniques ──────────────────────────────────────────

const VERDICT_MAP = {
  malicious: [
    { id: 'T1584',     tactic: 'Resource Development', name: 'Compromise Infrastructure',                    url: 'https://attack.mitre.org/techniques/T1584/' },
  ],
  suspicious: [
    { id: 'T1595.001', tactic: 'Reconnaissance',       name: 'Active Scanning: Scanning IP Blocks',          url: 'https://attack.mitre.org/techniques/T1595/001/' },
  ],
};

// ── MITRE Tactics description ─────────────────────────────────────────────────

export const TACTIC_DESC = {
  'Reconnaissance':       { en: 'Attacker gathers info before attacking', ar: 'جمع المعلومات قبل الهجوم'         },
  'Resource Development': { en: 'Attacker acquires tools/infrastructure', ar: 'تجهيز الأدوات والبنية التحتية'    },
  'Initial Access':       { en: 'Attacker enters your network',           ar: 'دخول الشبكة لأول مرة'             },
  'Execution':            { en: 'Attacker runs malicious code',           ar: 'تنفيذ الكود الخبيث'               },
  'Persistence':          { en: 'Attacker stays after reboots',           ar: 'البقاء في النظام بعد إعادة التشغيل'},
  'Privilege Escalation': { en: 'Attacker gains higher permissions',      ar: 'رفع مستوى الصلاحيات'              },
  'Defense Evasion':      { en: 'Attacker avoids detection',              ar: 'تجنب الاكتشاف'                    },
  'Credential Access':    { en: 'Attacker steals passwords',              ar: 'سرقة كلمات المرور'                },
  'Discovery':            { en: 'Attacker maps your environment',         ar: 'استكشاف بيئة الضحية'              },
  'Lateral Movement':     { en: 'Attacker moves to other systems',        ar: 'التحرك إلى أنظمة أخرى'            },
  'Collection':           { en: 'Attacker gathers sensitive data',        ar: 'جمع البيانات الحساسة'             },
  'Command and Control':  { en: 'Attacker communicates with malware',     ar: 'التواصل مع البرمجية الخبيثة'       },
  'Exfiltration':         { en: 'Attacker steals data out',               ar: 'تسريب البيانات إلى الخارج'         },
  'Impact':               { en: 'Attacker damages or disrupts systems',   ar: 'تدمير أو تعطيل الأنظمة'           },
};

// ── Main mapping function ─────────────────────────────────────────────────────

/**
 * Get MITRE ATT&CK mappings from IOC result data
 * @param {{ type, verdict, tags, ports, shodan }} data
 * @returns {{ techniques: Array, tactics: string[], byTactic: object }}
 */
export function getMitreMappings(data) {
  const seen = new Set();
  const techniques = [];

  function add(items) {
    (items || []).forEach(t => {
      if (!seen.has(t.id)) {
        seen.add(t.id);
        techniques.push({ ...t });
      }
    });
  }

  // IOC type mapping
  if (data.type && IOC_TYPE_MAP[data.type]) {
    add(IOC_TYPE_MAP[data.type]);
  }

  // Verdict mapping
  if (data.verdict && VERDICT_MAP[data.verdict]) {
    add(VERDICT_MAP[data.verdict]);
  }

  // Tag mapping (normalize to lowercase)
  const tags = (data.tags || []).map(t => t.toLowerCase().trim());
  Object.entries(TAG_MAP).forEach(([keyword, mappings]) => {
    if (tags.some(t => t.includes(keyword))) {
      add(mappings);
    }
  });

  // Port mapping (from Shodan or direct)
  const ports = data.shodan?.ports || data.ports || [];
  ports.forEach(p => {
    const portNum = typeof p === 'object' ? p.port : Number(p);
    if (PORT_MAP[portNum]) add(PORT_MAP[portNum]);
  });

  // Group by tactic
  const byTactic = {};
  techniques.forEach(t => {
    if (!byTactic[t.tactic]) byTactic[t.tactic] = [];
    byTactic[t.tactic].push(t);
  });

  const tactics = [...new Set(techniques.map(t => t.tactic))];

  return { techniques, tactics, byTactic };
}

/**
 * Get MITRE mappings from port list only (for scan results page)
 */
export function getMitreFromPorts(ports) {
  const seen = new Set();
  const techniques = [];
  const portList = Array.isArray(ports) ? ports : [];
  portList.forEach(p => {
    const portNum = typeof p === 'object' ? p.port : Number(p);
    if (PORT_MAP[portNum]) {
      PORT_MAP[portNum].forEach(t => {
        if (!seen.has(t.id)) { seen.add(t.id); techniques.push({ ...t }); }
      });
    }
  });
  const byTactic = {};
  techniques.forEach(t => {
    if (!byTactic[t.tactic]) byTactic[t.tactic] = [];
    byTactic[t.tactic].push(t);
  });
  return { techniques, tactics: [...new Set(techniques.map(t => t.tactic))], byTactic };
}
