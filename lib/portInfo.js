/**
 * SEC Platform — Port Risk Database
 * Maps port numbers to risk level, deduction points, and recommendations.
 */

export const PORT_INFO = {
  21:    { name:"FTP",         risk:"critical", pts:-20, rec_en:"Close FTP (port 21) — use SFTP instead",                       rec_ar:"أغلق FTP (منفذ 21) — استخدم SFTP بدلاً منه" },
  22:    { name:"SSH",         risk:"medium",   pts:-5,  rec_en:"Restrict SSH to specific IP addresses only",                    rec_ar:"قيّد SSH بعناوين IP محددة فقط" },
  23:    { name:"Telnet",      risk:"critical", pts:-25, rec_en:"Close Telnet (port 23) immediately — fully unencrypted",        rec_ar:"أغلق Telnet (منفذ 23) فوراً — غير مشفر تماماً" },
  25:    { name:"SMTP",        risk:"high",     pts:-10, rec_en:"Secure SMTP with TLS/SSL encryption",                           rec_ar:"أمّن SMTP بتشفير TLS/SSL" },
  53:    { name:"DNS",         risk:"medium",   pts:-5,  rec_en:"Restrict DNS to authorized resolvers only",                     rec_ar:"قيّد DNS للمحللين المصرح بهم فقط" },
  80:    { name:"HTTP",        risk:"medium",   pts:-5,  rec_en:"Redirect all HTTP traffic to HTTPS",                            rec_ar:"حوّل كل مرور HTTP إلى HTTPS" },
  110:   { name:"POP3",        risk:"high",     pts:-10, rec_en:"Switch to encrypted POP3S (port 995)",                          rec_ar:"انتقل إلى POP3S المشفر (منفذ 995)" },
  135:   { name:"RPC",         risk:"critical", pts:-20, rec_en:"Close RPC (port 135) — wide attack surface",                    rec_ar:"أغلق RPC (منفذ 135) — سطح هجوم واسع" },
  139:   { name:"NetBIOS",     risk:"critical", pts:-20, rec_en:"Disable NetBIOS — legacy and exploitable",                      rec_ar:"عطّل NetBIOS — قديم وعرضة للاستغلال" },
  143:   { name:"IMAP",        risk:"high",     pts:-10, rec_en:"Switch to encrypted IMAPS (port 993)",                          rec_ar:"انتقل إلى IMAPS المشفر (منفذ 993)" },
  443:   { name:"HTTPS",       risk:"low",      pts:-2,  rec_en:"Ensure TLS certificate is current and valid",                   rec_ar:"تأكد من صلاحية شهادة TLS" },
  445:   { name:"SMB",         risk:"critical", pts:-25, rec_en:"Block SMB (port 445) externally — primary ransomware vector",   rec_ar:"احجب SMB (منفذ 445) خارجياً — ناقل رئيسي للـ ransomware" },
  1433:  { name:"MSSQL",       risk:"critical", pts:-20, rec_en:"Never expose SQL Server directly to the internet",              rec_ar:"لا تكشف SQL Server للإنترنت أبداً" },
  3306:  { name:"MySQL",       risk:"critical", pts:-20, rec_en:"Close MySQL (port 3306) — databases must not be public",        rec_ar:"أغلق MySQL (منفذ 3306) — قواعد البيانات لا تكون عامة" },
  3389:  { name:"RDP",         risk:"critical", pts:-25, rec_en:"Disable public RDP — use VPN instead",                         rec_ar:"عطّل RDP العام — استخدم VPN بدلاً منه" },
  5432:  { name:"PostgreSQL",  risk:"critical", pts:-20, rec_en:"Close PostgreSQL (port 5432) from public internet",             rec_ar:"أغلق PostgreSQL (منفذ 5432) من الإنترنت العام" },
  5900:  { name:"VNC",         risk:"critical", pts:-20, rec_en:"Disable public VNC — use encrypted remote-access tools",        rec_ar:"عطّل VNC العام — استخدم أدوات وصول عن بُعد مشفرة" },
  6379:  { name:"Redis",       risk:"critical", pts:-20, rec_en:"Close Redis (port 6379) — often has no authentication",        rec_ar:"أغلق Redis (منفذ 6379) — غالباً بدون مصادقة" },
  8080:  { name:"HTTP-Alt",    risk:"medium",   pts:-5,  rec_en:"Secure or close alternative HTTP port 8080",                    rec_ar:"أمّن أو أغلق منفذ HTTP البديل 8080" },
  8443:  { name:"HTTPS-Alt",   risk:"low",      pts:-2,  rec_en:"Verify TLS configuration on port 8443",                        rec_ar:"تحقق من إعداد TLS على المنفذ 8443" },
  27017: { name:"MongoDB",     risk:"critical", pts:-20, rec_en:"Close MongoDB (port 27017) — must not be internet-facing",      rec_ar:"أغلق MongoDB (منفذ 27017) — لا يجب مواجهته للإنترنت" },
  2082:  { name:"cPanel",      risk:"medium",   pts:-5,  rec_en:"Restrict cPanel access to admin IPs only",                     rec_ar:"قيّد وصول cPanel لعناوين IP الإدارة فقط" },
  2083:  { name:"cPanel SSL",  risk:"low",      pts:-2,  rec_en:"Ensure cPanel SSL is using modern TLS",                        rec_ar:"تأكد أن cPanel SSL يستخدم TLS الحديث" },
  2086:  { name:"WHM",         risk:"high",     pts:-10, rec_en:"Restrict WHM access to authorized IPs",                        rec_ar:"قيّد وصول WHM لعناوين IP المصرح بها" },
  2087:  { name:"WHM SSL",     risk:"medium",   pts:-5,  rec_en:"Restrict WHM SSL access to authorized IPs",                    rec_ar:"قيّد وصول WHM SSL لعناوين IP المصرح بها" },
  2095:  { name:"Webmail",     risk:"low",      pts:-2,  rec_en:"Enable 2FA for webmail access",                                rec_ar:"فعّل المصادقة الثنائية لخدمة البريد الإلكتروني" },
  8880:  { name:"HTTP-Proxy",  risk:"medium",   pts:-5,  rec_en:"Review and restrict HTTP proxy access",                        rec_ar:"راجع وقيّد وصول HTTP Proxy" },
  4500:  { name:"IPSec NAT",   risk:"medium",   pts:-3,  rec_en:"Ensure IPSec is properly configured",                         rec_ar:"تأكد من إعداد IPSec بشكل صحيح" },
  500:   { name:"IKE",         risk:"medium",   pts:-3,  rec_en:"Ensure IKE/IPSec is properly configured",                     rec_ar:"تأكد من إعداد IKE/IPSec بشكل صحيح" },
  9200:  { name:"Elasticsearch",risk:"critical",pts:-20, rec_en:"Close Elasticsearch — must never be publicly accessible",      rec_ar:"أغلق Elasticsearch — يجب أن لا يكون متاحاً علنياً" },
  6443:  { name:"K8s API",     risk:"high",     pts:-15, rec_en:"Restrict Kubernetes API server access",                       rec_ar:"قيّد الوصول لـ Kubernetes API server" },
  2375:  { name:"Docker",      risk:"critical", pts:-25, rec_en:"Never expose Docker API publicly — critical risk",             rec_ar:"لا تعرض Docker API علنياً — خطر بالغ" },
};

export function getPortInfo(port) {
  return PORT_INFO[port] || { name: "Unknown", risk: "medium", pts: -3, rec_en: `Review port ${port}`, rec_ar: `راجع المنفذ ${port}` };
}

export function riskOrder(risk) {
  return { critical: 0, high: 1, medium: 2, low: 3 }[risk] ?? 2;
}
