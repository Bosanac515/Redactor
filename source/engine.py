"""Detection, tokenizing, leak check and restore. Everything runs on this machine."""
import base64
import binascii
import bisect
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import threading
import unicodedata
from functools import lru_cache
from itertools import accumulate
from pathlib import Path
from urllib.parse import unquote

import phonenumbers

import host
import names

MAX_CHARS = 400_000
PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                                  "100.64.0.0/10", "fc00::/7", "fe80::/10")]
SUFFIXES = frozenset((Path(__file__).parent / "models" / "suffixes.txt").read_text(encoding="utf-8").split())  # publicsuffix.org
# Dictionary words with no proper names in it, so names and usernames stand out.
WORDS = frozenset((Path(__file__).parent / "words.txt").read_text(encoding="utf-8").split())

# Public vocabulary that is not client data. Name guesses made only of these words are dropped.
SAFE_WORDS = set("""
boto3 botocore numpy pandas flask django urllib3 pyyaml psycopg2 pymysql sqlalchemy src_ip dst_ip srcip dstip src_port dst_port eventcode x-ray x-rays no access terminal services enabled disabled
wi-fi syslocation syscontact sysname sysdescr sysobjectid enterprises.9 allen-bradley rockwell siemens schneider honeywell
soa axfr ixfr dig ppp mikrotik routeros wpscan wp-content wp-includes wp-admin ether1 ether2 ether3 ether4 ether5 ansible webservers
i'm i'll i've i'd it's that's he's she's we're they're you're we it this our they he she you if but please there here
modbus modbus-discover bacnet snmp ethernet/ip dnp3 profinet opc plc scada rtu hmi logix paramiko sshclient paramiko.sshclient traceback esc1 esc4 esc8 vcard bday
cef leef zeek suricata suser duser shost dhost cpassword hotfix telegram requests netsh wlan sentry sentry_dsn dsn mysqldump influx deviceconfig mgt-config rulebase
pre-shared-key ip-netmask phash circulation preferences pllc llp plc gmbh sso maintainer apiversion kubernetes ingress namespace configmap
april iban workstation svc sqlcmd pscredential webclient auth originating x-auth x-originating-ip return-path phase1 phase2 gw pw pwd hash config
wpa2 wpa3 wep northcentralus southcentralus eastus westus centralus northeurope westeurope cyrillic latin greek ascii unicode ssh2 hxxp hxxps billing hewlett packard dell lenovo juniper
srv accountkey sharedaccesskey defaultendpointsprotocol endpointsuffix accountname
gobuster ffuf feroxbuster dirb dirbuster wfuzz seclists rockyou rockyou.txt esmtp esmtps todo xp fortigate fortios psksecret passwd ipsec wan1 wan2 lan1
mac address nmaprun args addr addrtype ipv4 ipv6 portid extrainfo hostnames hostname hostscript osmatch osclass runstats scaninfo
uplink isakmp ospf bgp eigrp vlan vty gigabitethernet fastethernet tengigabitethernet loopback crypto webhook tty pts arpa uid gps
mifare sshd ntlmv2-ssp ntlmssp cmdkey ipconfig mrn dob nvr organizationname commonname stateorprovincename countryname localityname
target_name netbios_computer_name netbios_domain_name dns_tree_name dns_domain_name dns_computer_name hi hello hey dear thanks
nmap nessus burp suite metasploit mimikatz bloodhound sharphound responder impacket hashcat ripper kali linux windows
ubuntu debian centos redhat server active directory kerberos kerberoasting asreproasting ntlm ldap ldaps smb rdp ssh ftp
http https dns dhcp snmp smtp winrm wmi powershell cmd bash python java apache tomcat nginx iis openssl openssh mysql mssql
postgresql oracle redis mongodb vmware esxi vcenter citrix fortinet fortigate cisco palo alto sonicwall exchange outlook
office azure entra aws gcp google microsoft adobe owasp mitre att&ck nist cisa cve cwe cvss pci dss hipaa soc iso tls ssl
vpn mfa xss csrf ssrf sqli rce lfi rfi idor api jwt oauth saml wifi wpa wireshark tcpdump gobuster dirbuster ffuf nikto
sqlmap nuclei hydra crackmapexec netexec nxc certipy rubeus cobalt strike sliver empire covenant evil winpcap seclists
zap postman shodan censys qualys rapid7 tenable crowdstrike defender splunk sentinel github gitlab jenkins docker
kubernetes wordpress drupal joomla log4j log4shell eternalblue zerologon printnightmare petitpotam
smbclient sshpass secretsdump psexec wmiexec smbexec atexec winrm evil-winrm kerberoastable asreproastable getuserspns
getnpusers enum4linux ldapsearch rpcclient xfreerdp rdesktop msfvenom meterpreter psql postgres mssqlsvc microsoft-ds
samaccountname userprincipalname useraccountcontrol memberof dnshostname objectclass pwn3d ipconfig ifconfig netstat
whoami systeminfo nslookup dcsync ntds ntlmrelayx mitm6 kerbrute trufflehog gitleaks feroxbuster amass subfinder httpx
llmnr nbt-ns hsts sql tls krbtgt laps certipy nuclei log4shell content-security-policy x-frame-options x-content-type-options
3des rc4 aes des md5 sha1 sha256 ntlmv1 ntlmv2 netbios wpad ipv4 ipv6 tlsv1.0 nbtns gpo sso siem edr waf cors samesite httponly
deploy disable enable rotate configure implement remove ensure review content state apikey value key name add type data vishing phishing smishing creds
owa multi factor psexec64 x86_64 x64 x86 amd64 arm64 win32 win64 base32 md5sum sha256sum oauth2 log4j2 ipv6 utf8 iso8601 cp1252 rc4-hmac aes256 aes128
get-aduser rpcclient snmpwalk snmpget kubectl kubernetes whoami beacon mimikatz sekurlsa logonpasswords displayname homedirectory
officephone sysname arp nbtscan smbmap crackmap doesn wouldn isn aren didn couldn shouldn hasn haven weren wasn e-mail e-mails setup backend frontend middleware keylogger
captcha usb tpm hsm oidc idp openid ietf asvs geolocation blocklists nonces datatracker downloader multifactor login logins logon
lockout auth authn authz whois traceroute ping curl wget netcat ncat socat chisel ligolo proxychains tmux vim nano sudo suid sgid
crontab systemd journalctl shadow passwd chmod chown grep awk sed stdin stdout stderr webshell webshells keytab ticketer silver golden
changelog screenshot screenshots walkthrough readme toc appendices dropdown popup checkbox signup signin sql-server ide cicd devops
jpa jdbc orm hql jpql dbms dba pdo php perl ruby rust golang java javascript typescript nodejs kotlin swift param params desc asc
ethernet tcp udp icmp igmp arp ip nat vlan wan lan dmz ids ips utm rpc msrpc dcom com nmb epm rrp drs samr lsa lsad lsat lsass
sam srvsvc wkst scmr tsch mgmt nrpc dns dnssec dkim spf dmarc smtps imap pop3 sip rtp ntp rsync nfs cifs tftp telnet vnc webdav
soap rest graphql grpc xml json yaml csv html css dom spa cdn cms crm erp saas paas iaas vm vms os api apis sdk cli gui url urls
uri http2 regex unicode ascii utf-8 base64 hex uuid ascii crlf nonce hmac pbkdf2 bcrypt scrypt argon2 ecdsa ecdhe rsa dhe gcm cbc
ecb hkdf pki csr ocsp crl acme totp hotp fido fido2 webauthn passkey passkeys yubikey okta duo ldap3 radius tacacs kdc tgt tgs spn
spns upn sid sids rid acl acls ace uac wdac applocker amsi etw sysmon eventlog autorun regedit registry dll exe msi vbscript wmic
rundll32 mshta certutil bitsadmin schtasks taskmgr runas psexec osint opsec apt ttp ttps ioc iocs poc pocs dos ddos mitm bec xxe
ssti toctou uaf aslr dep rop cfg toolset toolsets hardcoded plaintext ciphertext hostname hostnames username usernames wordlist
wordlists subdomain subdomains substring namespace runtime timestamp timestamps config configs repo repos localhost whitespace
whitelist blacklist allowlist denylist blocklist failover passwordless allowlisting whitelisting misconfigured misconfigurations
misconfiguration unpatched untrusted unauthenticated parameterized parameterize parameterizing parameterization sanitization
serialization deserialization exfiltration exfiltrate enumeration recon pentest pentester pentesters pentesting pentests llmnr
hibernate spring django flask laravel rails react angular vue jquery bootstrap express symfony struts jboss weblogic websphere
glassfish jetty coldfusion sharepoint onedrive teams slack jira confluence bitbucket ansible terraform puppet chef vagrant helm
nodeport prometheus grafana kibana elasticsearch logstash rabbitmq kafka memcached mariadb sqlite cassandra dynamodb ec2 s3 iam rds
android ios macos iphone ipad chrome firefox safari edge opera chromium webkit bluetooth zigbee nfc rfid ntdll kernel32 python3
openvas masscan rustscan enum4linux-ng dnsrecon sublist3r theharvester maltego recon-ng wpscan joomscan aircrack-ng bettercap
powerview powerup powerupsql seatbelt winpeas linpeas lsassy crackstation rockyou kerberoast asreproast eyewitness aquatone
excel powerpoint wordpad notepad acrobat linkedin facebook twitter instagram youtube wikipedia google's microsoft's
gdpr sox glba ferpa cmmc fedramp nydfs hitrust cobit ptes osstmm issaf sans oscp osce oscp+ pnpt crto ceh cissp cism cisa gpen
gwapt cpts ejpt sla nda sow roe msp mssp ciso cio cto ceo cfo coo vp hr lt pm am est cst mst pst utc gmt usa us uk eu nbt
executive summary finding findings risk rating severity critical high medium low informational description impact
recommendation recommendations remediation evidence affected host hosts scope appendix methodology overview reference
references proof concept steps reproduce tester testing penetration test assessment report client engagement internal
external network web application vulnerability vulnerabilities password passwords hash hashes user users admin
administrator domain controller service account accounts authentication credential credentials access privilege
escalation lateral movement signing disabled enabled null session anonymous guest root system local ip mac url id
dc cn ou remote code execution cross site scripting request forgery injection broken control authentication
security sensitive data exposure misconfiguration outdated components default weak cleartext information disclosure
privilege man middle denial service file upload directory traversal brute force spraying pass the relay poisoning
director manager engineer analyst officer consultant prepared by author assessor reviewer contact phone email portal
public private command note notes see used recovered reused bucket share drive table figure section date version
january february march july september october november december
monday tuesday wednesday thursday friday saturday sunday it
s ssid psk sa ein serial badge ext employee mr mrs ms dr
ssn pin otp port ports protocol version update patch configuration policy group the a an of on in and or to for with
x-forwarded-for x-forwarded-host x-forwarded-proto x-real-ip x-api-key x-csrf-token x-request-id x-powered-by x-requested-with
x-amz-security-token proxy-authorization www-authenticate set-cookie user-agent content-type content-length content-encoding
accept-encoding accept-language cache-control strict-transport-security access-control-allow-origin secretsdump.py rid lmhash
nthash corp intranet lan localdomain env htaccess htpasswd bashrc npmrc gitignore confidential proprietary restricted privileged
""".split())

# Public reference sites: any subdomain is fine. Never add a host where customers get their own subdomain.
PUBLIC_SITES = {"owasp.org", "nist.gov", "mitre.org", "cisa.gov", "cve.org", "microsoft.com", "python.org", "oracle.com", "php.net",
                "mysql.com", "postgresql.org", "apache.org", "w3.org", "ietf.org", "rfc-editor.org", "mozilla.org",
                "wikipedia.org", "stackoverflow.com", "portswigger.net", "kali.org", "tenable.com", "rapid7.com", "nmap.org",
                "exploit-db.com", "sans.org", "cisecurity.org", "pentest-standard.org", "debian.org", "ubuntu.com",
                "redhat.com", "openssl.org", "cloudflare.com", "pcisecuritystandards.org", "hackerone.com", "adsecurity.org",
                "crackstation.net", "first.org", "cert.org"}
# Dictionary words that are also first names, for spotting names like "Will Banks" or "Rose Hill".
WORD_NAMES = set("""will mark may grace rose hunter victor bill rob frank jack jean dean grant chase art drew gene pat sue dawn
faith hope joy ivy lily daisy violet olive ruby amber crystal iris holly hazel summer autumn april june august dale glen cliff clay
heath miles wade ward ray rich nick max guy earl duke christian carol robin jay lance chip chuck don josh ken kit lee lane mason
cooper carter tucker tanner parker taylor tyler porter spencer sandy penny patty polly tony ted tom tim van basil blake brandy candy
charity cherry clement colt constance dolly ernest florence ginger harmony heather herb jade jasmine jasper jewel laurel mercy myrtle
pearl pierce raven reed rod ruth rusty sage sterling teddy trinity troy bob dick jimmy john johnny harry henry louis martin philip
peter paul adam abel eve noel norm randy scotty sherry shelly stew terry toby warren wally woody archer baker marshal chance""".split())
# Host labels that say nothing on their own; hidden next to a client domain but not everywhere else.
GENERIC_HOSTS = {"www", "img", "cdn", "dev", "api", "docs", "app", "vpn", "owa", "ftp", "dns", "ns1", "ns2", "mx", "smtp"}

ALL_WORDS = WORDS | SAFE_WORDS
SAFE_DOMAINS = {
    "nist.gov", "nvd.nist.gov", "mitre.org", "attack.mitre.org", "cwe.mitre.org", "cve.mitre.org", "cve.org",
    "owasp.org", "cheatsheetseries.owasp.org", "microsoft.com", "learn.microsoft.com", "docs.microsoft.com",
    "api.telegram.org", "api.github.com", "api.openai.com", "api.anthropic.com", "api.stripe.com", "api.twilio.com", "pypi.org", "registry.npmjs.org", "hub.docker.com",
    "requests.post", "cisa.gov", "portswigger.net", "nmap.org", "exploit-db.com", "apache.org", "kb.cert.org", "first.org", "github.com",
}
FILE_EXTS = set("exe dll sys bat ps1 sh py pl rb js ts php asp aspx jsp html htm css json xml yml yaml txt log md csv pdf doc "
                "docx xls xlsx zip gz tar bak conf cfg ini so jar war msi png jpg gif db sql pem key crt cer pfx kdbx dmp "
                "dit hive nse vbs hta lnk iso bin dat".split())
INTERNAL_SUFFIXES = {"example", "test", "invalid", "local", "internal", "corp", "lan", "intranet", "ad", "home", "localdomain", "intra", "priv"}
GENERIC_DN = {"lan", "internal", "intranet", "ad", "users", "computers", "builtin", "domain users", "domain admins", "domain computers", "administrators",
              "configuration", "schema", "system", "services", "sites", "com", "net", "org", "local", "corp"}
NOT_A_DOMAIN_PREFIX = {"windows", "program", "programdata", "users", "system32", "syswow64", "hklm", "hkcu", "software",
                       "system", "currentcontrolset", "microsoft", "temp", "appdata", "documents", "desktop", "inetpub",
                       "wwwroot", "files", "drivers", "etc", "pipe", "device", "domain", "n", "r", "t"}
GENERIC_ORG_WORDS = {"pllc", "llp", "plc", "gmbh", "pc", "inc", "llc", "ltd", "corp", "corporation", "co", "company", "group", "holdings", "the", "and", "of"}
# Too common to be an alias on their own; the full name is still matched.
WEAK_ALIASES = {"health", "bank", "first", "national", "services", "solutions", "systems", "technologies", "credit",
                "union", "city", "county", "state", "university", "college", "medical", "center", "financial", "global",
                "international", "american", "united", "community", "partners", "industries", "security", "data"}
PART_OF_NAME = {"PERSON", "USER", "CLIENT", "DOMAIN", "LOCATION", "ORG"}  # what may be a piece of a longer name
WHOLE = {"PHONE", "ADDRESS", "DATE", "AMOUNT", "GUID", "MAC", "SID"}  # never cut in two by something known from another file
PUBLIC_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "9.9.9.9", "169.254.169.254", "168.63.129.16", "100.100.100.200"}  # public DNS, and the clouds' own metadata services
STATES = "|".join("""AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR
PA RI SC SD TN TX UT VT VA WA WV WI WY AB BC MB NB NL NS NT NU ON PE QC SK YT NSW VIC QLD UK USA UAE""".split())
REGIONS = set(phonenumbers.SUPPORTED_REGIONS) | set(STATES.split("|"))
SECRET_TYPES = {"SECRET", "PASSWORD", "HASH", "KEY", "BLOB"}
TOKEN_PREFIXES = ("IP|HOST|SHARE|DOMAIN|USER|PERSON|ORG|LOCATION|ADDRESS|CLIENT|SECRET|PASSWORD|HASH|KEY|BLOB|MAC|SID|GUID|"
                  "PHONE|SSN|CARD|IBAN|DATE|AMOUNT|DETAIL|CUSTOM")
FORMS = r"FIRST|LAST|SHORT|FULL|FORM\d+"


def R(pattern, flags=0):
    return re.compile(pattern, flags)


CITIES = """Kabul Tirana Algiers Luanda Yerevan Canberra Vienna Baku Manama Dhaka Minsk Brussels Belmopan Thimphu Sarajevo Gaborone Brasilia Sofia
Ouagadougou Bujumbura Yaounde Ottawa Bangui Santiago Beijing Bogota Moroni Kinshasa Brazzaville Zagreb Havana Nicosia Prague Copenhagen Djibouti
Quito Cairo Asmara Tallinn Mbabane Suva Helsinki Paris Libreville Banjul Tbilisi Berlin Accra Athens Conakry Bissau Tegucigalpa Budapest Reykjavik
Jakarta Tehran Baghdad Dublin Jerusalem Rome Kingston Tokyo Amman Astana Nairobi Tarawa Bishkek Vientiane Riga Beirut Maseru Monrovia Tripoli Vaduz
Vilnius Luxembourg Antananarivo Lilongwe Bamako Valletta Nouakchott Chisinau Ulaanbaatar Podgorica Rabat Maputo Windhoek Yaren Kathmandu Amsterdam
Wellington Managua Niamey Abuja Pyongyang Skopje Oslo Muscat Islamabad Ngerulmud Asuncion Lima Manila Warsaw Lisbon Doha Bucharest Moscow Kigali
Castries Apia Riyadh Dakar Belgrade Freetown Singapore Bratislava Ljubljana Honiara Mogadishu Pretoria Seoul Juba Madrid Colombo Khartoum Paramaribo
Stockholm Bern Damascus Taipei Dushanbe Dodoma Bangkok Lome Tunis Ankara Ashgabat Funafuti Kampala Kyiv London Washington Montevideo Tashkent Caracas
Hanoi Sanaa Lusaka Harare Istanbul Mumbai Delhi Shanghai Karachi Lagos Osaka Sydney Melbourne Toronto Montreal Vancouver Munich Hamburg Frankfurt
Cologne Zurich Geneva Milan Naples Turin Barcelona Valencia Seville Lyon Marseille Toulouse Manchester Birmingham Edinburgh Glasgow Belfast Leeds
Chicago Houston Phoenix Philadelphia Dallas Austin Seattle Denver Boston Detroit Memphis Baltimore Milwaukee Albuquerque Tucson Sacramento Omaha
Miami Oakland Minneapolis Tulsa Cleveland Orlando Pittsburgh Cincinnati Charlotte Nashville Louisville Indianapolis Davenport Dubuque Ames Dubai""".split()  # the ones the language model is likeliest to miss when they stand alone
DOT = r"(?:\s*[\[({]\s*dot\s*[\])}]\s*|\s+dot\s+)"
# wording that can give the client away with every name hidden
TRADES = ("(?:mill|plant|factory|foundry|warehouse|company|firm|business|provider|carrier|bank|hospital|clinic|school|district|university|college|credit union|manufacturer|distributor|"
          "retailer|dealer|dealership|restaurant|hotel|farm|brewery|winery|maker|builder|contractor|developer|chain|airline|pharmacy|laborator(?:y|ies)|agency|insurer|utility|employer|operator|producer|supplier|law office|practice|organi[sz]ation)")
PLACES = ("(?:airport|courthouse|station|stadium|arena|river|harbou?r|marina|lake|bridge|highway|interstate|mall|campus|hospital|cathedral|church|"
          "museum|capitol|city hall|town hall|fairgrounds|casino|refinery|elevator|quarry|monument)")
MONTH = "(?i:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|June?|July?|Aug(?:ust)?|Sept?(?:ember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
# Accounts every system has. They say nothing about the client.
GENERIC_USERS = {"no-reply", "noreply", "donotreply", "mailer-daemon", "postmaster", "hostmaster", "webmaster", "deploy", "root", "admin", "administrator", "guest", "sa", "nobody", "daemon", "www-data", "backup", "oracle", "postgres", "mysql", "user", "username"}
# What Amazon, Microsoft and the others put in every customer's address. Only what stands before it is the customer's.
CLOUDS = {"amazonaws.com", "windows.net", "azurewebsites.net", "azure.com", "azure.net", "cloudapp.net", "mongodb.net", "googleapis.com", "slack.com",
          "sentry.io", "office.com", "office365.com", "microsoftonline.com", "onmicrosoft.com", "sharepoint.com", "cloudfront.net"}
CLOUD_PART = R(r"(?i)core|blob|file|queue|table|dfs|database|vault|s3|rds|ec2|elb|execute-api|lambda|compute|hooks|api|www|login|outlook|storage|scm|web|"
               r"(?:us|eu|ap|sa|ca|me|af)-(?:gov-)?[a-z]+-\d")
SYSTEM_HASHES = {"aad3b435b51404eeaad3b435b51404ee", "31d6cfe0d16ae931b73c59d7e0c089c0"}  # an empty password, the same everywhere
NOT_A_PASSWORD = {"used", "reused", "shared", "weak", "not", "the", "set", "stored", "still", "also", "too", "required", "expired", "empty", "blank", "never",
                  "known", "being", "changed", "correct", "wrong", "same", "valid", "invalid", "exposed", "sent", "visible", "protected", "hashed", "encrypted",
                  "cracked", "short", "long", "strong", "now", "only", "for", "from", "that", "this", "your", "their", "its", "identical", "missing", "saved"}
# Words that together give away what kind of business it is. Three from one line are shown in the second look.
INDUSTRIES = [r"members?|tellers?|branch(?:es)?|vault|atms?|loans?|deposits?|routing number|mortgages?|core banking",
              r"patients?|clinics?|radiology|pharmac(?:y|ies)|physicians?|nurses?|ehr|x-?rays?|dicom|wards?",
              r"freight|warehouses?|shipments?|cargo|dispatch|trucks?|logistics|pallets?", r"students?|classrooms?|enrollment|faculty|campus|tuition|district",
              r"attorneys?|paralegals?|litigation|clients? matters?|law office", r"yachts?|marinas?|boats?|docks?|harbou?r", r"policyholders?|claims?|underwriting|premiums?|actuar\w+"]
# Cyrillic and Greek letters that look like Latin ones
LOOKALIKES = str.maketrans("\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u051b\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0425\u0406\u0408\u0405\u03bf\u03b1\u03c1\u03bd\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7",
                           "aeopcyxijsdqABEKMHOPCTXIJSoapvABEZHIKMNOPTYX")
LOG_TIME = r"\b(?:\d{1,2}/" + MONTH + r"/\d{4}(?::\d\d){0,3}|" + MONTH + r" {1,2}\d{1,2}(?=,? \d\d:\d\d))"
GENERIC_REASONS = {"letters and numbers mixed", "mixed letters and numbers", "long random-looking string", "random-looking capitals",
                   "long number", "looks like a serial or asset ID"}
NAME_GUESS = "capitalised words, possibly a name"
ODD_GUESS = "not a normal word"
PART_COLUMN = "first or last name in a table"
MODEL_GUESS = "language model, possibly a name"


# (type, sure, reason, regex, capture group)
PATTERNS = [
    ("KEY", True, "private key or certificate", R(r"-----BEGIN [A-Z0-9 ]*(?:KEY|CERTIFICATE)[A-Z ]*-----.*?(?:-----END [A-Z0-9 ]*-----|\Z)", re.S), 0),
    ("SECRET", True, "JWT", R(r"eyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]*"), 0),
    ("KEY", True, "cloud or API key", R(r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_\w{20,}|xox[abprs]-[\w-]{10,}|sk-[\w-]{20,}|AIza[\w-]{30,})"), 0),
    ("HASH", True, "Kerberos ticket hash", R(r"\$krb5\w*\$[^\s'\"]+"), 0),
    ("HASH", True, "password hash", R(r"\$(?:1|2[abxy]|5|6|y)\$[^\s:'\"]+"), 0),
    ("HASH", True, "NetNTLM capture", R(r"[^\s:\\]+::[^\s:]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]+"), 0),
    ("KEY", True, "key in a web address", R(r"://([0-9a-f]{16,}(?::[0-9a-f]{16,})?)@"), 1),
    ("KEY", True, "bot token", R(r"/(bot\d{6,}:[\w-]{30,})"), 1),
    ("HASH", True, "hex hash", R(r"(?<![0-9a-fA-F])(?:0x)?(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{96}|[0-9a-fA-F]{64}|[0-9a-fA-F]{56}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])"), 0),
    ("SECRET", True, "Authorization header", R(r"\b(?i:Bearer|Basic|Negotiate|NTLM)\s+(?=\S*[A-Z0-9=])([A-Za-z0-9+/_.=-]{8,})"), 1),
    ("SECRET", True, "cookie", R(r"(?im)^\s*(?:Set-)?Cookie:[ \t]*(\S.*?)\s*$"), 1),
    ("PASSWORD", True, "password in a URL or command", R(r"(?://|\b[\w.-]+/)[\w.$-]+:([^\s/@'\"]{2,})@"), 1),
    ("PASSWORD", True, "labelled credential", R(r"(?i)(?:password|passwd|pwd|\bpw|passphrase|secret|token|api[_-]?key|apikey|sessionid|session_id|client[_-]?secret)[\"']?(?:\s*[:=]\s*|\s+is\s+)[\"']?(?!/(?:home|root|var|etc|opt|usr|srv|tmp|mnt)\b)((?:[^\s\"',;&<>]|&(?![\w.-]+=|amp;|#)){3,})"), 1),
    ("SECRET", True, "labelled key", R(r"(?i)[\"'](?:[\w.-]*(?:secret|passw|token|credential|apikey)[\w.-]*|[\w.-]*(?:access|api|private|account|auth|encryption|master|primary)[_-]?key)[\"']\s*:\s*\"([^\s\"]{8,})\""), 1),
    ("SECRET", True, "labelled key", R(r"(?i)(?:secret|access|account|storage|api|private|encryption)[_-]?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/_-]{16,}={0,2})"), 1),
    ("SECRET", True, "webhook address", R(r"(?i)\b(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks|webhook\.office\.com/webhookb2)/([^\s\"'<>]+)"), 1),
    ("KEY", True, "license key", R(r"(?i)\blicen[cs]e(?: key)?\s*[:=]?\s*((?=[A-Z-]*\d)[A-Z0-9]{4,}(?:-[A-Z0-9]{3,})+)\b"), 1),
    ("HOST", True, "host in a system log", R(rf"(?m)^(?:<\d{{1,3}}>)?(?:{MONTH} {{1,2}}\d{{1,2}} \d\d:\d\d:\d\d|\d{{4}}-\d\d-\d\dT\S+) ([\w-]{{2,}})(?=[\w.-]* [\w./()-]+(?:\[\d+\])?:)"), 1),
    ("USER", True, "user in a sudo log", R(r"\bsudo(?:\[\d+\])?:\s+([\w.-]+) :"), 1),
    ("USER", True, "user in a password file", R(r"(?m)^([A-Za-z_][\w.-]*):(?=\$\w+\$|[x*!]{1,2}:\d+:)"), 1),
    ("USER", True, "database user", R(r"['`]([^'`\s]{2,})['`]@['`]"), 1),
    ("USER", True, "local user in a firewall", R(r"(?m)^\s*edit \"([\w.@-]+)\"\n\s*set (?:passwd|type password|email-to|status enable)\b"), 1),
    ("CUSTOM", False, "name given in a config", R(r"(?m)^\s*(?:edit|set (?:alias|comments?|description|name|interface))\s+\"([^\"\n]{3,})\""), 1),
    ("CUSTOM", False, "name given in a config", R(r"(?m)^\s*(?:vrf definition|ip vrf|vrf context|object(?:-group)? \w+|ip access-list \w+|route-map|class-map \S+|policy-map|tunnel-group)\s+([A-Za-z][\w.-]{2,})"), 1),
    ("HOST", False, "name of a device", R(r"\b(?i:name|host|hostname|machine|server|device|box)(?i: is(?: called)?|:) ([A-Z][A-Z0-9_-]{3,}\d[\w-]*)\b"), 1),
    ("SHARE", True, "share in a scan", R(r"(?m)^SMB +\S+ +\d+ +\S+ +(?!(?:ADMIN|IPC|print|[A-Z])\$|SYSVOL|NETLOGON|Users )(\S(?:[^\n]*?\S)?) +(?:READ|WRITE|NO ACCESS)\b"), 1),
    ("SHARE", True, "share in a scan", R(r"(?m)^[ \t]+(?!(?:ADMIN|IPC|print|[A-Z])\$|SYSVOL|NETLOGON|Users )(\S+)[ \t]+(?:READ ONLY|READ, ?WRITE|WRITE ONLY|NO ACCESS)\b"), 1),
    ("LOCATION", False, "town and state", R(rf"\b([A-Z][a-z]+(?: [A-Z][a-z]+)?), (?:{STATES})\b(?!\w|-\d)"), 0),
    ("CUSTOM", True, "certificate authority", R(r"(?m)^\s*CA Name\s*:\s*(\S+)"), 1),
    ("PHONE", True, "phone number in a contact card", R(r"(?m)^TEL[^:\n]*:(?:tel:)?([+(\d][^\n]*\d)"), 1),
    ("PHONE", False, "labelled phone number", R(r"(?i)\b(?:phone|telephone|mobile|cell|fax|tel)\b[^\n\d+(]{0,12}(\+?\(?\d[\d ().-]{5,}\d)(?![\w-])"), 1),
    ("PERSON", False, "someone's relative or boss", R(r"\b(?:(?i:supervisor|manager|boss|assistant|colleague|principal|teacher) is|(?i:sister|brother|wife|husband|mother|father|son|daughter|spouse|friend) (?:of|is))"
                                                      r" ((?:[A-Z][a-z'\u2019-]+ ){0,2}[A-Z][a-z'\u2019]+(?:-[A-Z][a-z]+)?)"), 1),
    ("LOCATION", False, "office or site", R(r"\b(?i:the|our|their|at) ([A-Z][a-z]+(?: [A-Z][a-z]+)?) (?:office|warehouse|branch|plant|site|campus|depot|yard|store|taproom)\b"), 1),
    ("CUSTOM", False, "labelled name", R(r"\b(?i:object|tag|tag ?name|point|signal)[ \t]*[:=][ \t]*([A-Z][A-Z0-9]*(?:[_.-][A-Z0-9]+)+)\b"), 1),
    ("SECRET", False, "door or parking code", R(r"(?i)\b(?:code|combination)\b[^\n.]{0,60}?\b(?:is|was) (\d{3,8}[#*]?)(?![\w.])"), 1),
    ("CUSTOM", False, "labelled ID number", R(r"(?i)\b(?:chat|user|account|customer|tenant|project|org|subscription|employee|student|patient|member)_?id[\"']?\s*[:=]\s*[\"']?(-?(?=[\w-]*\d)[\w-]{3,})"), 1),
    ("CUSTOM", False, "court case", R(r"\b[A-Z][\w'\u2019-]+(?: [A-Z][\w'\u2019-]+){0,3} vs?\. [A-Z][\w'\u2019-]+(?: [A-Z][\w'\u2019-]+){0,3}"), 0),
    ("PERSON", False, "sender in a chat", R(r"(?m)^\[?\d[^\]\n]{3,24}\]? (?:- )?([^\W\d][^:\n\[\]<>/=]{1,40}): "), 1),
    ("ADDRESS", True, "address in a contact card", R(r"(?m)^ADR[^:\n]*:;*([^\n]*\w)"), 1),
    ("CUSTOM", True, "birthday in a contact card", R(r"(?m)^BDAY[^:\n]*:(\S+)"), 1),
    ("ADDRESS", False, "postcode", R(r"\b(?:[A-Z]{1,2}\d[A-Z\d]? \d[A-Z]{2}|[A-Z]\d[A-Z] \d[A-Z]\d)\b"), 0),
    ("LOCATION", False, "labelled place", R(r"\b(?i:sysLocation|snmp-server location|location|site|station)[ \t]*[:=]?[ \t]*(?<=[:= ])(?<!^)([A-Z][A-Za-z\u00c0-\u017d][^\n:=]{1,80}?)(?= {2}|[ \t]+\w+[:=]|\n|$)"), 1),
    ("USER", True, "user in a firewall config", R(r"(?m)^\s*set mgt-config users ([\w.@-]+)"), 1),
    ("CUSTOM", False, "name given in a config", R(r"(?m)^\s*set (?:[\w-]+ ){0,4}?(?:gateway|crypto-profile|address|address-group|service|rules|tag|security-zone|zone|external-list) (?:\"([^\"\n]+)\"|([A-Za-z][\w.-]{2,}))"), -1),
    ("CUSTOM", False, "name given in a config", R(r"(?m)^\s*(?:- )?(?:name|namespace|secretName|serviceAccountName|app):[ \t]*[\"']?([a-z][a-z0-9]*(?:-[a-z0-9]+)+)[\"']?[ \t]*$"), 1),
    ("CUSTOM", False, "name of a container image", R(r"\bimage:[ \t]*[\"']?[\w-]+(?:\.[\w-]+)+(?::\d+)?/([\w./-]+)"), 1),
    ("CUSTOM", False, "group name", R(r"(?:(?i:group(?: name)?)\s*:\s*|['\"])[\w.-]+\\{1,2}([A-Z]\w*(?: [A-Z]\w*){1,3})"), 1),
    ("LOCATION", False, "time zone", R(r"\b(?:America|Europe|Asia|Africa|Australia|Pacific|Atlantic)/[A-Z]\w+(?:/[A-Z]\w+)?"), 0),
    ("AMOUNT", False, "amount of money", R(r"(?<![\w$])(?:[$\u20ac\u00a3] ?\d{1,3}(?:,\d{3})+(?:\.\d\d)?|[$\u20ac\u00a3] ?\d+\.\d\d)(?![\w.])"), 0),
    ("IP", True, "disguised IP address", R(r"(?i)(?<=://)(?:0x[0-9a-f]{8}|\d{8,10})(?=[/:\s\"']|$)"), 0),
    ("PHONE", False, "phone number", R(r"(?i)\b(?:call|phone|cell|mobile|tel|reach)\b[^\n\d]{0,20}(\d{10})\b"), 1),
    ("PASSWORD", True, "password after DOMAIN\\user:", R(r"[\w.-]+\\{1,2}[\w.$-]+:(?!\d+\b|line\b)([^\s\\/'\"]{4,}?)(?=\(Pwn3d!\)|[\s\\/'\"]|$)"), 1),
    ("PASSWORD", True, "user:password argument", R(r"(?<!\S)(?:-u|-U|--user)\s+['\"]?[^\s:%'\"]+[:%](?!//)([^\s'\"]+)"), 1),
    ("PASSWORD", True, "database command password", R(r"\b(?:mysql|mysqldump|mariadb|sshpass)\b[^\n]*?\s-p ?['\"]?([^\s'\"]+)"), 1),
    ("PASSWORD", True, "Wi-Fi key or PIN", R(r"(?i)\b(?:psk|pre-shared key|wpa2? key|pin|passcode)\b\s*(?:[:=]|is)\s*[\"']?([^\s\"',;]{3,})"), 1),
    ("CUSTOM", False, "labelled ID number", R(r"(?i)\b(?:serial|s/n|invoice|purchase order|matter|docket|employee(?= (?:id|n))|student(?= (?:id|n))|case|claim|policy|contract|circuit|card|badge|ein|tax id|employee id|account|acct|member|mrn|dob|ext|extension|asset tag|ticket)(?:\b\.?|(?=number|no\b))(?:\s*(?:number|no\.?|id|#))?[\"']?\s*(?:[:#=]|is\b)?\s*[\"']?((?=[A-Z/-]*\d)[A-Z0-9][A-Z0-9/-]{2,})"), 1),
    ("CUSTOM", True, "cloud account number", R(r"\barn:aws[\w-]*:[\w-]*:[\w-]*:(\d{12})\b"), 1),
    ("SECRET", False, "random-looking capitals", R(r"(?<![\w-])(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z]{2})[A-Z0-9]{8,}(?![\w-])"), 0),
    ("CUSTOM", False, "long number", R(r"(?<![\w.,-])(?:\d{2}-\d{7}|\d{6,})(?![\w.-]*\w)"), 0),
    ("CUSTOM", False, "looks like a serial or asset ID", R(r"\b(?=[A-Z0-9]*[A-Z][A-Z0-9]*[A-Z])(?=[A-Z0-9]*\d{4})[A-Z0-9]{10,}\b"), 0),
    ("PASSWORD", False, "looks like a password", R(r"(?<![^\s:='\"(])(?=[^\s'\"]*[a-z])(?=[^\s'\"]*[A-Z])(?=[^\s'\"]*\d)(?=[^\s'\"]*[!@#$%^&*])[A-Za-z0-9!@#$%^&*._+-]{8,}(?![^\s'\",;)])"), 0),
    ("PASSWORD", False, "command-line password", R(r"(?<!\S)(?:--password|-p|-P)[ =]+(?:'([^'\n]+)'|\"([^\"\n]+)\"|(?![\d,TU:-]+(?!\S))([^\s'\"-]\S{2,}))"), -1),
    ("USER", False, "command-line or labelled username", R(r"(?i)(?:(?<!\S)(?:-u|--user(?:name)?)[ =]+|\b(?:[A-Za-z]+_)?(?:sAMAccountName|userPrincipalName|uid|user[ _]?(?:name)?|login|(?:account|logon|target ?user)[ _]?(?:name)?)[\"']?\s*[:=]\s*)[\"']?([A-Za-z0-9._$\\-]{2,}={0,2})"), 1),
    ("PERSON", True, "full name in a passwd file", R(r"(?m)[^:\s]+:[^:\s]*:\d+:\d+:([^:\n]*[A-Za-z][^:\n]*):/"), 1),
    ("DATE", False, "exact date", R(rf"\b(?:\d{{1,2}}(?:st|nd|rd|th)?(?: of)? {MONTH}|{MONTH} \d{{1,2}}(?:st|nd|rd|th)?),? \d{{4}}\b"), 0),
    ("MAC", True, "MAC address", R(r"(?<![\w.])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![\w.])"), 0),
    ("CUSTOM", True, "hardware ID or fingerprint", R(r"\b(?:[0-9A-Fa-f]{2}:){6,31}[0-9A-Fa-f]{2}\b"), 0),
    ("LOCATION", True, "map coordinates", R(r"(?<![\w.])[-+]?\d{1,3}\.\d{3,}\u00b0?(?: ?[NS])?,\s*[-+]?\d{1,3}\.\d{3,}\u00b0?(?: ?[EW]\b)?(?![\d.])"), 0),
    ("PASSWORD", True, "password switch", R(r"(?i)(?<!\S)/(?:pass|password|pwd):(\S{3,})"), 1),
    ("PASSWORD", False, "login written as name/password", R(r"(?i)\b(?:log ?in|logon|creds?|credentials?)\b(?:\s+(?:is|are|as|with)|[^\n:/]{0,30}:)?[ \t:=]+[\w.@\\-]+ ?/ ?(?=\S*[\d\W_])([^\s,;]{4,})"), 1),
    ("CUSTOM", False, "repository name", R(r"(?i)\b(?:github|gitlab|bitbucket)\.(?:com|org)[/:][\w.-]+/([\w.-]{2,})"), 1),
    ("DOMAIN", False, "domain written out", R(rf"(?i)(?<![\w.-])[\w-]+(?:{DOT}[\w-]+)*{DOT}(?:com|net|org|edu|gov|io|co|local|lan|corp|internal|info|biz|us|uk|de|ca|eu|ie|bank|health)\b"), 0),
    ("CUSTOM", False, "spaced-out letters", R(r"(?<!\S)(?:[A-Z] ){3,}[A-Z](?: {2,}(?:[A-Z] )*[A-Z])*(?!\S)"), 0),
    ("CUSTOM", False, "letters from two alphabets", R(r"\b(?=\w*[A-Za-z])(?=\w*[\u0370-\u052f])\w{3,}\b"), 0),
    ("ADDRESS", False, "street address", R(r"[A-Z\u00c0-\u017d][\w'\u2019-]+ (?:od|de|del|della|van|von|der|do|da|di|du|des|la|le|al) [A-Z\u00c0-\u017d][\w'\u2019-]+ \d{1,4}[a-z]?(?:, [A-Z\u00c0-\u017d][\w'\u2019-]+)?"), 0),
    ("ADDRESS", False, "street address", R(rf"(?:\d{{1,4}},? (?:rue|avenue|boulevard|place|all[e\u00e9]e|via|calle|plaza|piazza|ulica|ul\.) [^\n,;|]{{3,40}}"
                                          rf"|[A-Z\u00c0-\u017d][\w'\u2019-]*(?:stra(?:\u00df|ss)e|str\.|gasse|weg|platz|allee|laan|straat|gatan|vej) \d+\w?\b)(?:, ?(?:[A-Z]{{1,2}}-)?\d{{4,5}} [A-Z\u00c0-\u017d][\w'\u2019-]+)?"), 0),
    ("LOCATION", False, "city", R(rf"\b(?:{'|'.join(CITIES)})\b"), 0),
    ("DETAIL", False, "could identify the client", R(rf"(?i)\b(?:the|their|a) (?:only|largest|biggest|oldest|first|leading|main|sole|premier)\b[^.;:\n]{{0,40}}?\b{TRADES}\b[^.;\n]{{0,90}}"
                                                     rf"|\b(?:next to|across from|opposite|above|near|behind) (?:the|a) [^.;,\n]{{0,40}}?\b{PLACES}\b|\b(?:headquartered|based) (?:in|near|out of|on) [^.;,\n]{{3,80}}"), 0),
    ("SID", True, "Windows SID", R(r"\bS-1-5-21(?:-\d+){3,4}\b"), 0),
    ("GUID", False, "GUID or tenant ID", R(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b"), 0),
    ("MAC", True, "MAC address", R(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"), 0),
    ("USER", True, "user profile path", R(r"(?i)(?:[A-Z]:\\+Users\\+|/home/)(?!Public\b|Default\b)([^\\/\s:\"']+)"), 1),
    ("HOST", True, "network share", R(r"(?<![\w\\])\\{2,4}([A-Za-z0-9_-]{2,})(?=\\)"), 1),
    ("SHARE", True, "share name", R(r"(?<![\w\\])\\{2,4}[\w.-]+\\{1,2}(?!(?i:ADMIN\$|IPC\$|print\$|SYSVOL\b|NETLOGON\b|Users\b|Public\b))([^\\\s\"',]{2,}?)(?=\.?(?:[\\\s\"',]|$))"), 1),
    ("ORG", False, "directory name (LDAP)", R(r"\b(?:CN|OU|DC|O|L|ST)=([^,;\n\"'=)]+?)(?= {2}|[,;\n\"'=)]|$)"), 1),
    ("HOST", True, "computer account", R(r"\b(?!(?i:ADMIN|print)\$)[A-Za-z][A-Za-z0-9-]{2,}\$(?![\w{(])"), 0),
    ("HOST", False, "looks like a server name", R(r"(?i)(?<![\w-])(?:[A-Z][A-Z0-9]*[-_]){0,3}(?:DC|SRV|SQL|WEB|APP|FS|WS|PC|LAPTOP|DESKTOP|VM|EXCH|MAIL|FW|VPN|DB|NAS|PRN|SW|RTR|ESX|HV|LT|WKS|CORE)(?:[-_]?\d[\w-]*|[-_][A-Z0-9_-]*\d[\w-]*)\b"), 0),
    ("HOST", False, "looks like a hostname", R(r"\b(?!(?:CVE|CWE|CAPEC|MS\d\d|SHA|RFC|TLS|SSL|AES|RSA|HTTP|UTF|ISO|KB|NIST|SP)\b)[A-Z]{2,}[A-Z0-9]*-(?=[A-Z0-9-]*\d)[A-Z0-9-]{2,}\b"), 0),
    ("HOST", False, "labelled hostname", R(r"(?i)\b(?:host ?name|computer ?name|workstation|netbios name)\b[ .]*[:=]\s*([\w-]{2,})"), 1),
    ("HOST", False, "Windows default hostname", R(r"\b(?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{7,}\b"), 0),
    ("PHONE", False, "phone number", R(r"(?<![\w.+-])(?:\+?\d{1,3}[ .-]?)?(?:\(\d{3}\) ?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\w-])"), 0),
    ("PHONE", False, "international phone number", R(r"(?<![\w+])\+\d{1,3}(?:[ .-]?\(?\d{2,4}\)?){2,4}(?![\w-])"), 0),
    ("USER", False, "user@host", R(r"(?<![\w.%+-])([A-Za-z_][\w.$-]{1,40})@(?=\d{1,3}\.\d|[A-Za-z0-9\[])"), 1),
    ("USER", False, "username in a URL", R(r"://([^\s/:@'\"]{2,})(?=(?::[^\s/@'\"]*)?@)"), 1),
    ("USER", True, "net user command", R(r"(?i)\bnet1?\s+user\s+(?!/)([^\s/]{2,})"), 1),
    ("PASSWORD", True, "net user command", R(r"(?i)\bnet1?\s+user\s+[^\s/]+\s+(?!/)([^\s]{3,})"), 1),
    ("PASSWORD", True, "password setting", R(r"(?i)(?:password|passwd|pwd|secret|apikey|token)[\w.-]*[\"']\s+value\s*=\s*[\"']([^\"']{3,})"), 1),
    ("PASSWORD", False, "password mentioned in a sentence", R(r"(?i)\buses?\s+(\S{5,})\s+as\s+(?:\w+\s+){0,3}?(?:pw|pass|password)\b"), 1),
    ("USER", False, "looks like a service or admin account", R(r"(?i)(?<![\w-])(?:svc|srv|adm|sa)[_.-][A-Za-z0-9][\w.-]*[A-Za-z0-9$]"), 0),
    ("SECRET", False, "mixed letters and numbers", R(r"(?<![\w$-])(?=[\w!@#$%^&*-]*[a-z])(?=[\w!@#$%^&*-]*[A-Z])(?=[\w!@#$%^&*-]*\d)[A-Za-z0-9!@#$%^&*_-]{8,}(?![\w-])"), 0),
    ("USER", False, "account in a web address", R(r"(?i)/(?:users?|customers?|accounts?|members?|employees?|people|profiles?|staff)/(?=[^/\s\"'?#&]*[_.\d-])([^/\s\"'?#&]{3,})"), 1),
    ("USER", True, "impacket domain/user", R(r"(?<!\S)[\w.-]+/([\w.$-]{2,})(?=(?::\S+)?@[\w\[.-])"), 1),
    ("USER", True, "credential pair", R(r"(?i)\bcred(?:ential)?s?\s+(?:are|is|:)\s*(\S{2,})\s+/\s+\S"), 1),
    ("PASSWORD", True, "credential pair", R(r"(?i)\bcred(?:ential)?s?\s+(?:are|is|:)\s*\S+\s+/\s+(\S{3,})"), 1),
    ("PASSWORD", True, "password in parentheses", R(r"(?i)\b(?:password|passwd|pwd|pw)\s*\(([^\s()]{4,})\)"), 1),
    ("PASSWORD", False, "looks like a passphrase", R(r"(?<![\w/.-])[A-Za-z]{3,}(?:([-_.!])[A-Za-z]{3,})(?:[-_.!][A-Za-z]{3,})+[-_.!]?\d{1,6}[!?#$]?(?![\w/-])"), 0),
    ("USER", False, "account in a sentence", R(r"(?i)\b(?:account|user|username|login) (?!name)([a-z0-9]+[._-][\w.-]*\w|[a-z]+\d+)\b"), 1),
    ("PASSWORD", False, "password in a sentence", R(r"(?i)\b(?:(?:spray|guess|brute-?forc)\w*|logged in|log in|authenticated|cracked) (?:with|using|as|to) [\"'`]?([^\s\"'`,]*[\d!@#$%^&*_-][^\s\"'`,]*)"), 1),
    ("PASSWORD", False, "password in a sentence", R(r"(?i)\b(?:reset|changed?|set)\b[^\n.]{0,60}? to [\"'`]?([^\s\"'`,]*[A-Za-z][^\s\"'`,]*[\d!@#$%^&*][^\s\"'`,]*)"), 1),
    ("SECRET", False, "letters and numbers mixed", R(r"(?<![\w/.$#%&?-])(?=[\w!@#$%^&*+-]*\d[\w!@#$%^&*+-]*\d)(?=[\w!@#$%^&*+-]*[A-Za-z])[\w!@#$%^&*+-]{6,}(?![\w-])"), 0),
    ("SECRET", False, "letters and numbers mixed", R(r"(?<![\w/.$#%&?])(?=[\w!@#$%^&*+-]*\d)(?=[\w!@#$%^&*+-]*[A-Za-z]{2})[\w!@#$%^&*+-]{9,}(?![\w-])"), 0),
    ("PHONE", False, "looks like a phone number", R(r"(?<![\w.+/-])\+?\(?\d{2,4}\)?[ /.-]\d{3,4}[ .-]\d{4}(?![\w-])"), 0),
    ("USER", False, "looks like an application account", R(r"(?<![\w.-])(?:app|usr|user|web|sql|db|bat|job|task|admin|test|dev|prod|t[0-2])[_-][a-z0-9]+(?:[_-][a-z0-9]+)+(?![\w/-])"), 0),
    ("IP", True, "disguised IP address", R(r"(?<![\w.])(?!(?:0|255)\.\d+\.\d+\.\d)\d{1,3}(?:(?:\[\.\]|\(\.\)|\[dot\]|\.| \. )\d{1,3}){3}(?!\.?\d)"), 0),
    ("IP", True, "IP address in a hostname", R(r"(?<!\d)(?<!\d-)(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:-(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\d-])"), 0),
    ("DOMAIN", True, "disguised domain", R(r"(?i)(?<![\w-])[\w-]+(?:(?:\[\.\]|\(\.\)|\[dot\]|\.)[\w-]+)*(?:\[\.\]|\(\.\)|\[dot\])[a-z]{2,}\b"), 0),
    ("USER", True, "disguised email", R(r"(?i)([\w.+-]+)\s?(?:\[at\]|\(at\)|\[@\])\s?(?=[\w-]+)"), 1),
    ("USER", False, "login in a sentence", R(r"(?i)\b(?:login|username|user ?id|account) is (?:called )?[\"'`]?([^\s\"'`,]{2,}[^\s\"'`,.])"), 1),
    ("ADDRESS", False, "street address", R(r"\b\d{1,6}\s+(?:[NSEW]\.?\s+)?(?:(?:[A-Za-z]{1,3}\.|\w+)\s){1,4}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Way|Court|Ct|Parkway|Pkwy|Highway|Hwy)\b\.?(?:,? (?:Suite|Ste|Unit|Apt|Floor|Room)\.? ?#?[\w-]+)?(?:, [A-Z][a-z]+(?: [A-Z][a-z]+)?\b(?:,? [A-Z]{2}(?: \d{5}(?:-\d{4})?)?\b)?)?"), 0),
    ("ADDRESS", False, "street address", R(r"\b\d{1,6} (?:County Road|County Rd|CR|State Route|State Road|SR|US|Highway|Hwy|Route|Rte|FM) \d{1,4}[A-Z]?\b(?:, [A-Z][a-z]+(?: [A-Z][a-z]+)?\b(?:,? [A-Z]{2}(?: \d{5}(?:-\d{4})?)?\b)?)?"), 0),
    ("PHONE", False, "looks like a phone number", R(r"(?<![\w.:/-])(?<!range )(?<!ports )[2-9]\d\d-\d{4}(?![\w-])"), 0),
    ("ADDRESS", False, "state and ZIP", R(r"\b[A-Z]{2}\s\d{5}(?:-\d{4})?\b"), 0),
    ("SECRET", False, "long random-looking string", R(r"(?<![\w+/=-])(?=[\w+/=-]*[a-z])(?=[\w+/=-]*[A-Z])(?=[\w+/=-]*\d)[A-Za-z0-9+_=-]{24,}(?![\w+/=-])"), 0),
]
EMAIL = R(r"(?<![\w.+-])([\w.+-]+)(?:@|%40)((?:[\w-]+\.)+[A-Za-z]{2,})")
OTHER_ALPHABET = R(r"[\u0370-\u1cff\u2e80-\ud7ff\uf900-\ufaff\ufb1d-\ufdff\ufe70-\ufefc][\u0300-\u1cff\u2e80-\ud7ff\uf900-\ufaff\ufb1d-\ufdff\ufe70-\ufefc\d -]*[\u0300-\u1cff\u2e80-\ud7ff\uf900-\ufaff\ufb1d-\ufdff\ufe70-\ufefc\d]")
FQDN = R(r"(?<![\w.-])(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?\.)+[A-Za-z]{2,24}(?![\w-])")
TEMPLATE = R(r"(?i)domain\\+\s*uid\s*:\s*rid\s*:\s*lmhash\s*:\s*nthash")
IPV4 = R(r"(?<![\d.])(?:\d{1,3}\.){3}(?:\d{1,3}|[xX*])(?=(?:\.\d{1,5})?(?!\.?\d))")  # tcpdump writes ip.port
IPV6 = R(r"(?<![\w:.])(?=[0-9A-Fa-f]*:[0-9A-Fa-f]*:)[0-9A-Fa-f:]{2,39}(?![\w:])")


def unwrap(text):
    """A line that ends in a capitalised word and continues with one is joined, in case a name was cut in two.
    Returns (joined text, where the joins are)."""
    lines = text.split("\n")
    out, joins = lines[0], []
    for prev, line in zip(lines, lines[1:]):
        if len(prev) >= 40 and CUT_BEFORE.search(prev) and CUT_AFTER.match(line) and not FIELD.match(line):
            out = out.rstrip()
            joins.append(len(out))
            out += " " + line.lstrip()
        else:
            out += "\n" + line
    return out, joins


CUT_BEFORE = re.compile(r"\b[A-Z][a-z'\u2019-]+[ \t]*$")
CUT_AFTER = re.compile(r"[ \t]*[A-Z][a-z'\u2019-]+\b")
FIELD = re.compile(r"[^\n]{0,30}?(?::|\t|\S {2})")  # "Home Drive :" starts a new line on purpose


def normalize(text):
    """Defeat invisible-character and look-alike-width tricks before matching."""
    text = unicodedata.normalize("NFKC", text)
    return re.sub("[\u00ad\u200b-\u200f\u2060\ufeff]", "", text).replace("\r\n", "\n")


def site(address):
    """("example", "co.uk") for vpn.example.co.uk; the suffix is "" when it isn't a public one."""
    host = re.split(r"[/?#]", re.sub(r"^[a-z][a-z0-9+.-]*://", "", address.strip().casefold()))[0]
    labels = re.sub(r":\d*$", "", host.rpartition("@")[2]).strip(".").split(".")
    size = 0
    for n in range(1, len(labels) + 1):
        tail = ".".join(labels[-n:])
        if "!" + tail in SUFFIXES:
            size = n - 1
            break
        if tail in SUFFIXES or n > 1 and "*." + ".".join(labels[1 - n:]) in SUFFIXES:
            size = n
    if size:
        return labels[-size - 1] if len(labels) > size else "", ".".join(labels[-size:])
    return labels[-1], ""


def key_of(value, type_):
    return value if type_ in SECRET_TYPES else value.casefold()


def aliases(client, terms):
    """Guess the other ways a client shows up: joined names, acronym, domain label."""
    out = {}  # alias -> (sure, reason)

    def add(alias, sure, reason, always=False):
        alias = alias.strip(" .,-_")
        if len(alias) >= 2 and (always or alias.casefold() not in SAFE_WORDS):
            old = out.get(alias.casefold())
            if not old or (sure and not old[0]):
                out[alias.casefold()] = (sure, reason)

    for name, is_client in [(client, True)] + [(t, False) for t in terms]:
        name = name.strip()
        if not name:
            continue
        add(name, True, "client name" if is_client else "on your list", always=True)
        if "*" in name:
            continue
        domain, suffix = site(name)
        if " " not in name and suffix and domain:
            add(domain, True, "name from the client's domain")
            continue
        words = [w for w in re.findall(r"[A-Za-z0-9&']+", name) if w.casefold() not in GENERIC_ORG_WORDS]
        if len(words) > 1:
            for sep in ("", "-", "_", ".", " "):
                add(sep.join(words), True, f"variant of {name}")
            add("".join(w[0] for w in words), False, f"possible acronym of {name}", always=is_client)
            for w in words:
                    if len(w) >= (4 if is_client else 3) and w.casefold() not in WEAK_ALIASES:
                        add(w, False, f"word from {name}")
    return out


def term_spans(text, alias_map):
    for alias, (sure, reason) in alias_map.items():
        if "*" in alias:
            if sum(c.isalnum() for c in alias) < 2:
                continue  # a bare * would hide everything
            pattern = r"(?<!\w)" + re.escape(alias).replace(r"\*", r"[\w.$-]*") + r"(?!\w)"
        elif len(alias) >= 4:
            # swallow the whole word around it: ACME-DC01, svc_acme, acmecorp
            pattern = rf"[\w-]*{re.escape(alias)}[\w$-]*"
        else:
            pattern = rf"(?<![A-Za-z]){re.escape(alias)}(?![A-Za-z])"
        for m in re.finditer(pattern, text, re.I):
            yield m.start(), m.end(), "CLIENT", sure, reason


def domain_spans(text, start, host):
    """Split host.domain so the AI can still tell which hosts share a domain."""
    low = host.casefold()
    labels = low.split(".")
    if low in SAFE_DOMAINS or (low.startswith("www.") and low[4:] in SAFE_DOMAINS) or ".".join(labels[-2:]) in PUBLIC_SITES:
        return
    if ".".join(labels[-2:]) in CLOUDS:
        own = len(labels) - 2
        while own and CLOUD_PART.fullmatch(labels[own - 1]):
            own -= 1
        if own:
            yield start, start + len(".".join(host.split(".")[:own])), "HOST", True, "name in a cloud address"
        return
    if labels[-1] in INTERNAL_SUFFIXES:
        cut = max(len(labels) - 2, 0)
    else:
        domain, suffix = site(low)
        if not suffix or not domain or (labels[-1] in FILE_EXTS and len(labels) == 2):
            return
        cut = len(labels) - len(suffix.split(".")) - 1
    prefix_len = len(".".join(host.split(".")[:cut]))
    if cut > 1 and all(ordinary(x) for x in labels[1:cut]):
        yield start, start + len(labels[0]), "HOST", True, "host under a domain"
        prefix_len += 1
    elif prefix_len:
        yield start, start + prefix_len, "HOST", True, "host under a domain"
        prefix_len += 1
    yield start + prefix_len, start + len(host), "DOMAIN", True, "domain name"


def regex_spans(text):
    templates = [m.span() for m in TEMPLATE.finditer(text)]
    for span in _regex_spans(text):
        if not any(a <= span[0] < b for a, b in templates):
            yield span


def _regex_spans(text):
    for m in EMAIL.finditer(text):
        yield m.start(1), m.end(1), "USER", True, "email address"
        if not re.search(r"://[^/\s]*:[^/\s]*$", text[max(0, m.start() - 100):m.start()]):  # user:password@host
            yield m.start(2), m.end(2), "DOMAIN", True, "email domain"
    for type_, sure, reason, rx, group in PATTERNS:
        for m in rx.finditer(text):
            g = group if group >= 0 else next(i for i in range(1, rx.groups + 1) if m.group(i) is not None)
            value = m.group(g)
            if value.casefold() in SYSTEM_HASHES | PUBLIC_IPS or reason in GENERIC_REASONS | {"looks like a password"} and re.search(r"&#x?[0-9A-Fa-f]*$", value):  # &#xa; is a line end in XML
                continue
            if not sure and (value.casefold() in SAFE_WORDS or re.match(r"(?i)(?:CVE|CWE|MS\d\d|KB)-?\d", value)
                             or reason in ("letters and numbers mixed", "mixed letters and numbers") and PUBLIC_ID.fullmatch(value) or reason == "letters and numbers mixed" and ordinary(value)):
                continue
            if reason == "mixed letters and numbers" and text[m.start(g) - 1:m.start(g)] == "/" and ordinary(re.sub(r"\d+", "", value)):
                continue  # a readable URL path
            if reason == "group name" and value.casefold() in GENERIC_DN | {"domain controllers", "enterprise admins", "authenticated users"} \
                    or reason in ("sender in a chat", "labelled place", "someone's relative or boss", "office or site") and (all(w in ALL_WORDS for w in re.findall(r"\w+", value.casefold())) or "://" in value):
                continue
            if reason.startswith("directory"):
                if value.strip().casefold() in GENERIC_DN:
                    continue
                if text[m.start():m.start() + 2] == "DC":
                    type_ = "DOMAIN"
                elif re.match(r"(?:L|ST)=", text[m.start():]):
                    type_ = "LOCATION"
                elif re.fullmatch(r"[A-Z][\w'\u2019-]+(?: [A-Z][\w'\u2019-]+){1,2}", value) and text[m.start():m.start() + 2] == "CN" and not any(w in SAFE_WORDS for w in value.casefold().split()):
                    type_ = "PERSON"
                else:
                    type_ = "ORG"
            if type_ == "USER" and value.casefold() in GENERIC_USERS \
                    or reason == "labelled credential" and value.casefold().rstrip(".") in NOT_A_PASSWORD and re.search(r"\sis\s+$", text[max(0, m.start(g) - 6):m.start(g)]):
                continue
            a, b = m.start(g), m.end(g)
            line = text[text.rfind("\n", 0, m.start()) + 1:m.start()]
            if type_ in SECRET_TYPES and value.endswith(".") and text[b:b + 1] in ("", " ", "\n") and re.search(r"(?i)\sis\s+[\"']?$", text[max(0, a - 6):a]):
                value, b = value[:-1], b - 1  # the end of the sentence, not of the password
            if reason == "labelled credential" and IN_TUPLE.fullmatch(line):  # USER, PW = ...: see set_in_code
                continue
            if reason == "labelled credential" and text[a - 1] not in "\"'":
                if value.endswith(")") and line.count("(") > line.count(")") and value.count(")") > value.count("("):
                    value, b = value[:-1], b - 1
                if re.search(r"\w\([^()]*$", line) and re.fullmatch(r"[A-Za-z_]\w*", value) and re.search(rf"(?m)^[ \t]*(?:\w+, *)*{value}\b(?:, *\w+)* *=(?!=)", text):
                    continue  # connect(password=PW), and PW is given its value elsewhere
            if reason in GENERIC_REASONS:
                if PRODUCT.search(line + text[m.start():a]):
                    continue
                if re.match(rf"\.(?:{'|'.join(FILE_EXTS)})\b", text[b:b + 6]):
                    type_, reason = "CUSTOM", "file name"
            if reason == "name given in a config":  # "Acme Boathouse uplink" without the uplink
                words = list(re.finditer(r"\S+", value))
                while words and words[-1].group().casefold() in SAFE_WORDS:
                    words.pop()
                if not words:
                    continue
                b = a + words[-1].end()
            yield a, b, type_, sure, reason
    yield from set_in_code(text)
    for m in re.finditer(r"(?<![\w\\:.-])([A-Za-z][\w.-]{1,30})\\{1,2}([A-Za-z][\w.$-]{0,39}[\w$])(?![\w\\])", text):
        if any(text.startswith(g, m.start(2)) for g in ("Domain Users", "Domain Admins", "Domain Computers", "Domain Controllers", "Enterprise Admins", "Authenticated Users")):
            yield m.start(1), m.end(1), "DOMAIN", True, "Windows domain"
            continue
        group = re.match(r"[A-Za-z][\w.-]*(?: [A-Z][\w.-]*){0,4}", text[m.start(2):])
        if re.search(r"(?i)\bgroup(?: name)?\s*:\s*$", text[max(0, m.start() - 16):m.start()]) or re.match(r" +(?:Mandatory group|Alias|Well-known group)\b", text[m.start(2) + group.end():]):
            yield m.start(1), m.end(1), "DOMAIN", True, "Windows domain"
            yield m.start(2), m.start(2) + group.end(), "CUSTOM", True, "Windows group"
            continue
        if m.group(1).casefold() in NOT_A_DOMAIN_PREFIX or re.match(r"u00[0-9a-fA-F]{2}", m.group(2)):  # jsmith\\u0040example.com
            continue
        if re.search(r"(?i)(?:server(?:instance)?|data source|instance|-S)\W{1,4}$", text[max(0, m.start() - 24):m.start()]):  # SERVER\INSTANCE in SQL
            yield m.start(1), m.end(1), "HOST", True, "database server"
            yield m.start(2), m.end(2), "CUSTOM", False, "database instance"
            continue
        yield m.start(1), m.end(1), "DOMAIN", True, "Windows domain"
        yield m.start(2), m.end(2), "USER", True, "Windows username"
    # names the language model misses: any run of capitalised words that isn't report vocabulary
    for m in re.finditer(r"\b(?:[A-Z]['\u2019])?[A-Z][a-z'\u2019]+(?:-[A-Za-z][a-z]+)?(?: {1,2}(?:[A-Z]\. +)?(?:[A-Z]['\u2019]|Mc|Mac)?[A-Z][a-z'\u2019]+(?:-[A-Z][a-z]+)?)+\b", text):
        words = list(re.finditer(r"\S+", m.group()))
        if len(words) > 2 and text[m.end():m.end() + 1] == ":" and words[-1].group().casefold() in ALL_WORDS:
            words.pop()
        while words and words[0].group().casefold() in SAFE_WORDS and not (len(words) > 1 and words[0].group().casefold() in WORD_NAMES):
            words.pop(0)
        if len(words) > 2 and words[0].group().casefold() in {"met", "asked", "called", "emailed", "told", "saw", "per", "thank", "ask", "call", "email", "tell"}:
            words.pop(0)
        for i, w in enumerate(words[:-1]):  # "Interviewed Violet Woods": start at the name
            if w.group().casefold() in WORD_NAMES and all(x.group().casefold() in WORDS for x in words[:i]):
                words = words[i:]
                break
        while len(words) > 1 and words[-1].group().casefold() in SAFE_WORDS and not (
                len(words) == 2 and (words[0].group().casefold() in WORD_NAMES or words[0].group().casefold() not in ALL_WORDS)):
            words.pop()
        plain = all(w.group().casefold().rstrip("s'\u2019") in WORDS or w.group().casefold() in WORDS for w in words)
        if len(words) > 1 and (not plain or len(words) < 4 and words[0].group().casefold() in WORD_NAMES):
            a, b = m.start() + words[0].start(), m.start() + words[-1].end()
            if TITLE_NOUN.match(text, b) or TITLE_NOUN.search(text, a, b):  # "Omar Haddad Systems Administrator"
                short = TITLE_TAIL.sub("", text[a:b])
                b = a + len(short) if len(short.split()) > 1 else b
            yield a, b, "PERSON", False, NAME_GUESS
    for m in re.finditer(r"\b(?i:employee|mr|mrs|ms|dr|tester|contact|dear|hi)\b\.?[ \t]+([A-Z][a-z'\u2019]{2,})", text):
        if m.group(1).casefold() not in SAFE_WORDS:
            yield m.start(1), m.end(1), "PERSON", False, NAME_GUESS
    for m in re.finditer(r"(?<![\w.])[A-Z]\. ?(?:[A-Z]\. ?)?([A-Z][a-z'\u2019]{1,}(?:-[A-Z][a-z]+)?)\b", text):  # P. Dalgaard-Whitlock
        if m.group(1).casefold() not in SAFE_WORDS:
            yield m.start(), m.end(), "PERSON", False, NAME_GUESS
    for m in re.finditer(r"[^\W\d_]+(?:['\u2019-][^\W\d_]+)*(?: [^\W\d_]+(?:['\u2019-][^\W\d_]+)*)+", text):  # Nguy\u1ec5n Th\u1ecb H\u1ed3ng Nhung
        if not m.group().isascii():
            for run in re.finditer(r"\S+(?: \S+)*", " ".join(w if w[0].isupper() else "\0" * len(w) for w in m.group().split(" ")).replace("\0", " ")):
                if " " in run.group() and not run.group().isascii():  # after a comma it can be a town as well
                    a = m.start() + run.start()
                    yield a, m.start() + run.end(), "CUSTOM" if text[max(0, a - 2):a] == ", " else "PERSON", False, NAME_GUESS
    other = list(OTHER_ALPHABET.finditer(text))
    if sum(m.end() - m.start() for m in other) < len(text) / 3:  # not when the whole document is in that language
        for m in other:
            yield m.start(), m.end(), "CUSTOM", False, "another alphabet"
    for m in FQDN.finditer(text):
        yield from domain_spans(text, m.start(), m.group())
    for m in IPV4.finditer(text):
        v = m.group()
        parts = v.split(".")
        if all(p in "xX*" or int(p) <= 255 for p in parts) and not (parts[0] in ("0", "127", "255")) \
                and v not in PUBLIC_IPS:
            yield m.start(), m.end(), "IP", True, "IP address"
    for m in IPV6.finditer(text):
        try:
            value = m.group() if m.group().endswith("::") else m.group().rstrip(":")  # user@fe80::1:/path
            ip = ipaddress.IPv6Address(value)
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_unspecified):
            yield m.start(), m.start() + len(value), "IP", True, "IPv6 address"


CARD = R(r"\b(?!1\d{12}(?!\d))(?:4\d{3}|5[0-5]\d{2}|6\d{3}|1\d{3}|3\d{3})[- ]?\d{3,4}[- ]?\d{3,4}[- ]?\d{3,5}\b")
SSN = R(r"\b(?:\d{5}-\d{4}|\d{3}-\d{6}|\d{3}([- .])\d{2}\1\d{4}|\d{9})\b")
IBAN = R(r"(?<![A-Z0-9])([A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,6})((?:[ -]?[A-Z0-9]{4})?)((?:[ -]?[A-Z0-9]{1,3})?)(?![A-Z0-9])")
NAME_TYPES = {"PERSON": "PERSON", "ORG": "ORG", "GPE": "LOCATION", "LOC": "LOCATION", "FAC": "LOCATION"}


_TITLES = "Administrator|Engineer|Director|Manager|Analyst|Technician|Officer|Specialist|Consultant"
TITLE_NOUN = R(rf"\s*\b(?:{_TITLES})\b")
TITLE_TAIL = R(rf"(?:\s+(?:Systems?|Network|Database|Security|IT|Senior|Junior|Lead|Web|Cloud|Software|Operations|Help|Desk|{_TITLES}))+$")


IN_TUPLE = R(r"[ \t]*(?:[A-Za-z_]\w*, *)+")
PRODUCT = R(r"(?i)\b(?:product(?: ?name)?|model|vendor|manufacturer|firmware|platform)[\"']?[ \t]*[:=][ \t]*[\"']?(?:[\w./-]+ ){0,3}[\w./-]*$")
STRINGS = r"(?:\"[^\"\n]*\"|'[^'\n]*')"
SET_TOGETHER = R(rf"(?m)^[ \t]*([A-Za-z_]\w*(?:, *[A-Za-z_]\w*)+) *= *({STRINGS}(?:, *{STRINGS})+)")


def set_in_code(text):
    """USER, PW = "ops", "Winter1": the first name goes with the first value."""
    for m in SET_TOGETHER.finditer(text):
        for name, value in zip(re.findall(r"\w+", m[1]), re.finditer(STRINGS, m[2])):
            a, b = m.start(2) + value.start() + 1, m.start(2) + value.end() - 1
            kind = "PASSWORD" if re.search(r"(?i)pass|pwd|^pw$|secret|token|key", name) else "USER" if re.search(r"(?i)user|login|account", name) else ""
            if kind and b - a > 1 and text[a:b].casefold() not in GENERIC_USERS:
                yield a, b, kind, True, "set in code"


NAME_COLUMN = R(r"(?i)(?P<part>(?:last|first|middle|given|family)(?:[ _-]?name)?|surname)|(?:full|guardian|parent|employee|student|patient|manager|contact)[ _-]?name|guardian|parent|owner|contact|"
                r"manager|supervisor|reporter|assignee|employee|student|patient|author|tester|reported by|assigned to")
ID_COLUMN = R(r"(?i)(?:employee|student|patient|member|account|customer|client|ticket|case|matter|invoice|policy|claim|asset|badge|staff)[ _-]?(?:id|number|no\.?|#)")
CELLS = {"\t": R(r"[^\t]*"), ",": R(r"\"[^\"]*\"|[^,]*"), "|": R(r"[^|]*"), ";": R(r"[^;]*")}


def table_spans(text):
    """Names under a heading that says so, such as Last, First or Guardian."""
    columns, cut, size, at = {}, "", 0, 0
    for line in text.split("\n"):
        if cut:
            cells = [c for c in CELLS[cut].finditer(line) if c.group() or c.start() == 0 or line[c.start() - 1:c.start()] == cut]
            columns = columns if len(cells) == size else {}
            for i, part in columns.items():
                value = cells[i].group().strip(" \"")
                if part is None:
                    if re.fullmatch(r"(?=.*\d)[\w/-]{3,}", value):
                        a = at + cells[i].start() + cells[i].group().index(value)
                        yield a, a + len(value), "CUSTOM", False, "ID number in a table"
                    continue
                words = value.casefold().split()
                if re.fullmatch(r"[^\W\d_][^\W\d_'\u2019.-]*(?:[ '\u2019.-]+[^\W\d_]+){0,3}\.?", value) and value[0].isupper() and len(value) > 1 \
                        and value.casefold() not in ("unassigned", "unknown", "none", "null", "tbd") and (part or not all(w in ALL_WORDS and w not in WORD_NAMES for w in words)):
                    a = at + cells[i].start() + cells[i].group().index(value)
                    yield a, a + len(value), "PERSON", False, PART_COLUMN if part else "name in a table"
        if not columns:
            cut = next((c for c in CELLS if line.count(c) >= 2 and not re.search(r"\d", line)), "")
            cells = [c for c in CELLS[cut].finditer(line) if c.group() or c.start() == 0 or line[c.start() - 1:c.start()] == cut] if cut else []
            columns = {i: bool(m["part"]) for i, c in enumerate(cells) if (m := NAME_COLUMN.fullmatch(c.group().strip(" \"")))}  # is it only part of a name?
            columns |= {i: None for i, c in enumerate(cells) if ID_COLUMN.fullmatch(c.group().strip(" \""))}
            size, cut = len(cells), cut if columns else ""
        at += len(line) + 1


def checked_numbers(text):
    """Card, bank and social security numbers whose check digits or ranges are right, and phone numbers."""
    for m in CARD.finditer(text):
        digits = [int(c) for c in m.group() if c.isdigit()]
        if (sum(digits[-1::-2]) + sum(sum(divmod(d * 2, 10)) for d in digits[-2::-2])) % 10 == 0:
            yield m.start(), m.end(), "CARD"
    for m in SSN.finditer(text):
        d = re.sub(r"\D", "", m.group())
        if m.group() == d and len(d) == 9 and not re.search(r"(?i)ssn|social", text[max(m.start() - 30, 0):m.start()]):
            continue
        if len(set(d)) > 1 and d[3:5] != "00" and d[5:] != "0000" and d[:3] not in ("000", "666") and d not in ("123456789", "987654320", "078051120"):
            yield m.start(), m.end(), "SSN"
    for m in IBAN.finditer(text):
        for group in (3, 2, 1):  # the last blocks may be the next word instead
            value = re.sub("[ -]", "", text[m.start():m.end(group)])
            if len(value) >= 15 and int("".join(str(int(c, 36)) for c in value[4:] + value[:4])) % 97 == 1:
                yield m.start(), m.end(group), "IBAN"
                break
    start = 0
    for line in NOT_PHONE.sub(lambda m: "#" * len(m.group()), text).split("\n"):
        if sum(map(str.isdigit, line)) >= 7:
            yield from ((start + s, start + e, "PHONE") for s, e in phones(line))
        start += len(line) + 1


NOT_PHONE = R(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])|\b[0-9A-Fa-f]{32,}\b|\b\d{4}-\d\d-\d\d(?:[ T]\d\d:\d\d(?::\d\d)?)?\b")  # IPs, hashes, dates


@lru_cache(maxsize=4096)
def phones(line):
    return tuple(dict.fromkeys((m.start, m.end) for region in ("US", "GB", "DE", "FR", "IL", "IN", "CA", "BR")
                               for m in phonenumbers.PhoneNumberMatcher(line, region, leniency=1)))


@lru_cache(maxsize=512)
def model_spans(text):
    """Names of people, companies and places found by the language model, and numbers with a check digit."""
    spans = []
    found = [(s, e, NAME_TYPES[label]) for s, e, label in names.finder().find(text) if label in NAME_TYPES]
    for start, end, type_ in found + list(dict.fromkeys(checked_numbers(text))):
        guess = type_ in ("PERSON", "ORG", "LOCATION", "PHONE")
        # a name never spans lines or table cells, and "Acme Freight - Penetration Test" is a name and a title
        for piece in re.finditer(r"(?:(?!\s[-\u2013\u2014|]\s|,(?=\d|[A-Z][a-z]+ ))[^\n\t])+" if type_ != "PHONE" and guess else r"[^\n\t]+", text[start:end]):
            offset, line = start + piece.start(), piece.group()
            value = line.strip(" \t.,:;()[]{}<>\"'*#|-")
            value = re.split(r"[\[\](){}<>=|\"@/]|&#", value)[0].strip(" \t.,:;'*#-")
            value = re.sub(r"(?i)^(?:tester|contact|by|mr|mrs|ms|dr|client|author)\b[.:]?\s+(?=\S)", "", value)
            kind = type_
            if type_ in ("PERSON", "ORG") and value and (TITLE_NOUN.match(text, offset + line.index(value) + len(value)) or TITLE_NOUN.search(value)):
                short = TITLE_TAIL.sub("", value)
                if short != value:
                    value = short
                    kind = "PERSON" if len(short.split()) > 1 else type_
            if len(value.split()) > 2 and text[offset + line.index(value) + len(value):][:1] == ":" and value.split()[-1].casefold() in ALL_WORDS:
                value = value.rsplit(None, 1)[0]  # "Sorcha Brennan Delivered:"
            words = [w for w in re.findall(r"[^\W\d_]+|&", value.casefold()) if len(w) > 1 or w == "&"]
            if kind in ("ORG", "LOCATION") and len(words) == 2 and words[0] in WORD_NAMES and words[1] not in SAFE_WORDS | WEAK_ALIASES | GENERIC_ORG_WORDS:
                kind = "PERSON"
            junk = type_ in ("PERSON", "ORG", "LOCATION") and (
                len(value) < 3 or not words or value.islower() and all(w in ALL_WORDS for w in words)
                or ordinary(value) and " " not in value or all(w in SAFE_WORDS for w in words))
            if type_ in ("PERSON", "ORG") and not value.isascii() and text[max(0, offset + line.index(value) - 2):offset + line.index(value)] == ", ":
                kind = "CUSTOM"  # a second item in a contact line: a town as likely as a name
            if re.search(r"(?:^|\s)-\w", value) and not re.search(r"[A-Za-z]{3}", value):
                junk = True  # -sV -oX
            if value and not junk:
                at = offset + line.index(value)
                spans.append((at, at + len(value), kind, not guess, MODEL_GUESS if guess else "valid check digits"))
    return tuple(spans)


def chunks(text, size=4000):
    """(start, piece): the text cut at line ends, at a blank line if there is one nearby."""
    start = 0
    while start < len(text):
        end = start + size
        if end < len(text):
            cut = max(text.rfind("\n\n", start + size // 2, end), 0) or text.rfind("\n", start + size // 2, end)
            end = cut + 1 if cut > 0 else end
        yield start, text[start:end]
        start = end


def encoded_spans(text, alias_map):
    """Hide base64 or URL-encoded chunks that carry something sensitive inside."""
    def sensitive(decoded):
        hits = (f for f in regex_spans(decoded) if f[4] != NAME_GUESS)
        return next(hits, None) or next(term_spans(decoded, alias_map), None)

    for m in re.finditer(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])", text):
        chunk = m.group().rstrip("=")
        try:
            raw = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True)
            decoded = raw.decode("utf-16-le" if raw[1::2].count(0) > len(raw) // 3 else "utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.replace("\n", "").replace("\t", "").isprintable() and (sensitive(decoded) or ":" in decoded):
            yield m.start(), m.end(), "BLOB", True, "base64 that decodes to sensitive text"
    for m in re.finditer(r"[^\s\"'<>]*%[0-9A-Fa-f]{2}[^\s\"'<>]*", text):
        if not re.match(r"[\w+.-]+://[^/\s:]+:[^/\s@]+@", m.group()) and sensitive(unquote(m.group())):
            yield m.start(), m.end(), "BLOB", True, "URL-encoded sensitive text"
    for m in re.finditer(r"[^\s\"'<>]*(?:&#x?[0-9A-Fa-f]{2,5};|\\u00[0-9A-Fa-f]{2})[^\s\"'<>]*", text):
        if sensitive(re.sub(r"\\u(00[0-9A-Fa-f]{2})", lambda c: chr(int(c[1], 16)), html.unescape(m.group()))):
            yield m.start(), m.end(), "BLOB", True, "encoded sensitive text"


# identifiers and version numbers that say nothing about the client
PUBLIC_ID = R(r"(?i)(?:CVE-\d{4}|CWE|CAPEC|MS\d\d|KB|RFC|T1)-?\d+(?:\.\d+)*|A\d\d:20\d\d|(?:TLS|SSL|SMB|NTLM|SNMP|HTTP|IP|IKE)?/?v?\d{1,3}"
              r"(?:\.\d{1,5}){0,3}[a-z]?|(?:19|20)\d\d|\d{1,5}/(?:tcp|udp)|\d+(?:\.\d+)?(?:%|ms|s|px|[kmg]b)|SHA-?\d+|AES-?\d+|(?:Gigabit|Fast|TenGigabit)Ethernet\d+"
              r"|(?:Windows|Server|WindowsServer)(?:19|20)\d\d(?:R2)?|Windows(?:7|8|10|11)")


CMDLET = R(r"(?:Get|Set|New|Remove|Invoke|Import|Export|Enter|Exit|Add|Start|Stop|Test|ConvertTo|ConvertFrom|Send|Enable|Disable|Out|Write|Read|Select|Where|ForEach|Install|Register|Find|Resolve)-"
           r"(?:AD|PS|Smb|Sql|Wmi|Cim|Net|IP|TCP|Dns|VM|GPO?|Az|Mg|Web|Json|Csv|Xml|Http|Win|Cmd|cmd)*(\w*)")


def ordinary(word):
    """True for dictionary and security vocabulary, including compounds such as WorkstationName or re-use."""
    cmdlet = CMDLET.fullmatch(word)
    if cmdlet:  # Invoke-Sqlcmd, but not Get-AcmeUsers
        return not cmdlet[1] or all(p.casefold() in ALL_WORDS for p in re.findall(r"[A-Z]?[a-z]+|[A-Z]+|\d+", cmdlet[1]))
    low = word.casefold()
    if low in SAFE_WORDS or low in WORDS or low in SYSTEM_HASHES or re.sub("['\u2019]s?$", "", low) in ALL_WORDS:
        return True
    if any(low.startswith(p) and len(low) - len(p) >= 4 and low[len(p):] in WORDS
           for p in ("un", "re", "non", "pre", "sub", "multi", "mis", "over", "auto", "anti", "micro", "de", "inter", "cyber")):
        return True
    parts = [p for p in re.split(r"[_.\W]+", re.sub(r"(?<=[a-z])(?=[A-Z])", " ", word)) if p]
    return len(parts) > 1 and all(p.casefold() in SAFE_WORDS or p.casefold() in WORDS or p.isdigit() and len(p) < 3
                                  for p in parts)


def look_spans(text):
    """Second look: whatever is still visible and is not plain vocabulary. Shown to the user, never hidden by itself."""
    for words in INDUSTRIES:
        found = list(re.finditer(rf"(?i)\b(?:{words})\b", text))
        if len({m.group().casefold().rstrip("s") for m in found}) >= 3:
            yield from (m.span() for m in found)
    lower = set(re.findall(r"\b[a-z]+\b", text))
    text = TEMPLATE.sub(lambda m: " " * len(m.group()), text)
    for m in re.finditer(r"[^\s\"'`<>(){}\[\],;|=\u2022]+", text):
        word = m.group().strip(".:!?*_#-/\\&%$+~^@")
        link = re.match(r"https?://([\w.-]+)", word)
        if len(word) < 2 or PUBLIC_ID.fullmatch(word) or link and ".".join(link.group(1).casefold().split(".")[-2:]) in PUBLIC_SITES:
            continue
        plain = ordinary(word) or all(ordinary(p) or p.isdigit() and len(p) < 3 for p in re.split(r"[\W_]+", word) if len(p) > 1)
        chain = re.split(r"[-_]", word)
        if plain and len(chain) > 2 and all(chain) and not {"of", "the", "to", "in", "and", "by", "on", "a", "for", "as"} & {c.casefold() for c in chain}:
            plain = text[m.start() + m.group().index(word) - 1:m.start() + m.group().index(word)] == "/"
        if plain and word[0].isupper() and not word.isupper() and word.casefold() not in SAFE_WORDS | lower:
            before = text[:m.start()].rstrip(" \t*_#>-\"'(")[-1:]
            plain = before in ("", "\n", ".", "!", "?", ":")  # a capital here is just the start of a sentence
        if not plain:
            start = m.start() + m.group().index(word)
            yield start, start + len(word)


def wrapped(text, value):
    """Places where value is broken across two lines by a PDF or a terminal."""
    if len(value) < 6:
        return
    low = value.casefold()
    for joint, rx in (("", r"\n[ \t]*"), ("", r"-\n[ \t]*"), (" ", r"[ \t]*\n[ \t]*")):
        joined, back, seams = _joined(text, joint, rx)
        i = joined.find(low) if any(low[k:k + 3] in seams for k in range(len(low) - 2)) else -1
        while i >= 0:
            s, e = back(i), back(i + len(value) - 1) + 1
            whole = not (s and text[s - 1].isalnum() and text[s].isalnum() or e < len(text) and text[e].isalnum() and text[e - 1].isalnum())
            if "\n" in text[s:e] and whole:
                yield s, e
            i = joined.find(low, i + 1)


@lru_cache(maxsize=12)
def _joined(text, joint, rx):
    parts, starts, pos, size = [], [], 0, 0  # starts: (offset in joined, offset in text)
    for m in [*re.finditer(rx, text), None]:
        part = text[pos:m.start() if m else len(text)]
        starts.append((size, pos))
        parts.append(part + (joint if m else ""))
        size += len(parts[-1])
        pos = m.end() if m else 0

    def back(i):
        a, b = starts[bisect.bisect_right(starts, (i, len(text) + 1)) - 1]
        return b + i - a

    joined = "".join(parts)
    low = joined.lower()
    joined = low if len(low) == len(joined) else joined
    # the three letters around each line break: a value without any of them can't be broken there
    seams = {joined[b + k:b + k + 3] for (size, _) in starts[1:] for b in (size - len(joint),) for k in (-1, -2)}
    return joined, back, seams


SYSTEM_DIRS = {"srv", "home", "root", "etc", "usr", "bin", "sbin", "var", "opt", "tmp", "dev", "proc", "sys", "lib", "lib64", "run", "boot", "mnt", "tcp", "udp"}


def odd_spans(text):
    """Anything that is not an ordinary word is a suspect: usernames, codenames, random passwords."""
    for m in FIRST_LAST.finditer(text):
        first, last = m.group().split(".")[:2]
        if first in WORD_NAMES and last not in FILE_EXTS or last not in FILE_EXTS and first not in SAFE_WORDS and not site(m.group())[1]:
            yield m.start(), m.end(), "USER", False, "looks like first.last"
    for m in re.finditer(r"(?<![\w./\\-])([a-z]{2,})[_-][a-z]{3,}(?![\w./\\(-])", text):
        if m.group(1) in WORD_NAMES - {"will", "may", "max", "mark", "rich", "tan", "tim", "van"}:
            yield m.start(), m.end(), "USER", False, "looks like first_last"
    for m in re.finditer(r"(?<![\w./\\-])(?!(?:type|plan|option|class|phase|vitamin|series|step|part|section|appendix|exhibit|figure|table|group|team|level|tier|category|grade|model)[_-])[a-z]{4,}[_-][a-z](?![\w./\\(-])", text):
        yield m.start(), m.end(), "USER", False, "looks like last name and initial"
    for m in re.finditer(r"(?<![\w\[\\/.-])[A-Za-z][A-Za-z0-9_.-]{2,}[A-Za-z0-9$](?![\w\]])", text):
        word = m.group().rstrip("$")
        if ordinary(word) or PUBLIC_ID.fullmatch(word) or word.casefold().rsplit(".", 1)[-1] in FILE_EXTS and "." in word \
                or ".".join(word.casefold().split(".")[-2:]) in CLOUDS \
                or "." in word and text[m.end():m.end() + 1] == "(" or PRODUCT.search(text[text.rfind("\n", 0, m.start()) + 1:m.start()]) or re.search(r"\b(?:provider|resource|data)\s+\"$", text[max(0, m.start() - 12):m.start()]):
            # in order: the customer's part of it is found as a host, session.connect( in code, the model of a device, resource "aws_instance" in Terraform
            continue
        yield m.start(), m.end(), "CUSTOM", False, ODD_GUESS
    for m in OWN_FILE.finditer(text):  # /backup-acme.zip
        for w in re.finditer(r"[A-Za-z]{4,}", m.group(1)):
            if not ordinary(w.group()) and m.group().casefold() not in SAFE_WORDS and m.group(1).casefold() not in SAFE_WORDS:
                yield m.start() + w.start(), m.start() + w.end(), "CUSTOM", False, "unknown word in a file name"
    # parts of web addresses, API routes and cloud resource names: /users/jsmith/profile
    for m in re.finditer(r"(?<![\w/.])(?:(?P<scheme>\w+://)(?P<host>[^\s/\"'<>]+)|(?P<other>[\w.:-]*))(?P<path>(?:/[^\s/\"'<>?#&;,)\[\]]+)+)", text):
        first = m.group("path").split("/")[1].casefold()
        if m.group("host") and ".".join(m.group("host").casefold().split(":")[0].split(".")[-2:]) in PUBLIC_SITES or first in SYSTEM_DIRS:
            continue
        for part in re.finditer(r"[^/]+", m.group("path")):
            word = part.group().rsplit("=", 1)[-1].strip(".:*")
            if len(word) < 3 or ordinary(word) or PUBLIC_ID.fullmatch(word) or word.casefold().rsplit(".", 1)[-1] in FILE_EXTS and "." in word \
                    or all(ordinary(p) or p.isdigit() and len(p) < 3 for p in re.split(r"[\W_]+", word) if len(p) > 1) and len(re.split(r"[\W_]+", word)) != 2:
                continue
            start = m.start("path") + part.start() + part.group().index(word)
            yield start, start + len(word), "CUSTOM", False, "part of an address"


OWN_FILE = R(r"(?i)(?<![\w.-])([\w-]+)\.(?:zip|7z|rar|tar|t?gz|bak|old|sql|db|mdb|sqlite|docx?|xlsx?|pptx?|pdf|csv|txt|kdbx|vhdx?|vmdk|ova|pst|pfx|pem|key|rdp|ps1|bat|cmd|conf|cfg|ini|log)\b")
FIRST_LAST = R(r"(?<![\w./\\@-])[a-z]{2,}\.[a-z]{3,}(?:\.(?:ext|adm|admin|svc|da|test))?(?![\w./\\(-])")


def usernames(name):
    """dwhitfield, dana.whitfield and the like"""
    return [v for v in person_variants(name) if v not in {p.casefold() for p in re.findall(r"[^\W\d_]+", name + " " + unaccented(name))}]


def unaccented(name):
    return "".join(c for c in unicodedata.normalize("NFKD", name) if not unicodedata.combining(c))


@lru_cache(maxsize=8192)
def person_variants(name):
    plain = unaccented(name)
    if plain != name:  # J\u00fcrgen is jurgen in a username
        return list(dict.fromkeys(_variants(name) + _variants(plain)))
    return _variants(name)


def _variants(name):
    parts = [p for p in re.findall(r"(?:[^\W\d_]|')+", name) if p.casefold() not in SAFE_WORDS]
    if len(parts) < 2:
        return []
    f, *more = [p.casefold() for p in parts]
    l, rest = more[-1], "".join(more)
    out = [u for x in dict.fromkeys([l, *more, rest]) for u in (f"{f}.{x}", f"{f}_{x}", f + x, f[0] + x, f"{f[0]}.{x}")]  # Dalgaard-Whitlock goes by either
    return out + [l + f[0], f + l[0]] + [p for p in (f, l) if len(p) >= 3 and p not in WORDS]


_lower = lru_cache(maxsize=2)(str.lower)
_WORD = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def occurrences(text, value, type_):
    """Whole-word matches of value; secrets match anywhere and keep their case."""
    exact = type_ in SECRET_TYPES
    hay, needle = (text, value) if exact else (_lower(text), value.lower())
    if not exact and (len(hay) != len(text) or len(needle) != len(value)):  # rare letters change length when lowered
        yield from (m.span() for m in re.finditer(re.escape(value), text, re.I))
        return
    left, right = not exact and value[0].isalnum(), not exact and value[-1].isalnum()
    i = hay.find(needle)
    while i >= 0:
        end = i + len(needle)
        if (left and i and text[i - 1] in _WORD) or (right and end < len(text) and text[end] in _WORD):
            i = hay.find(needle, i + 1)
        else:
            yield i, end
            i = hay.find(needle, end)


def just_a_word(item, text, s, e):
    """Mark the person is hidden, "mark every finding" is not. The same for April and "in April"."""
    return item["reason"].startswith("part of a name") and text[s:e].islower() or a_month(text, s, e)


def a_month(text, s, e):
    return text[s:e] in ("April", "May", "June", "August") and bool(
        re.search(r"(?i)\b(?:in|during|until|since|early|late|mid|last|next|\d{1,2}(?:st|nd|rd|th)?)[ -]$", text[max(0, s - 8):s]) or re.match(r",? \d", text[e:e + 3]))


def carries(value, type_):
    """Whether a finding is worth looking for in other files. A single common word is not, unless it is the client's own name."""
    return sum(c.isalnum() for c in value) > 2 and (type_ in ("CLIENT", "DOMAIN") or " " in value or not ordinary(value))


def client_words(name):
    """Quillmere, from Quillmere Yachts"""
    return [w for w in name.split() if len(w) >= 5 and w.casefold() not in ALL_WORDS | WEAK_ALIASES and w.isalpha()] if " " in name else []


def plain_letters(text):
    """T\u0456ll\u0435rman, T I L L E R M A N and Tillerman, all written the same way"""
    return re.sub(r"[\W_]+", "", text.translate(LOOKALIKES)).casefold()


def find_leaks(bare, hidden, alias_map):
    """Second, independent pass over the output: hidden values or new matches must not survive."""
    leaks = set()
    for item in hidden:
        value = item["value"]
        if len(value) < 3:
            continue
        if any(not just_a_word(item, bare, a, b) for a, b in occurrences(bare, value, item["type"])) or next(wrapped(bare, value), None):
            leaks.add(value)
        if base64.b64encode(value.encode()).decode().rstrip("=") in bare:
            leaks.add(f"{value} (base64)")
    for s, e, _, _, reason in list(regex_spans(bare)) + list(term_spans(bare, alias_map)):
        value = bare[s:e]
        if reason != NAME_GUESS and "\u2022" not in value and re.search(r"\w{2}", value):
            leaks.add(value)
    return sorted(leaks)


class Doc:
    """One checked text and what was found in it."""

    def __init__(self, text="", alias_map=None, items=None, spans=(), age=0):
        self.text, self.alias_map = text, alias_map or {}
        self.items = items or {}  # key -> finding shown in the review screen
        self.spans = spans        # (start, end, key)
        self.age = age            # how much the session knew when this was checked


def as_ip(value):
    """10[.]1[.]1[.]1, 10 . 1 . 1 . 1, 10-1-1-1, 167837953 and 0x0A010101 are all 10.1.1.1"""
    if re.fullmatch(r"0x[0-9a-fA-F]{8}|\d{8,10}", value):
        return ipaddress.IPv4Address(int(value, 0))
    if ":" not in value:
        value = re.sub(r"(?i)[^0-9a-zx*]*(?:\.|dot|-)[^0-9a-zx*]*", ".", value)
    return ipaddress.ip_address(re.sub(r"[xX*]$", "0", value))


def uncoded(token):
    """HOST_1 from K7M_HOST_1. Placeholders from before there were codes have none."""
    return re.sub(rf"^[A-Z0-9]+_(?=(?:{TOKEN_PREFIXES})_)", "", token)


class Session:
    """Placeholders and yes/no decisions for one engagement, shared by all its files. Lives in memory."""

    def __init__(self):
        self.alone = set()  # shortcut: not saved with a client, so names added after reopening may be linked again. Save it if that ever confuses an AI
        self.tokens = {}    # key -> token
        self.values = {}    # token -> real value
        self.known = {}     # key -> (value, type): hidden before, so always looked for again
        self.kept = set()   # keys the user said "keep visible"
        self.seen = {}      # key -> (value, type): found in a checked file, so looked for in the others too
        self.counts = {}
        self.nets = {}
        # starts every placeholder made in this run, so an old AI answer can't be filled in with today's data
        self.code = "".join(secrets.choice(c) for c in ("ACDEFHJKMNPRTUVWXY", "34679", "ACDEFHJKMNPRTUVWXY"))
        self.age = 0        # goes up whenever something new is hidden
        self.lock = threading.RLock()
        self.doc = Doc()    # the text scanned last

    text = property(lambda self: self.doc.text)
    items = property(lambda self: self.doc.items)
    spans = property(lambda self: self.doc.spans)

    def scan(self, text, client="", terms=(), added=()):
        self.doc = self.check(text, client, terms, added)
        return self.view()

    def check(self, *args):
        """Like check_steps, without the progress."""
        steps = self.check_steps(*args)
        while True:
            try:
                next(steps)
            except StopIteration as end:
                return end.value

    def check_steps(self, text, client="", terms=(), added=()):
        """Yields (share done, findings so far as (start, end, type)) and returns a Doc."""
        if len(text) > MAX_CHARS:
            raise ValueError(f"Too long: {MAX_CHARS:,} characters at most. Split it into parts.")
        text, model = normalize(text), []
        for start, piece in chunks(text):  # the slow part, and the part worth watching
            new = model_spans(piece)
            model += [(s + start, e + start, *rest) for s, e, *rest in new]
            quick = {(s + start, e + start, type_) for s, e, type_, *_ in (*new, *regex_spans(piece))}
            yield 0.7 * (start + len(piece)) / len(text), sorted(quick)
        with self.lock:
            found = self.detect(text, client, terms, added, model)
            self.learn(found[2])
            return Doc(*found, self.age)

    def learn(self, items):
        for key, item in items.items():
            if not (item["look"] or item["reason"] in (ODD_GUESS, "part of an address", "part of a name") or len(item["value"]) < 4
                    or key in self.kept or key in self.known or key in self.seen or not carries(item["value"], item["type"])):
                self.seen[key] = (item["value"], item["type"])
                self.age += 1
            if item["type"] == "CLIENT" and not item["look"] and key not in self.kept:
                for w in client_words(item["value"]):  # another file may only say /backup-acme.zip
                    if not {w.casefold()} & (self.kept | self.known.keys() | self.seen.keys()):
                        self.seen[w.casefold()] = (w, "CLIENT")
                        self.age += 1

    def missing(self, text, spans=()):
        """Is something from another file still uncovered in this text?"""
        covered = bytearray(len(text))
        for s, e, *_ in spans:
            covered[s:e] = b"\x01" * (e - s)
        return any(not all(covered[s:e]) for value, type_ in self.seen.values()
                   for s, e in (*occurrences(text, value, type_), *wrapped(text, value)))

    def detect(self, text, client="", terms=(), added=(), model=None):
        """Everything found in one text: (text, client names, items, spans)."""
        text = normalize(text)
        client, terms = normalize(client), [normalize(t) for t in terms]
        alias_map = aliases(client, terms)
        known = [v for v in self.known.values() if carries(*v)]

        found = list(regex_spans(text)) + list(term_spans(text, alias_map)) + list(encoded_spans(text, alias_map))
        found += [(s + start, e + start, *rest) for start, piece in chunks(text) for s, e, *rest in model_spans(piece)] if model is None else model
        found += odd_spans(text)
        columns = list(table_spans(text))
        found += columns
        self.alone |= {text[s:e].casefold() for s, e, *_, reason in columns if reason == PART_COLUMN}
        dated = bytearray(len(text))  # log times stay whole: the AI needs their order
        for m in re.finditer(LOG_TIME, text):
            dated[m.start():m.end()] = b"\x01" * (m.end() - m.start())
        found = [f for f in found if f[3] or not any(dated[f[0]:f[1]])]
        crossing, (flat, joins) = [], unwrap(text)
        if joins:  # a name cut in two by the end of a line
            extra = [f for f in regex_spans(flat) if f[4] == NAME_GUESS]
            for start, piece in chunks(flat):
                if any(start <= j < start + len(piece) for j in joins):
                    extra += [(s + start, e + start, *rest) for s, e, *rest in model_spans(piece)]
            first_names = {text[s:e].split()[0] for s, e, type_, *_ in found if type_ == "PERSON" and " " in text[s:e]}
            for s, e, type_, sure, reason in extra:
                words = flat[s:e].split()
                cut = next((j for j in joins if s < j < e), e)
                if " " in flat[s:cut].strip() and flat[cut:e].split()[:1] and flat[cut:e].split()[0] in first_names:
                    continue  # "... Rasmus Eikeland" and the next line starts with Aoife, who is somebody else
                if (any(s < j < e for j in joins) and len(words) <= 4 and not re.search(r"[\d,;]", flat[s:e])  # a heading run together is not a name
                        and all(w.casefold() not in SAFE_WORDS or w.casefold() in WORD_NAMES for w in words)):
                    crossing.append((" ".join(words), type_, sure, reason))
        for m in re.finditer(r"(\S*\d\.|\S*[A-Za-z0-9]-|[\w.+-]+@[\w-]+)\n[ \t]*(\w[\w.-]*)(?![\w.@-])", text):  # 10.77. / 3.15 and TV-LEDGER- / 0042
            whole, joint = m[1] + m[2], len(m[1])
            crossing += [(whole[s:e], type_, sure, reason) for s, e, type_, sure, reason in regex_spans(whole)
                         if s < joint < e and (type_ in ("IP", "HOST") or type_ == "DOMAIN" and re.fullmatch(r"[^@]+@[\w-]+", m[1]))]
        for m in re.finditer(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{8,})\n[ \t]*([0-9A-Fa-f]{2,})(?![0-9A-Fa-f])", text):  # a hash on two lines
            if len(m[1] + m[2]) in (32, 40, 56, 64, 96, 128):
                crossing.append((m[1] + m[2], "HASH", True, "hex hash"))
        for m in re.finditer(r"(?i)\b(?:key|password|passphrase|secret|token) is (?=\S*[\d-])(\S*[\w-])\n[ \t]*([\w-]*-\S*\w|\d\S*\w)(?![\w:=-])", text):
            crossing.append((m[1] + m[2], "SECRET", True, "labelled key"))
        for value, type_ in self.seen.values():
            found += [(s, e, type_, False, "found in another file") for s, e in occurrences(text, value, type_)]
        found += self._company(text, found)
        # "Ignatius Obi" is a person and no company, if there is an iobi
        words = {w.strip(".-") for w in re.findall(r"[\w.-]+", text.casefold())} | self.seen.keys() | self.known.keys()
        people = {v for v in {text[s:e] for s, e, type_, *_ in found if type_ in ("ORG", "LOCATION", "CUSTOM") and " " in text[s:e]} if any(u in words for u in usernames(v))}
        found = [(s, e, "PERSON" if type_ in ("ORG", "LOCATION", "CUSTOM") and text[s:e] in people else type_, *rest) for s, e, type_, *rest in found]
        # Halloran, once Marguerite Halloran is known
        surnames = {v.split()[-1].casefold() for v, type_ in [*((text[s:e], t) for s, e, t, *_ in found), *self.seen.values(), *known] if type_ == "PERSON" and " " in v}
        found = [(s, e, "PERSON" if type_ in ("ORG", "LOCATION") and rest[-1] == MODEL_GUESS and text[s:e].casefold() in surnames else type_, *rest) for s, e, type_, *rest in found]
        for s, e, type_, *rest in list(found):  # Carlisle, GB
            more = re.match(r",? ([A-Z]{2,3})\b(?![=:-])", text[e:e + 6]) if type_ == "LOCATION" else None
            if more and more[1] in REGIONS:
                found.append((s, e + more.end(), type_, *rest))
        found += self._lookalikes(text, found, alias_map)
        derived, found_names = {}, {w.title() for w in self.alone if w in WORDS and w not in SAFE_WORDS and w.isalpha()}  # Hope, from a list of employees
        for value, type_, reason in dict.fromkeys([(text[s:e], type_, reason) for s, e, type_, _, reason in found]
                                                  + [(*v, "found in another file") for v in (*self.seen.values(), *known)]):
            if type_ == "PERSON":
                first = value.split()[0].casefold() if " " in value else ""
                if reason == MODEL_GUESS or first in WORD_NAMES or len(value.split()) == 2 and any(w.casefold() not in ALL_WORDS for w in value.split()):
                    found_names |= {w for w in value.split() if w.istitle() and (w.casefold() in WORDS and w.casefold() not in SAFE_WORDS or w.casefold() == first and first in WORD_NAMES)}
                for v in person_variants(value):
                    derived[v] = ("USER" if v in usernames(value) else "PERSON", f"username or part of {value}")
            elif type_ == "DOMAIN":
                label = value.split(".")[0]
                if len(label) >= 4 and label.casefold() not in SAFE_WORDS | WEAK_ALIASES:
                    derived[label] = ("CLIENT", f"name from {value}")
            elif type_ == "CLIENT":
                for w in client_words(value):
                    derived.setdefault(w, ("CLIENT", f"word from {value}"))
        for value, (type_, reason) in derived.items():
            found += [(s, e, type_, False, reason) for s, e in occurrences(text, value, type_)]
            if type_ == "CLIENT" and len(value) >= 5:
                found += [(*m.span(), type_, False, reason) for m in re.finditer(rf"[\w-]*{re.escape(value)}[\w$-]*", text, re.I)]
        for name in found_names:  # "Hill" the person, not "hill" the word
            found += [(m.start(), m.end(), "PERSON", False, "part of a name") for m in re.finditer(rf"(?<!\w){re.escape(name)}(?!\w)", text)]
            found += [(*m.span(1), "PERSON", False, "part of a name")  # "ask bright, he knows"
                      for m in re.finditer(rf"\b(?:ask|tell|call|ping|email|cc|thanks|thx|hey|hi)\s+({re.escape(name.lower())})\b", text)]
        for value, type_, reason in [(normalize(a), "CUSTOM", "you marked this") for a in added] + [(*k, "hidden before") for k in known]:
            if value.strip():
                places = list(occurrences(text, value, type_))
                if not places and reason == "you marked this":  # part of a word
                    places = [m.span() for m in re.finditer(re.escape(value), text, re.I)]
                found += [(s, e, type_, True, reason) for s, e in places]
        # a name on the user's list keeps what it is, so the AI still knows a person from a server
        kind = {text[s:e].casefold(): type_ for s, e, type_, *_ in found if type_ in ("PERSON", "HOST", "DOMAIN", "LOCATION", "ORG")}
        found = [(s, e, kind.get(text[s:e].casefold(), type_) if reason == "on your list" else type_, sure, reason) for s, e, type_, sure, reason in found]
        # anything found once is hidden everywhere it appears
        distinct = {}
        for s, e, type_, sure, reason in found:
            generic = reason == "host under a domain" and (text[s:e].casefold() in GENERIC_HOSTS or ordinary(text[s:e]))
            if e - s >= 3 and not generic and reason != "part of a name":
                distinct[(text[s:e], type_, sure, reason)] = None
        for value, type_, sure, reason in distinct:  # once per value: big pastes repeat the same things
            found += [(a, b, type_, sure, reason) for a, b in occurrences(text, value, type_)]
        # "dana" from an email address must not cut "Dana Whitfield" in two
        full = sorted({(s, e) for s, e, type_, *_ in found if type_ in ("PERSON", "CLIENT") and " " in text[s:e] or type_ == "CLIENT" and re.search("[-_]", text[s:e])
                       or type_ == "USER" and re.search("[._-]", text[s:e])})
        starts, reach = [s for s, _ in full], list(accumulate((e for _, e in full), max))
        def inside(s, e):
            i = bisect.bisect_right(starts, s) - 1
            return i >= 0 and reach[i] >= e and any(a <= s and e <= b and e - s < b - a for a, b in full[max(0, i - 8):i + 1])
        short = {(s, e): sure for s, e, type_, sure, _ in found if type_ in PART_OF_NAME and inside(s, e)}
        certain = sorted(k for k, sure in short.items() if sure)
        def holds(s, e):
            i = bisect.bisect_left(certain, (s, 0))
            return i < len(certain) and certain[i][1] <= e
        found = list(dict.fromkeys((s, e, type_, sure or type_ in ("PERSON", "CLIENT", "USER") and holds(s, e), reason)
                                   for s, e, type_, sure, reason in found if (s, e) not in short or type_ not in PART_OF_NAME))

        found = [f for f in found if not a_month(text, f[0], f[1])]
        # 7700, known from a street address, must not cut a phone number in two
        whole = sorted({(s, e) for s, e, type_, _, reason in found if type_ in WHOLE and reason not in ("hidden before", "found in another file")})
        starts = [s for s, _ in whole]
        def cuts(s, e):
            i = bisect.bisect_right(starts, s) - 1
            return next(((a, b) for a, b in whole[max(0, i - 8):i + 1] if a <= s and e <= b and e - s < b - a), None)
        pieces = {f: at for f in found if (f[2] in PART_OF_NAME | WHOLE | {"CUSTOM"} or f[2] != "IP" and f[4] in ("hidden before", "found in another file"))
                  and f[4] != "you marked this" and (at := cuts(f[0], f[1]))}
        certain = {at for f, at in pieces.items() if f[3]}
        found = [(s, e, type_, sure or (s, e) in certain, reason) for s, e, type_, sure, reason in found if (s, e, type_, sure, reason) not in pieces]

        # Sure and longer findings claim characters first; a partly claimed guess keeps only its leftover.
        rank = {"you marked this": 0}
        soft = {NAME_GUESS, ODD_GUESS, MODEL_GUESS, "part of an address"}
        found.sort(key=lambda f: (rank.get(f[4], 1), f[4] in soft or f[4].startswith(("username or part of", "part of a name")),
                                  not f[3], -(f[1] - f[0]), f[4] == ODD_GUESS, f[4] in GENERIC_REASONS, f[4] == NAME_GUESS,
                                  f[2] not in SECRET_TYPES, f[2] != "CLIENT", f[0]))
        taken = bytearray(len(text))
        spans, items = [], {}

        def new_item(value, type_, sure, reason):
            return {"value": value, "type": type_, "sure": sure, "reason": reason, "count": 0, "look": False}

        also = [(a, "CLIENT", sure, reason) for a, (sure, reason) in alias_map.items() if "*" not in a]
        also += [(v, t, True, "hidden before") for v, t in known]
        also += [(v, t, False, "found in another file") for v, t in self.seen.values()]
        also += [(normalize(a), "CUSTOM", True, "you marked this") for a in added]
        for value, type_, sure, reason in [*distinct, *crossing, *also]:
            for s, e in wrapped(text, value):
                if not any(taken[s:e]):
                    taken[s:e] = b"\x01" * (e - s)
                    key = key_of(value, type_)
                    items.setdefault(key, new_item(value, type_, sure, reason))["count"] += 1
                    spans.append((s, e, key))
        for s, e, type_, sure, reason in found:
            i = s
            while i < e:
                if taken[i]:
                    i += 1
                    continue
                j = i
                while j < e and not taken[j]:
                    j += 1
                a, b = i, j
                i = j
                if (a, b) != (s, e):
                    while a < b and not text[a].isalnum():
                        a += 1
                    while b > a and not text[b - 1].isalnum():
                        b -= 1
                    a += len(re.match(r"(?:(?:at|of|and|the|in|from|for)\b\s*)*", text[a:b])[0])  # "Imelda" is taken from "Imelda at National Grid"
                    if b - a < 2 or all(w in SAFE_WORDS or len(w) == 1 for w in re.findall(r"\w+", text[a:b].casefold())) \
                            or (reason in GENERIC_REASONS or text[b:b + 1] == "=") and ordinary(text[a:b]):  # the "token" of token=abc
                        continue
                if a >= b or (type_ == "PHONE" and sum(c.isdigit() for c in text[a:b]) < 7):
                    continue
                taken[a:b] = b"\x01" * (b - a)
                key = key_of(text[a:b], type_)
                item = items.setdefault(key, new_item(text[a:b], type_, sure, reason))
                item["count"] += 1
                item["sure"] = item["sure"] or sure
                spans.append((a, b, key))
        # a trimmed leftover must be hidden everywhere too, or the leak check blocks the build
        for key, item in items.items():
            if len(item["value"]) < 3:
                continue
            for a, b in occurrences(text, item["value"], item["type"]):
                if not any(taken[a:b]) and not just_a_word(item, text, a, b):
                    taken[a:b] = b"\x01" * (b - a)
                    item["count"] += 1
                    spans.append((a, b, key))
        for s, e in look_spans(text):
            key = key_of(text[s:e], "CUSTOM")
            if any(taken[s:e]) or key in items and not items[key]["look"]:
                continue
            item = items.setdefault(key, new_item(text[s:e], "CUSTOM", False, "unusual, still visible"))
            item["look"] = True
            item["count"] += 1
            spans.append((s, e, key))
        return text, alias_map, items, sorted(spans)

    def _lookalikes(self, text, found, alias_map):
        """A known name written with Cyrillic letters or s p a c e d out."""
        odd = sorted((s, e) for s, e, *_, reason in found if reason in ("letters from two alphabets", "spaced-out letters"))
        runs = []
        for s, e in odd:
            if runs and text[runs[-1][1]:s] == " ":
                runs[-1][1] = e
            else:
                runs.append([s, e])
        names = {plain_letters(v): t for v, t in [*((a, "CLIENT") for a in alias_map), *self.seen.values(), *self.known.values(),
                                                  *((text[s:e], t) for s, e, t, *_ in found)] if t in ("CLIENT", "PERSON", "ORG")} if runs else {}
        return [(s, e, names[plain_letters(text[s:e])], True, "look-alike letters") for s, e in runs if plain_letters(text[s:e]) in names]

    def _company(self, text, found):
        """The client's full name, recognised by its domain, so that BLUEPEAK doesn't cut "Bluepeak Logistics" in two."""
        labels = {v.split(".")[0].casefold() for v in [text[s:e] for s, e, type_, *_ in found if type_ == "DOMAIN"]
                  + [v for v, t in (*self.known.values(), *self.seen.values()) if t == "DOMAIN"]}
        labels = {v for v in labels if len(v) >= 4 and v not in SAFE_WORDS | WEAK_ALIASES}
        own = {w.casefold() for v, t in (*self.known.values(), *self.seen.values()) if t == "CLIENT" for w in client_words(v)}
        for label in labels:  # bluepeaklogistics.com
            for m in re.finditer(r"(?<!\w)" + "[ -]?".join(map(re.escape, label)) + r"(?!\w)", text, re.I) if len(label) >= 6 else ():
                if " " in m.group() and all(w[0].isupper() or w[0].isdigit() for w in m.group().split()):
                    yield m.start(), m.end(), "CLIENT", True, "company name matching a domain"
        for s, e, type_, *_ in found:
            words = text[s:e].casefold().split()
            if type_ in ("ORG", "PERSON") and len(words) > 1 and words[0] in labels | own and not set(words[1:]) & (SAFE_WORDS - GENERIC_ORG_WORDS - WEAK_ALIASES):
                yield s, e, "CLIENT", True, "company name matching a domain"

    def view(self, doc=None):
        doc = doc or self.doc
        ids = {k: i for i, k in enumerate(doc.items)}
        segments, pos = [], 0
        for s, e, key in doc.spans:
            segments += [[doc.text[pos:s], None], [doc.text[s:e], ids[key]]]
            pos = e
        segments.append([doc.text[pos:], None])
        return {"segments": segments,
                "items": [dict(item, id=ids[k], kept=k in self.kept) for k, item in doc.items.items()]}

    def token_for(self, value, type_):
        with self.lock:
            key = key_of(value, type_)
            return self.tokens.get(key) or self._new_token(key, value, type_)

    def _new_token(self, key, value, type_):
        prefix, suffix = type_, ""
        if type_ == "IP":
            try:
                ip = as_ip(value)
                prefix = "IP_PRIV" if any(ip in net for net in PRIVATE_NETS if net.version == ip.version) else "IP_PUB"
                net = str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False))
                suffix = f"_NET{self.nets.setdefault(net, len(self.nets) + 1)}"
            except ValueError:
                pass
        token = self._linked(value, prefix)
        if not token:
            self.counts[prefix] = self.counts.get(prefix, 0) + 1
            token = f"{prefix}_{self.counts[prefix]}{suffix}"
        token = f"{self.code}_{token}"
        self.tokens[key], self.values[token] = token, value
        self.known[key] = (value, type_)
        self.age += 1
        return token

    def _linked(self, value, prefix):
        """"Dana" next to "Dana Whitfield" gets PERSON_1_FIRST, so the AI knows they are one person.
        The same goes for CORP next to corp.local."""
        if prefix not in ("PERSON", "CLIENT", "DOMAIN"):
            return None
        split = "." if prefix == "DOMAIN" else None
        words, found, names = value.casefold().split(split), set(), {uncoded(t): v for t, v in self.values.items()}
        if value.casefold() in self.alone:
            return None
        for name, other in names.items():
            if not name.startswith(prefix + "_"):
                continue
            if prefix == "PERSON" and other.casefold() in self.alone:
                continue  # a last name from a table of people says nothing about who else is called that
            theirs = other.casefold().split(split)
            short, long = sorted((words, theirs), key=len)
            if len(short) == 1 and len(long) > 1 and short[0] in (long[0], long[0] if split else long[-1]):
                part = "FULL" if long is words else "SHORT" if prefix != "PERSON" else "FIRST" if short[0] == long[0] else "LAST"
                found.add(f"{prefix}_{name.split('_')[1]}_{part}")
        if prefix == "CLIENT" and not found - names.keys():  # harrowgatecu and Harrowgate HQ next to Harrowgate Credit Union
            root = lambda v: next((w for w in [plain_letters(re.split(r"[\W_]+", v.strip())[0])] if len(w) >= 5 and w not in ALL_WORDS), None)
            initial = lambda v: plain_letters(v.split()[0][:1] + "".join(v.split()[1:])) if len(v.split()) > 1 else "\0"  # TVoss, from Tillerman Voss
            same = {name.split("_")[1] for name, other in names.items() if name.startswith("CLIENT_") and (
                plain_letters(value) == plain_letters(other) or initial(value) in plain_letters(other) or initial(other) in plain_letters(value) or (root(value) or "\0") in plain_letters(other) or (root(other) or "\0") in plain_letters(value))}
            if len(same) == 1:
                n, k = same.pop(), 2
                while f"CLIENT_{n}_FORM{k}" in names:
                    k += 1
                return f"CLIENT_{n}_FORM{k}"
        # two people called Dana: no way to tell which one, so it gets its own number
        return found.pop() if len(found) == 1 and not found & names.keys() else None

    def _worked_out(self, code, name):
        """PERSON_2_FIRST when only PERSON_2, the full name, was ever given out."""
        m = re.fullmatch(r"(PERSON_\d+)_(FIRST|LAST|FULL)", name)
        if not m or code not in self._codes():
            return None
        full = max((v for t, v in self.values.items() if re.fullmatch(rf"{m[1]}(?:_(?:{FORMS}))?", uncoded(t))), key=lambda v: len(v.split()), default="")
        words = full.split()
        if len(words) == 1 and m[2] == "FIRST":  # only the first name was ever known
            return full
        return None if len(words) < 2 else {"FIRST": words[0], "LAST": words[-1], "FULL": full}[m[2]]

    def _codes(self):
        return {t[:-len(uncoded(t))].rstrip("_") for t in self.values}

    def build(self, keep_ids=(), hide_ids=()):
        """The same as build_doc for the text scanned last, by item number."""
        keys = list(self.items)
        return self.build_doc(self.doc, {keys[i] for i in keep_ids}, {keys[i] for i in hide_ids})

    def build_doc(self, doc, keep=(), hide=(), by_hand=False):
        """keep: keys of findings to leave visible. hide: keys of second-look items to hide.
        Returns (safe_text, []) or (None, leaks): it refuses to give out a text that still leaks.
        by_hand: the user decides alone, so it only reports leaks, and nothing carries over to other files."""
        with self.lock:
            keep, hide = set(keep), set(hide)
            keep |= {k for k, item in doc.items.items() if item["look"]} - hide
            ignored = {k for k in keep if doc.items[k]["look"]}
            if not by_hand:
                self.kept = (self.kept - set(doc.items)) | (keep - ignored)
                for key in keep:
                    self.known.pop(key, None)
                    self.seen.pop(key, None)
            out, check, pos = [], [], 0  # check: the output with every token and every user-approved value blanked
            for s, e, key in doc.spans:
                if key in ignored:
                    continue
                gap, item = doc.text[pos:s], doc.items[key]
                out += [gap, doc.text[s:e] if key in keep else f"[{self.token_for(item['value'], item['type'])}]"]
                check += [gap, " \u2022 " if not by_hand or key not in keep else doc.text[s:e]]
                pos = e
            out.append(doc.text[pos:])
            check.append(doc.text[pos:])
            doc.age = self.age
        hidden = [item for key, item in doc.items.items() if key not in keep]
        leaks = find_leaks("".join(check), hidden, doc.alias_map)
        return (None, leaks) if leaks and not by_hand else ("".join(out), leaks)

    def restore(self, reply):
        """Returns (text, placeholders left alone). self.other: those of them from another run. self.loose: filled in, but worth a look."""
        unknown, loose, other, codes = set(), set(), set(), self._codes()

        def swap(m):
            token = re.sub(r"[ _-]+", "_", (m.group(2) or m.group(3)).replace("\\", "")).upper()
            name = uncoded(token)
            code = token[:-len(name)].rstrip("_")
            if name in ("HOST_0", "IP_PRIV_0_NET0"):  # the examples in our own instructions to the AI
                return m.group()
            value = self.values.get(token)
            if value is None:
                value = self._worked_out(code, name)
                if value is None:
                    unknown.add(m.group())
                    if code not in codes:
                        other.add(m.group())
                    return m.group()
                loose.add(token)
            if m.group(3):
                loose.add(token)  # filled in, but the user should look: it may not have been meant as a placeholder
            # a first name typed in lower case in chat notes comes back with its capital
            return value.capitalize() if name.startswith("PERSON_") and value.isalpha() and value.islower() else value

        # AI models like to escape underscores, drop brackets or change case
        # a backslash counts as markdown escaping only in the \[ \] pair, so CORP\[USER_1] keeps its slash
        code = r"(?:(?=[A-Za-z]{0,3}\d)[A-Za-z0-9]{2,4}\\?[ _-])?"
        rx = (rf"(\\)?\[\s*({code}(?i:{TOKEN_PREFIXES})(?:\\?[ _-](?i:PRIV|PUB))?(?:\\?[ _-](?i:NET)?\d+)+(?:\\?[ _-](?i:{FORMS}))?)\s*(?(1)\\)\]"
              rf"|\b((?:[A-Z]\d[A-Z]\\?_)?(?:{TOKEN_PREFIXES})(?:\\?_(?:PRIV|PUB))?(?:\\?_(?:NET)?\d+)+(?:\\?_(?:{FORMS}))?)\b")
        text = re.sub(rx, swap, reply)
        self.loose, self.other = sorted(loose), sorted(other)
        return text, sorted(unknown)

    def state(self):
        return [self.tokens, self.values, self.known, self.counts, self.nets, sorted(self.kept)]

    def set_state(self, state):
        self.tokens, self.values, known, self.counts, self.nets, kept = state
        self.known = {k: tuple(v) for k, v in known.items()}
        self.seen = {}
        self.age += 1
        self.kept = set(kept)

    def export(self, passphrase):
        return base64.b64encode(seal(self.state(), *new_key(passphrase))).decode()

    def load(self, blob, passphrase):
        try:
            raw = base64.b64decode(blob)
        except ValueError:
            raise ValueError("That is not a token map file.") from None
        self.set_state(unseal(raw, passphrase)[0])


def new_key(passphrase):
    if len(passphrase) < 12:
        raise ValueError("Use a passphrase of at least 12 characters.")
    salt = os.urandom(16)
    return salt, host.derive(passphrase, salt)


def seal(data, salt, key):
    nonce = os.urandom(12)
    return salt + nonce + host.encrypt(key, nonce, json.dumps(data).encode())


def unseal(raw, passphrase):
    """Returns (data, salt, key)."""
    key = host.derive(passphrase, raw[:16])
    try:
        return json.loads(host.decrypt(key, raw[16:28], raw[28:])), raw[:16], key
    except Exception:
        raise ValueError("Wrong passphrase, or the file is damaged.") from None


class Vault:
    """Saved clients: names, terms, token maps and keep decisions in one encrypted file."""

    def __init__(self, path):
        self.path, self.clients, self.lock = Path(path), None, None  # clients is None while locked

    def move(self, folder):
        """Takes the saved clients to another folder. A folder that already has some is used as it is."""
        folder = Path(folder)
        if not folder.is_dir():
            raise ValueError("That folder doesn't exist.")
        if self.path.parent.is_dir() and folder.samefile(self.path.parent):
            return "same"
        target = folder / self.path.name
        if target.is_file():
            self.path, self.clients, self.lock = target, None, None
            return "existing"
        old = [p for p in (self.path, *self.path.parent.glob("files-*.vault")) if p.is_file()]
        if any((folder / p.name).exists() for p in old):
            raise ValueError("That folder already has Redactor files in it. Pick another one.")
        done = []
        try:  # copy everything first, delete only when all of it arrived
            for p in old:
                self._swap(folder / p.name, p.read_bytes())
                done.append(folder / p.name)
        except OSError:
            for p in done:
                p.unlink(missing_ok=True)
            raise ValueError("Couldn't write to that folder. Nothing was moved.") from None
        for p in old:
            p.unlink(missing_ok=True)
        self.path = target  # shortcut: a second open window keeps the old place until restarted
        return "moved"

    def unlock(self, passphrase):
        if self.path.exists():
            self.clients, *self.lock = unseal(self.path.read_bytes(), passphrase)
        else:
            self.lock = new_key(passphrase)
            self.clients = {}
            self._write()

    def _need(self):
        if self.clients is None:
            raise ValueError("Unlock your saved clients first.")
        raw = self.path.read_bytes() if self.path.exists() else b""
        if raw[:16] == self.lock[0]:  # pick up what a second open window saved, instead of overwriting it
            self.clients = json.loads(host.decrypt(self.lock[1], raw[16:28], raw[28:]))

    def save(self, name, terms, state, files=None):
        """files: [(name, bytes)] to keep with this client, or None for no files."""
        self._need()
        name = name.strip()
        if not name:
            raise ValueError("Enter the client name first.")
        path = self._files(name)
        digest = files and hashlib.sha256(repr([(n, hashlib.sha256(d).digest()) for n, d in files]).encode()).hexdigest()
        if files and (self.clients.get(name, {}).get("files") != digest or not path.exists()):
            self._swap(path, seal([[n, base64.b64encode(d).decode()] for n, d in files], *self.lock))
        elif not files:
            path.unlink(missing_ok=True)
        self.clients[name] = {"terms": terms, "state": state, "files": digest or None}
        self._write()

    def load_files(self, name):
        path = self._files(name)
        if not path.exists():
            return []
        raw = path.read_bytes()
        try:
            return [(n, base64.b64decode(d)) for n, d in json.loads(host.decrypt(self.lock[1], raw[16:28], raw[28:]))]
        except Exception:
            raise ValueError("The files kept with this client are damaged. Delete the client to start again.") from None

    def _files(self, name):
        """The file name says nothing about the client."""
        return self.path.with_name("files-" + hashlib.blake2b(name.encode(), key=self.lock[1], digest_size=12).hexdigest() + ".vault")

    def delete(self, name):
        self._need()
        self.clients.pop(name, None)
        self._files(name).unlink(missing_ok=True)
        self._write()

    def _write(self):
        self._swap(self.path, seal(self.clients, *self.lock))

    @staticmethod
    def _swap(path, data):  # write aside, then swap, so a crash can't destroy the old file
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".tmp")
        with open(temp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
