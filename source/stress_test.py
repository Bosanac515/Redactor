"""Plant fake secrets in many report formats and count what gets through.
Run: python stress_test.py [rounds]      (all data is randomly generated)"""
import base64
import collections
import random
import string
import sys

from engine import Session

FIRST = ("Priya Marcus Elena Dmitri Aisha Kenji Olivia Carlos Ingrid Tunde Mei Rafael Sofia Liam Noor Hannah Viktor Zara "
         "Mateo Chloe Amara Jonas Leila Grace Will Mark May Hunter Rose Victor Ngozi Siobhan").split()
LAST = ("Raman Bell Petrova Okafor Tanaka Nguyen Alvarez Johansson Adeyemi Lin Costa Haddad Novak Fischer Iqbal Brooks Young "
        "Hill Page Banks Stone Rivers Cole Marsh Kowalski Obi Murphy").split()
WORD_A = "Northwind Cedar Bluepeak Harbor Ironwood Summit Prairie Vertex Lakeshore Granite Redfield Orchid Falcon Juniper".split()
WORD_B = "Traders Logistics Dynamics Foods Partners Manufacturing Capital Labs Freight Clinics Energy Mutual".split()


class World:
    """One fake client. Every method returns a value and records it as a secret."""

    def __init__(self, rng):
        self.r, self.secrets = rng, {}
        a, b = rng.choice(WORD_A), rng.choice(WORD_B)
        self.client = f"{a} {b}"
        self.slug = (a + b).lower()
        self.tld = rng.choice(["com", "org", "net", "io"])
        self.domain = f"{self.slug}.{self.tld}"
        self.netbios = a.upper()[:8]

    def keep(self, category, value):
        self.secrets[value] = category
        return value

    def rand(self, alphabet, n):
        return "".join(self.r.choice(alphabet) for _ in range(n))

    def name(self):
        return self.keep("person name", f"{self.r.choice(FIRST)} {self.r.choice(LAST)}")

    def user(self):
        f, l = self.r.choice(FIRST).lower(), self.r.choice(LAST).lower()
        return self.keep("username", self.r.choice([f[0] + l, f"{f}.{l}", f"svc_{self.rand(string.ascii_lowercase, 5)}", f"{l}{f[0]}{self.r.randint(1, 99)}"]))

    def password(self):
        return self.keep("password", self.r.choice([
            self.r.choice(["Summer", "Winter", "Spring", "Autumn", "Welcome"]) + str(self.r.randint(2019, 2027)) + self.r.choice("!#$*"),
            self.rand(string.ascii_letters + string.digits, 12),
            self.rand(string.ascii_lowercase, 9),
            self.rand(string.ascii_letters + string.digits + "!@#$%^*_-", 16)]))

    def private_ip(self):
        r = self.r.randint
        return self.keep("private IP", self.r.choice([f"10.{r(0,254)}.{r(0,254)}.{r(1,254)}", f"192.168.{r(0,254)}.{r(1,254)}", f"172.{r(16,31)}.{r(0,254)}.{r(1,254)}"]))

    def public_ip(self):
        r = self.r.randint
        return self.keep("public IP", f"{r(20,99)}.{r(1,254)}.{r(1,254)}.{r(1,254)}")

    def ipv6(self):
        h = lambda: self.rand("0123456789abcdef", 4)
        return self.keep("IPv6", self.r.choice([f"fe80::{h()}:{h()}:{h()}:{h()}", f"2001:db8:{h()}::{h()}", f"fd00:{h()}:{h()}::1"]))

    def mac(self):
        return self.keep("MAC", self.r.choice(":-").join(self.rand("0123456789ABCDEF", 2) for _ in range(6)))

    def host(self):
        return self.keep("hostname", self.r.choice([
            f"{self.netbios[:3]}-{self.r.choice(['DC', 'SQL', 'WEB', 'FS'])}{self.r.randint(1, 99):02d}",
            f"{self.r.choice(['DC', 'SRV', 'APP'])}{self.r.randint(1, 99):02d}",
            f"DESKTOP-{self.rand(string.ascii_uppercase + string.digits, 7)}"]))

    def fqdn(self):
        label = self.r.choice(["vpn", "mail", "intranet", "portal", "dev-api", "gitlab", "owa"])
        return self.keep("domain", f"{label}.{self.domain}")

    def internal_fqdn(self):
        return self.keep("domain", f"{self.host().lower()}.corp.{self.slug}.local")

    def email(self):
        return self.keep("email", f"{self.r.choice(FIRST).lower()}.{self.r.choice(LAST).lower()}@{self.domain}")

    def nt(self):
        return self.keep("hash", self.rand("0123456789abcdef", 32))

    def sha(self):
        return self.keep("hash", self.rand("0123456789abcdef", self.r.choice([40, 64])))

    def api_key(self):
        return self.keep("API key", self.r.choice([
            "AKIA" + self.rand(string.ascii_uppercase + string.digits, 16),
            "ghp_" + self.rand(string.ascii_letters + string.digits, 36),
            "sk-" + self.rand(string.ascii_letters + string.digits, 40)]))

    def jwt(self):
        part = lambda n: self.rand(string.ascii_letters + string.digits + "_-", n)
        return self.keep("JWT", f"eyJ{part(20)}.eyJ{part(40)}.{part(43)}")

    def phone(self):
        r = self.r.randint
        return self.keep("phone", self.r.choice(["({}) {}-{:04d}", "{}-{}-{:04d}", "{}.{}.{:04d}", "+1 {} {} {:04d}"]).format(r(212, 989), r(200, 989), r(0, 9999)))

    def ssn(self):
        r = self.r.randint
        return self.keep("SSN", f"{r(100, 665)}-{r(10, 99)}-{r(1000, 9999)}")

    def share(self):
        return self.keep("share name", self.r.choice(["Payroll", "HRDocs", "Finance$", "Backups", "Legal"]) + str(self.r.randint(1, 9)))


# Formats used while developing fixes.
TUNING = [
    lambda w: f"Tester {w.name()} met with {w.name()} on Monday. The {w.client} portal at https://{w.fqdn()}/login is exposed.",
    lambda w: f"Nmap scan report for {w.internal_fqdn()} ({w.private_ip()})\nMAC Address: {w.mac()} (Dell)\n445/tcp open microsoft-ds",
    lambda w: f"SMB  {w.private_ip()}  445  {w.host()}  [+] {w.netbios}\\{w.user()}:{w.password()} (Pwn3d!)",
    lambda w: f"{w.netbios}\\{w.user()}:{w.r.randint(1100, 9999)}:aad3b435b51404eeaad3b435b51404ee:{w.nt()}:::",
    lambda w: f"GET /api/users HTTP/1.1\nHost: {w.fqdn()}\nAuthorization: Bearer {w.jwt()}\nX-Forwarded-For: {w.public_ip()}",
    lambda w: f"   IPv4 Address. . . : {w.private_ip()}(Preferred)\n   Link-local IPv6 . : {w.ipv6()}%12\n   Host Name . . . . : {w.host()}",
    lambda w: f"dn: CN={w.name()},OU=Staff,DC={w.slug},DC={w.tld}\nsAMAccountName: {w.user()}\nmail: {w.email()}",
    lambda w: f'{{"username": "{w.user()}", "password": "{w.password()}", "last_ip": "{w.public_ip()}"}}',
    lambda w: f"DB_PASSWORD={w.password()}\nAPI_KEY={w.api_key()}\nDB_HOST={w.internal_fqdn()}",
    lambda w: f"curl -u {w.user()}:{w.password()} https://{w.fqdn()}/admin",
    lambda w: f"Contact {w.name()} at {w.phone()} or {w.email()}. SSN on file: {w.ssn()}.",
    lambda w: f"smbclient \\\\\\\\{w.host()}\\\\{w.share()} -U {w.user()}%{w.password()}",
]

# Second set: first run of these scored 84%, then fixes were made.
HELD_OUT = [
    lambda w: f"ssh {w.user()}@{w.private_ip()}\nsshpass -p '{w.password()}' scp dump.sql {w.user()}@{w.internal_fqdn()}:/tmp/",
    lambda w: f"postgres://{w.user()}:{w.password()}@{w.internal_fqdn()}:5432/prod",
    lambda w: f'<add key="ServiceAccount" value="{w.netbios}\\{w.user()}" />\n<add key="ServicePassword" value="{w.password()}" />',
    lambda w: f"[445][smb] host: {w.private_ip()}   login: {w.user()}   password: {w.password()}",
    lambda w: f"net user {w.user()} {w.password()} /add /domain",
    lambda w: f"evil-winrm -i {w.private_ip()} -u {w.user()} -H {w.nt()}",
    lambda w: f'"10180","High","{w.public_ip()}","tcp","443","{w.fqdn()}","SHA1 fingerprint {w.sha()}"',
    lambda w: f"hi team, {w.name()} says the box at {w.private_ip()} still uses {w.password()} as the admin pw",
    lambda w: f"export AWS_ACCESS_KEY_ID={w.api_key()}\n# owner: {w.name()} <{w.email()}>",
    lambda w: f"| {w.host()} | {w.private_ip()} | {w.mac()} | {w.name()} | {w.phone()} |",
    lambda w: f"secretsdump.py {w.netbios}/{w.user()}:{w.password()}@{w.private_ip()}",
    lambda w: f"Kerberoastable: {w.user()} (MSSQLSvc/{w.internal_fqdn()}:1433)",
]


# Third set: written after the first two were passing.
UNSEEN = [
    lambda w: f"[*] [SMBv2] NTLMv2-SSP Client   : {w.private_ip()}\n[*] [SMBv2] NTLMv2-SSP Username : {w.netbios}\\{w.user()}\n[*] LLMNR poisoned answer sent to {w.private_ip()} for name {w.host()}",
    lambda w: f"  * Username : {w.user()}\n  * Domain   : {w.netbios}\n  * NTLM     : {w.nt()}\n  * Password : {w.password()}",
    lambda w: f'{w.public_ip()} - {w.user()} [22/Dec/2026:10:11:12 +0000] "GET /reports?id=7 HTTP/1.1" 200 512 "https://{w.fqdn()}/"',
    lambda w: f"Host jump\n  HostName {w.internal_fqdn()}\n  User {w.user()}\n  # pw is {w.password()}",
    lambda w: f"services:\n  db:\n    environment:\n      POSTGRES_USER: {w.user()}\n      POSTGRES_PASSWORD: {w.password()}\n    extra_hosts: ['api:{w.private_ip()}']",
    lambda w: f"email,clicked,submitted\n{w.email()},yes,{w.password()}\n{w.email()},no,",
    lambda w: f"Vishing call 3: reached {w.name()} on {w.phone()}; they read out their password ({w.password()}) without verifying me.",
    lambda w: f"ftp> open {w.private_ip()}\nName: {w.user()}\n331 Password required\nftp> ! echo {w.password()}",
    lambda w: f"<Data Name='TargetUserName'>{w.user()}</Data><Data Name='IpAddress'>{w.private_ip()}</Data><Data Name='WorkstationName'>{w.host()}</Data>",
    lambda w: f"iso.3.6.1.2.1.1.4.0 = STRING: \"{w.name()} <{w.email()}>\"\niso.3.6.1.2.1.1.5.0 = STRING: \"{w.host()}\"",
    lambda w: f"yo the creds are {w.user()} / {w.password()} on {w.private_ip()}",
    lambda w: f"Jenkins > Credentials: id=deploy, user={w.user()}, secret={w.api_key()}, node {w.ipv6()}",
]


class World2(World):
    """Different names, passwords, usernames and hostnames from the ones used while fixing earlier misses."""
    first = ("Anneliese Bjorn Chidi Darnell Eun-ji Fatima Giancarlo Hamish Ishaan Jiahui Katarzyna Lakshmi Mohammed Nadia Oisin "
             "Pilar Qiang Rosalind Sanjay Thandiwe Ulrich Violet Wendell Xiomara Yusuf Zbigniew Reed Joy Grant Summer").split()
    last = ("Abernathy Bergstrom Chowdhury D'Angelo Eriksson Fitzgerald Gutierrez Hassan Ibrahim Jankowski Krishnamurthy Lindqvist "
            "Mbeki Nakamura O'Connor Papadopoulos Quigley Rosenberg Srinivasan Thompson Ueda Vasquez Whitaker Xu Yilmaz Zhang "
            "Woods Frost Field Cross").split()

    def __init__(self, rng):
        super().__init__(rng)
        a = rng.choice("Meridian Keystone Silverline Oakhurst Tidewater Copperfield Brightwell Stonebridge Riverton Evergreen".split())
        b = rng.choice("Bank Hospital Schools Insurance Pharma Utilities Retail Aerospace Credit Union".split())
        self.client, self.slug, self.netbios = f"{a} {b}", (a + b).lower(), a.upper()[:10]
        self.domain = f"{self.slug}.{self.tld}"

    def name(self):
        return self.keep("person name", f"{self.r.choice(self.first)} {self.r.choice(self.last)}")

    def user(self):
        f = self.r.choice(self.first).lower().replace("-", "")
        l = self.r.choice(self.last).lower().replace("'", "")
        return self.keep("username", self.r.choice([f"{l}.{f}", f"{f}{l[0]}", f"{f[0]}{l}-adm", f"{f}_{l}", f"EMP{self.r.randint(10000, 99999)}",
                                                    f"sa-{self.r.choice(['sql', 'web', 'backup'])}{self.r.randint(1, 9)}", f"{l}{f[:2]}"]))

    def password(self):
        words = "correct horse battery staple purple monkey coffee dragon sunshine football mustang shadow".split()
        w = lambda: self.r.choice(words)
        return self.keep("password", self.r.choice([
            f"{w()}-{w()}-{w()}-{self.r.randint(10, 99)}", f"{w().title()}{w().title()}{self.r.randint(1, 999)}", f"P@{w()}{self.r.randint(1, 99)}!",
            f"{w()}{self.r.randint(100, 9999)}", self.rand(string.ascii_letters + string.digits + "!#$%&*+=?", 14), f"{w().title()}!{w()}!{self.r.randint(1, 9)}"]))

    def host(self):
        n = self.r.randint(1, 30)
        return self.keep("hostname", self.r.choice([f"CHI-PRD-APP{n:02d}", f"{self.netbios[:4]}PRN{n:02d}", f"hq-files{n}", f"ny1esx{n:02d}",
                                                    f"WIN-{self.rand(string.ascii_uppercase + string.digits, 11)}", f"citrix-gw{n}"]))

    def phone(self):
        r = self.r.randint
        return self.keep("phone", self.r.choice([f"+44 20 7{r(100, 999)} {r(1000, 9999)}", f"+49 30 {r(1000000, 9999999)}", f"1-{r(212, 989)}-{r(200, 989)}-{r(1000, 9999)}",
                                                 f"({r(212, 989)}){r(200, 989)}-{r(1000, 9999)}", f"{r(212, 989)}{r(200, 989)}{r(1000, 9999)}"]))


FOURTH = [
    lambda w: f"$ hydra -L users.txt -p '{w.password()}' {w.private_ip()} ssh\n[22][ssh] host: {w.private_ip()} login: {w.user()} password: {w.password()}",
    lambda w: f"msf6 > set RHOSTS {w.private_ip()}\nRHOSTS => {w.private_ip()}\nmsf6 > set SMBUser {w.user()}\nmsf6 > set SMBPass {w.password()}",
    lambda w: f"Interviewed {w.name()} (Help Desk) and {w.name()} (CISO). {w.name()} approved the test by phone from {w.phone()}.",
    lambda w: f"meterpreter > sysinfo\nComputer        : {w.host()}\nDomain          : {w.netbios}\nLogged On Users : 4",
    lambda w: f"kerberos::list\nClient Name: {w.user()} @ {w.slug.upper()}.LOCAL\nServer Name: cifs/{w.host()}.{w.slug}.local @ {w.slug.upper()}.LOCAL",
    lambda w: f"From: {w.name()} <{w.email()}>\nTo: {w.name()} <{w.email()}>\nSubject: VPN reset\nHi, my new password is {w.password()} thanks",
    lambda w: f"uid={w.user()},ou=people,dc={w.slug},dc={w.tld}\ngivenName: {w.name()}\ntelephoneNumber: {w.phone()}\nuserPassword: {w.password()}",
    lambda w: f"{w.user()}:x:1001:1001:{w.name()}:/home/shared:/bin/bash",
    lambda w: f"Interface: {w.private_ip()} --- 0x7\n  Internet Address      Physical Address\n  {w.private_ip()}   {w.mac()}   dynamic",
    lambda w: f"version: '3'\nservices:\n  app:\n    environment:\n      - DB_USER={w.user()}\n      - DB_PASS={w.password()}\n      - JWT_SECRET={w.sha()}",
    lambda w: f"The help desk reset the account {w.user()} to {w.password()} after I claimed to be {w.name()}.",
    lambda w: f"certipy find -u {w.user()}@{w.domain} -p '{w.password()}' -dc-ip {w.private_ip()}\nCA Name: {w.slug}-CA",
    lambda w: f"Set-Cookie: auth={w.rand('abcdef0123456789', 24)}; Domain={w.domain}\nLocation: https://{w.fqdn()}/sso?user={w.user()}&ip={w.public_ip()}",
    lambda w: f"$ cat /etc/hosts\n127.0.0.1 localhost\n{w.private_ip()} {w.host()} {w.internal_fqdn()}",
    lambda w: f"Event 4624: An account was successfully logged on.\n  Account Name:  {w.user()}\n  Workstation Name: {w.host()}\n  Source Network Address: {w.private_ip()}",
    lambda w: f"Password spraying with {w.password()} gave access to {w.user()}, {w.user()} and {w.user()} on {w.host()}.",
]


class World3(World2):
    """Written last, for one honest score."""
    first = ("Abimbola Beatriz Casimir Delphine Emre Fenna Gwyneth Hiroshi Imani Joaquin Kwabena Ludmila Maximilian Nkechi Ottavio "
             "Parisa Quentin Roisin Svetlana Tomasz Uchenna Valentina Wanjiru Yevgeny Zoltan Faith Dale Ruby Clay").split()
    last = ("Achterberg Bhattacharya Czarnecki Dimitriou Engstrom Faulkner Grzywacz Hallström Ivanovich Juarez Kavanagh Lefebvre "
            "Moreau Ndlovu Oyelaran Pfeiffer Rasmussen Szabo Tesfaye Uzun Villanueva Wojcik Yamamoto Zielinski Banks Waters Green Walker").split()

    def __init__(self, rng):
        super().__init__(rng)
        a, b = rng.choice("Aldermoor Baywatch Castlegate Dunmore Eastvale Foxglove Greywater Holloway".split()), rng.choice("Airways Motors Telecom Grocers Dental Realty Shipping Brewing".split())
        self.client, self.slug, self.netbios = f"{a} {b}", (a + b).lower(), (a[:4] + b[:3]).upper()
        self.domain = f"{self.slug}.{self.tld}"

    def user(self):
        f, l = self.r.choice(self.first).lower(), normalize_ascii(self.r.choice(self.last).lower())
        return self.keep("username", self.r.choice([f"{l}{f[0]}", f"{f[:3]}{l[:3]}", f"t0-{f[0]}{l}", f"{f}.{l}.ext", f"c{self.r.randint(100000, 999999)}",
                                                    f"{l}-{f[0]}", f"app_{l[:5]}_prod"]))

    def password(self):
        c, d = self.r.choice(["Packers", "Hawkeyes", "Cyclones", "Bella", "Rocky", "Tigger", "Iloveyou", "Qwerty", "Letmein"]), self.r.randint
        return self.keep("password", self.r.choice([f"{c}{d(1, 99)}", f"{c}@{d(1950, 2020)}", f"{c.lower()}{c.lower()}{d(1, 9)}", f"{d(1, 12):02d}{c}{d(10, 99)}!",
                                                    f"{self.r.choice(['Monday', 'October', 'Iowa', 'Company'])}{d(1, 31)}{self.r.choice('.!$')}",
                                                    self.rand(string.ascii_uppercase + string.digits, 10), self.rand(string.ascii_lowercase + "0123456789!-_", 13)]))

    def host(self):
        n = self.r.randint(1, 99)
        return self.keep("hostname", self.r.choice([f"{self.netbios}-NB{n:03d}", f"vm-{self.r.choice(['erp', 'wsus', 'jump'])}-{n:02d}", f"DSM{n:02d}SRV{n % 9}", f"printer-floor{n % 9}", f"k8s-node-{n}"]))

    def phone(self):
        r = self.r.randint
        return self.keep("phone", self.r.choice([f"{r(212, 989)}/{r(200, 989)}-{r(1000, 9999)}", f"+91 {r(70000, 99999)} {r(10000, 99999)}", f"0{r(20, 99)} {r(1000, 9999)} {r(1000, 9999)}",
                                                 f"{r(212, 989)} {r(200, 989)} {r(1000, 9999)}"]))


def normalize_ascii(text):
    return text.encode("ascii", "ignore").decode()


FIFTH = [
    lambda w: f"PS C:\\> Get-ADUser {w.user()} -Properties *\nDisplayName : {w.name()}\nHomeDirectory : \\\\{w.host()}\\home$\nOfficePhone : {w.phone()}",
    lambda w: f"beacon> make_token {w.netbios}\\{w.user()} {w.password()}\nbeacon> jump psexec64 {w.host()} smb",
    lambda w: f"I spoke with {w.name()} on {w.phone()} and she gave me her password, which is {w.password()}, right away.",
    lambda w: f"rpcclient $> queryuser 0x451\n\tUser Name   :\t{w.user()}\n\tFull Name   :\t{w.name()}\n\tHome Drive  :\t\\\\{w.host()}\\{w.share()}",
    lambda w: f"HTTP/1.1 302 Found\nServer: Microsoft-IIS/10.0\nX-Backend: {w.host()}\nLocation: https://{w.fqdn()}/reset?email={w.email()}&token={w.rand('abcdefABCDEF0123456789', 32)}",
    lambda w: f"id,username,password_hash,last_login_ip\n1,{w.user()},{w.nt()},{w.public_ip()}\n2,{w.user()},{w.nt()},{w.public_ip()}",
    lambda w: f"[+] Valid credentials found - {w.user()}:{w.password()}\n[+] {w.private_ip()} is a domain controller ({w.internal_fqdn()})",
    lambda w: f"SELECT * FROM users WHERE email='{w.email()}' -- returned {w.name()}, {w.phone()}, SSN {w.ssn()}",
    lambda w: f"Dear {w.name()},\nWe found that {w.host()} ({w.private_ip()}) accepts the default login {w.user()} with {w.password()}.\nRegards,\n{w.name()}",
    lambda w: f"snmpwalk -v2c -c {w.password()} {w.private_ip()} sysName\nSNMPv2-MIB::sysName.0 = STRING: {w.host()}",
    lambda w: f"kubectl get secret db -o yaml\ndata:\n  username: {base64.b64encode(w.user().encode()).decode()}\n  password: {base64.b64encode(w.password().encode()).decode()}\nhost {w.host()}",
    lambda w: f"  {w.user():<20} {w.password():<24} {w.private_ip()}\n  {w.user():<20} {w.password():<24} {w.private_ip()}",
    lambda w: f"The domain admin {w.user()} was logged in to {w.host()}. We dumped the hash {w.nt()} and passed it to {w.private_ip()}.",
    lambda w: f"arp -a\n? ({w.private_ip()}) at {w.mac()} [ether] on eth0\n{w.host()} ({w.private_ip()}) at {w.mac()} [ether] on eth0",
]


SIXTH = [
    lambda w: f"sekurlsa::logonpasswords\n\t * Username : {w.user()}\n\t * Domain   : {w.netbios}\n\t * Password : {w.password()}\n\t * NTLM     : {w.nt()}",
    lambda w: f"Caller claimed to be {w.name()} from IT. Target ({w.name()}, {w.phone()}) shared {w.password()} and clicked https://{w.fqdn()}/mfa.",
    lambda w: f"ldapsearch -x -H ldap://{w.private_ip()} -D '{w.user()}@{w.domain}' -w '{w.password()}' -b 'dc={w.slug},dc={w.tld}'",
    lambda w: f"<connectionStrings><add name='Main' connectionString='Server={w.host()};Database=hr;Uid={w.user()};Pwd={w.password()};'/></connectionStrings>",
    lambda w: f"reg query HKLM\\SOFTWARE\\Winlogon\n    DefaultUserName    REG_SZ    {w.user()}\n    DefaultPassword    REG_SZ    {w.password()}",
    lambda w: f"Share         Permissions\n{w.share()}      READ,WRITE    \\\\{w.host()}\\{w.share()}\nFound creds.txt: {w.user()} {w.password()}",
    lambda w: f"wfuzz hit: 200 https://{w.fqdn()}/users/{w.user()}/profile\nFull name {w.name()}, mobile {w.phone()}, office {w.email()}",
    lambda w: f"Evidence 4.2: logged into {w.host()} ({w.private_ip()}) as {w.user()} using {w.password()}. Owner: {w.name()}.",
    lambda w: f"openvpn --config corp.ovpn\nEnter Auth Username: {w.user()}\nEnter Auth Password: {w.password()}\nTCP connection established with [AF_INET]{w.public_ip()}:1194",
    lambda w: f"aws configure\nAWS Access Key ID [None]: {w.api_key()}\nDefault region: us-east-1\narn:aws:iam::{w.keep('account ID', w.rand('123456789', 12))}:user/{w.user()}",
]


SEVENTH = [
    lambda w: f"PUT /api/v1/customers/{w.user()}/settings HTTP/2\nhost: {w.fqdn()}\nx-api-key: {w.api_key()}\nx-real-ip: {w.public_ip()}",
    lambda w: f"git clone https://{w.user()}:{w.api_key()}@git.{w.domain}/infra/{w.host()}.git",
    lambda w: f"Nessus: {w.host()} / {w.private_ip()} / MAC {w.mac()} / Owner {w.name()} / {w.phone()}",
    lambda w: f"Impersonated {w.name()} and asked {w.name()} to read back the code. She said her login is {w.user()} and the password is {w.password()}.",
    lambda w: f"$ sqlmap -u 'https://{w.fqdn()}/item?id=1' --dump\n| 1 | {w.user()} | {w.nt()} | {w.email()} |\n| 2 | {w.user()} | {w.password()} | {w.email()} |",
    lambda w: f"az storage account: {w.slug}{w.r.randint(10, 99)}.blob.core.windows.net\nAccountKey={w.keep('API key', w.rand(string.ascii_letters + string.digits, 86))}==",
    lambda w: f"BEGIN:VCARD\nFN:{w.name()}\nTEL:{w.phone()}\nEMAIL:{w.email()}\nEND:VCARD",
    lambda w: f"crontab: 0 3 * * * /opt/backup.sh --user {w.user()} --pass {w.password()} --target {w.host()}",
    lambda w: f"runas /user:{w.netbios}\\{w.user()} cmd.exe\nEnter the password for {w.netbios}\\{w.user()}: {w.password()}",
    lambda w: f"tcpdump: IP {w.private_ip()}.49822 > {w.public_ip()}.443: Flags [S]\nftp: USER {w.user()}\nftp: PASS {w.password()}",
    lambda w: f"Wireless: SSID {w.netbios}-Staff, key {w.password()}, seen from the parking lot. Badge belonged to {w.name()}.",
    lambda w: f"Object {w.sha()} pushed by {w.name()} <{w.email()}>\nremote: deploy to {w.internal_fqdn()} ok",
]


EIGHTH = [
    lambda w: f"[proxychains] Dynamic chain ... {w.private_ip()}:1080 ... {w.private_ip()}:445 ... OK\nImpacket v0.12.0\n[*] Requesting shares on {w.host()}.....\n[*] Found writable share {w.share()}",
    lambda w: f"Lead tester: {w.name()}\nPoint of contact: {w.name()} ({w.email()}, {w.phone()})\nIn scope: {w.public_ip()}/32, {w.fqdn()}",
    lambda w: f"john --show hashes.txt\n{w.user()}:{w.password()}:1104:aad3b435b51404eeaad3b435b51404ee:{w.nt()}:::\n1 password hash cracked, 0 left",
    lambda w: f"Set-ADAccountPassword -Identity {w.user()} -NewPassword (ConvertTo-SecureString '{w.password()}' -AsPlainText -Force) -Server {w.host()}",
    lambda w: f"Voicemail greeting confirmed the employee is {w.name()}. Pretext: ticket for laptop {w.host()}. She typed {w.password()} into the fake portal at {w.public_ip()}.",
    lambda w: f"docker run -e MYSQL_ROOT_PASSWORD={w.password()} -e MYSQL_USER={w.user()} --add-host db:{w.private_ip()} app",
    lambda w: f"SMTP banner: 220 {w.fqdn()} ESMTP\nVRFY {w.user()}\n252 2.0.0 {w.user()}\nRCPT TO:<{w.email()}>",
    lambda w: f"BloodHound: {w.user().upper()}@{w.slug.upper()}.LOCAL has GenericAll over {w.host()}.{w.slug.upper()}.LOCAL",
    lambda w: f"{{'ip': '{w.public_ip()}', 'hostnames': ['{w.fqdn()}'], 'org': '{w.client}', 'mac': '{w.mac()}', 'admin': '{w.name()}'}}",
    lambda w: f"Responder: [HTTP] Basic Client   : {w.private_ip()}\n[HTTP] Basic Username : {w.user()}\n[HTTP] Basic Password : {w.password()}",
]


def run(templates, rounds, seed, list_staff=False, world=World):
    """Returns (planted, leaked per category, examples, blocked builds, round-trip failures).
    A secret counts as leaked if nobody clicks anything; "unflagged" ones are missed by the second look too."""
    planted, leaked, examples = collections.Counter(), collections.Counter(), collections.defaultdict(list)
    blocked = broken = 0
    for i in range(rounds):
        for t, template in enumerate(templates):
            w = world(random.Random(f"{seed}-{i}-{t}"))
            text = template(w)
            s = Session()
            staff = [v for v, c in w.secrets.items() if c == "person name"] if list_staff else []
            view = s.scan(text, client=w.client, terms=[w.domain] + staff)
            looks = [item["value"].casefold() for item in view["items"] if item["look"]]
            safe, blockers = s.build()
            if safe is None:  # refused to output: not a leak, but the user has to fix it by hand
                blocked += 1
                examples["BLOCKED"].append((text, blockers))
                continue
            restored, unknown = s.restore(safe)
            if unknown or restored.casefold() != s.text.casefold():
                broken += 1
                examples["ROUNDTRIP"].append((text, restored))
            for value, category in w.secrets.items():
                if value in text:
                    planted[category] += 1
                    if value.casefold() in safe.casefold():
                        leaked[category] += 1
                        if not any(p in value.casefold() or value.casefold() in p for p in looks):
                            leaked["unflagged"] += 1
                        examples[category].append((value, safe))
    return planted, leaked, examples, blocked, broken


def report(title, result, show=0):
    planted, leaked, examples, blocked, broken = result
    unflagged = leaked.pop("unflagged", 0)
    total, missed = sum(planted.values()), sum(leaked.values())
    print(f"\n== {title}: {total - missed}/{total} secrets hidden ({100 * (total - missed) / total:.2f}%), "
          f"{unflagged} missed by the second look too, {blocked} builds blocked, {broken} restore mismatches")
    for category, n in leaked.most_common():
        print(f"   {category}: {n}/{planted[category]} leaked")
    for category, found in examples.items():
        for item in found[:show]:
            print(f"   e.g. {category}: {item!r}"[:420])


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a.isdigit()]
    rounds = int(args[0]) if args else 50
    show = 2 if "--show" in sys.argv else 0
    report("tuning formats", run(TUNING, rounds, 1), show)
    report("held-out formats", run(HELD_OUT, rounds, 2), show)
    report("held-out, staff names listed", run(HELD_OUT, rounds, 3, list_staff=True))
    report("third set", run(UNSEEN, rounds, 4), show)
    report("fourth set, new names and passwords", run(FOURTH, rounds, 5, world=World2), show)
    report("fifth set, written last", run(FIFTH, rounds, 6, world=World3), show)
    report("sixth set", run(SIXTH, rounds, 7, world=World3), show)
    report("seventh set", run(SEVENTH, rounds, 9, world=World3), show)
    report("eighth set", run(EIGHTH, rounds, 10, world=World3), show)
    report("every format with the newest names", run(TUNING + HELD_OUT + UNSEEN + FOURTH + FIFTH + SIXTH + SEVENTH + EIGHTH, max(rounds // 4, 1), 8, world=World3), show)
