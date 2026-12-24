"""Run: python test_engine.py   (all data below is made up)"""
import base64
import tempfile
import time

import numpy as np

import core
import host
import host as host_module
import check_samples

from engine import Session, Vault

REPORT = r"""Northwind Traders Internal Penetration Test
Tester Priya Raman met Marcus Bell, IT Director, in Des Moines. Phone 515-555-0142.
Contact: marcus.bell@northwindtraders.com  Portal: https://vpn.northwindtraders.com/login?next=%2Fnorthwind
NWDC01.corp.northwind.local (10.20.30.5) and 10.20.30.17 have SMB signing disabled. Public IP 203.0.113.45.
CORP\svc_backup:Winter2026! was recovered with Mimikatz. Password: Summer2025!
NTLM aad3b435b51404eeaad3b435b51404ee:8846f7eaee8fb117ad06bdd830b7586c
Command: nxc smb 10.20.30.5 -u jsmith -p 'Fall2024#' && nmap -p 445,3389 10.20.30.0/24
C:\Users\mbell\Desktop\notes.txt  \\NWFS02\Finance$\payroll.xlsx
Authorization: Basic """ + base64.b64encode(b"mbell:Hunter2024").decode() + """
CN=Marcus Bell,OU=Executives,DC=corp,DC=northwind,DC=local
Apache 2.4.49 is affected by CVE-2021-41773. See https://owasp.org/Top10/. NTW and northwind-backup bucket.
MBELL reused the password Winter2026! on the NW-SQL-03 server.
"""

SECRETS = ["Northwind", "northwind", "Priya", "Raman", "Marcus", "marcus", "Bell", "mbell", "MBELL", "515-555-0142",
           "10.20.30", "203.0.113.45", "svc_backup", "Winter2026", "Summer2025", "Fall2024", "8846f7ea", "aad3b435",
           "jsmith", "NWDC01", "NWFS02", "NW-SQL-03", "Hunter2024", "Des Moines",
           base64.b64encode(b"mbell:Hunter2024").decode()]
MUST_SURVIVE = ["CVE-2021-41773", "Apache 2.4.49", "445,3389", "Mimikatz", "SMB signing disabled", "owasp.org", "/24"]


def main():
    s = Session()
    s.scan(REPORT, client="Northwind Traders", terms=["northwindtraders.com"])
    safe, leaks = s.build()
    assert not leaks, leaks
    survivors = [x for x in SECRETS if x in safe]
    assert not survivors, (survivors, safe)
    missing = [x for x in MUST_SURVIVE if x not in safe]
    assert not missing, (missing, safe)

    full = {i["value"]: i["type"] for i in s.items.values()}
    assert "Priya Raman" in full and "Marcus Bell" in full and full.get("Des Moines") == "LOCATION", full

    # round trip is exact apart from letter case of repeated names
    restored, unknown = s.restore(safe)
    assert not unknown and restored.casefold() == s.text.casefold(), restored

    # same value, same token, across pastes; mangled tokens still restore
    token = s.tokens["10.20.30.5"]
    s.scan("again 10.20.30.5")
    assert s.build()[0] == f"again [{token}]"
    mangled = token.replace("_", r"\_")
    assert s.restore(rf"\[{mangled}\] and {token}")[0] == "10.20.30.5 and 10.20.30.5"
    assert s.restore("[HOST_999]") == ("[HOST_999]", ["[HOST_999]"])

    # command-line and labelled secrets
    c = Session()
    c.scan('mysql -u root -ptoor123 ; curl -u admin:S3cretPass http://x\n"username": "dsmith"\nPSK: correcthorse\n'
           "Badge 004512, EIN 42-1234567, serial FGT60F1234567890. Ask Employee John.")
    out = c.build()[0]
    for x in ("toor123", "S3cretPass", "dsmith", "correcthorse", "004512", "1234567", "FGT60F", "John"):
        assert x not in out, (x, out)

    # listing a staff member also catches the lowercase first name
    p = Session()
    p.scan("spoke with priya today", terms=["Priya Raman"])
    assert "priya" not in p.build()[0]

    # disguised and unusual spellings
    d = Session()
    d.scan("IP 10.1.2.3.49822 > 8.9.10.11.443: hxxps://portal[.]acme[.]com 10[.]9[.]8[.]7 ip-10-4-5-6 bob[at]acme[.]com\n"
           "GET /users/jsmith/profile arn:aws:iam::123456789012:user/kpatel build 2.4.49 oid 1.3.6.1.2.1.1.5.0")
    out = d.build()[0]
    for x in ("10.1.2.3", "8.9.10.11", "acme", "10[.]9", "10-4-5-6", "bob", "jsmith", "123456789012", "kpatel"):
        assert x not in out, (x, out)
    assert "2.4.49" in out

    # a value broken across lines, as PDFs and terminals do
    b = Session()
    b.scan("host NWDC01.corp.northwind.local is up\nsee NWDC01.corp.north\nwind.local again", client="Northwind")
    out = b.build()[0]
    assert "wind" not in out and "NWDC" not in out, out
    b = Session()
    b.scan("Get-ADUser lefebvreh\nDisplayName : Emre Lefebvre\nHomeDirectory : x")  # not "Lefebvre H"
    assert b.restore(b.build()[0])[0] == b.text, b.build()

    # wildcards, public words the user listed, and the second look
    k = Session()
    v = k.scan("BPL-QZ and Sentinel met Project Falcon on 12/3", terms=["BPL-*", "Sentinel"])
    look = {i["value"]: i["id"] for i in v["items"] if i["look"]}
    out = k.build(hide_ids=[look["Falcon"]] if "Falcon" in look else [])[0]
    assert "BPL-QZ" not in out and "Sentinel" not in out and "Falcon" not in out, (out, v["items"])

    # the user may mark part of a word, and values hidden in one file are hidden in the next, without splitting longer names
    m = Session()
    m.scan("the unbelievable plan", added=["believ"])
    assert "believ" not in m.build()[0], m.build()
    m.scan("CORP\\jsmith on BLUEPEAK\\x99")
    m.build()
    two_files = m.check("Bluepeak Logistics called jsmith", "Bluepeak Logistics")
    assert m.build_doc(two_files)[0].count("[") == 2, m.build_doc(two_files)

    # saved clients: encrypted, wrong passphrase refused, two windows don't overwrite each other
    with tempfile.TemporaryDirectory() as folder:
        one, two = Vault(folder + "/c.vault"), Vault(folder + "/c.vault")
        one.unlock("correct horse battery")
        two.unlock("correct horse battery")
        one.save("Acme", ["acme.com"], d.state())
        two.save("Globex", [], k.state())
        raw = open(folder + "/c.vault", "rb").read()
        assert b"Acme" not in raw and b"jsmith" not in raw
        three = Vault(folder + "/c.vault")
        try:
            three.unlock("wrong passphrase!")
            raise AssertionError("wrong passphrase accepted")
        except ValueError:
            pass
        three.unlock("correct horse battery")
        assert set(three.clients) == {"Acme", "Globex"}
        back = Session()
        back.set_state(three.clients["Acme"]["state"])
        assert back.restore(f"[{d.tokens['10.1.2.3']}]")[0] == "10.1.2.3"

    # keep = visible, and the leak check respects the choice
    view = s.scan("ping 192.168.1.9")
    assert s.build([view["items"][0]["id"]]) == ("ping 192.168.1.9", [])

    # invisible characters can't smuggle a name past
    s.scan("North\u200bwind server", client="Northwind")
    assert "wind" not in s.build()[0]

    # encrypted save and load
    blob = s.export("correct horse battery")
    t = Session()
    t.load(blob, "correct horse battery")
    assert t.values == s.values and "10.20.30.5" not in blob
    try:
        t.load(blob, "wrong passphrase!")
        raise AssertionError("wrong passphrase accepted")
    except ValueError:
        pass
    # the lock forgets the work and the passphrase
    a = core.App(Vault(tempfile.mkdtemp() + "/clients.vault"))
    a.clients_unlock("correct horse battery")
    a.add("notes.txt", b"Northwind")
    a.wipe(lock=True)
    assert not a.files and not a.clients()["unlocked"] and a.vault.lock is None

    missed_once()
    consistent_names()
    fifth_review()
    window_place()
    unseen_formats()
    second_review()
    run_codes()
    third_review()
    fourth_review()
    storage()
    limits()
    print("ALL TESTS PASSED")


def consistent_names():
    """The same account or machine gets the same placeholder however the sentence around it goes."""
    s = Session()
    text = "Login as BLUEPEAK\\dana.whitfield.\nThen BLUEPEAK\\dana.whitfield again. BPL-DC01 is up; so is BPL-DC01.corp.bluepeaklogistics.com."
    safe = s.build_doc(s.check(text, "Bluepeak Logistics"))[0]
    assert s.restore(safe)[0] == text, safe
    safe = safe.replace(s.code + "_", "")
    assert safe.count("[USER_1]") == 2 and "[USER_2]" not in safe and safe.count("[HOST_1]") == 2 and "[HOST_2]" not in safe, safe
    assert "[HOST_1].corp.[DOMAIN_" in safe, safe


def fifth_review():
    """The two leaks and the wrong labels from the last round: four clients in one session."""
    s = Session()
    def safe(text):
        doc = s.check(text)
        out = s.build_doc(doc)[0]
        assert s.restore(out)[0] == doc.text, out
        return out.replace(s.code + "_", "")
    # something short known from one file must not cut a phone number or an address in another
    safe("Meet at 7700 or on Forsyth Blvd, ask for Imelda Quist.")
    s.seen["7700"] = ("7700", "ADDRESS"); s.seen["900461"] = ("900461", "CUSTOM")
    out = safe("BEGIN:VCARD\nTEL;TYPE=CELL:+44 7700 900461\nEND:VCARD")
    assert "44" not in out and out.count("[PHONE_1]") == 1, out
    assert safe("Office: 7700 Forsyth Blvd, Suite 1100, Clayton, MO 63105").count("[") == 1
    out = safe('vpn: user "fpemberley" from Carlisle, GB device 4')
    assert "GB" not in out and "device" in out, out
    # one letter known from a picture must not turn I'm into I'[CUSTOM_1]
    s.known["m"] = ("M", "CUSTOM")
    assert "I'm calling" in safe("I'm calling back about the reset.")
    # tables: the heading says what is in the column, and a shared last name is not the same person
    out = safe("ID\tLast\tFirst\tGrade\tGuardian\n1\tYellowhorse\tDelphine\t7\tRaymond Yellowhorse\n2\tNguyen\tBao-Tran\t8\tLinh Nguyen\n")
    rows = [r.split("\t") for r in out.split("\n")[1:3]]
    assert all(r[i].startswith("[PERSON_") for r in rows for i in (1, 2, 4)) and "_FULL" not in out and "_LAST" not in out, out
    # code: names stay, values go
    out = safe('USER, PW = "opsadmin", "Nacelle*Yaw*5"\nc.connect(h, username=USER, password=PW)\nc.login(password=Winter2026x)')
    assert "password=PW)" in out and "c.connect(" in out and '"[USER_' in out and "Nacelle" not in out and "Winter" not in out and out.endswith(")"), out
    out = safe("resource \"azurerm_storage_account\" \"x\" {}\nhttps://api.telegram.org/bot7719204451:AAHk3J9sLmPq7RtVwXyZ1a2B3c4D5e6F7g/sendMessage")
    assert "azurerm_storage_account" in out and "api.telegram.org/[KEY_" in out and "]/sendMessage" in out, out
    # what a value is called decides what it is
    for text, kind in (("matter 2026-CV-04417 is open", "CUSTOM"), ("My employee number is E-20417.", "CUSTOM"), ("serialNumber: 0x00a1b2c3", "CUSTOM"), ("BACnet object: KME_HR_TURB_14", "CUSTOM"),
                       ("My supervisor is Principal Rutherford.", "PERSON"), ("are you at the Clayton office", "LOCATION"), ("subject: O=Vexley Ltd; L=Des Peres; C=US", "LOCATION"),
                       ("CA Name : VEXLEY-DC03-CA", "CUSTOM"), ("SMB  10.8.4.6  445  VX-FS1  Recipes$  READ,WRITE", "SHARE"), ("https://4f1d2c3b5a69788796a5b4c3d2e1f0aa@o4488.ingest.sentry.io/5", "KEY"),
                       ("request=https://files.vexley.com/Q3-outage-plan.xlsx", "CUSTOM")):
        out = Session(); doc = out.check(text); made = out.build_doc(doc)[0]
        assert f"_{kind}_" in made and "_SECRET_" not in made, (text, made)
    for text in ("http://169.254.169.254/latest/meta-data/", "productName: 1756-L71/B LOGIX5571", "Wi-Fi: on", "SNMP sysLocation: none"):
        assert Session().check(text).items == {} or all(i["look"] for i in Session().check(text).items.values()), text
    s = Session()
    out = safe("Employee ID,Surname,Given name,Team,Manager,Mobile\nE-3391,Castellanos,Rowan,Billing,Petra Lindqvist,563-555-0148\nE-3402,Obuya,Hope,Billing,Petra Lindqvist,563-555-0171")
    assert out.split("\n")[1] == "[CUSTOM_1],[PERSON_1],[PERSON_2],Billing,[PERSON_3],[PHONE_1]", out
    out = safe("Hope says the PIN is 7719. We hope so. Call my cell 563 555 0190.\nMy manager is Dr. Anselm Ruud, from Galena, IL.")
    assert out.startswith("[PERSON_") and "We hope so" in out and not any(v in out for v in ("7719", "563", "0190", "Ruud", "Galena", "IL")), out
    out = safe("[+] IP: 10.61.2.20:445\n    ADMIN$   NO ACCESS\n    Radiographs   READ, WRITE")
    assert "ADMIN$   NO ACCESS" in out and "[SHARE_1]   READ, WRITE" in out, out
    print("ok  fifth review")


def window_place():
    """Three monitors side by side, the first one scaled: Redactor must land on the right one."""
    import app
    screens = [((0, 0, 2560, 1600), 1.5), ((2560, 0, 4480, 1080), 1), ((-1080, -300, 0, 1620), 1)]
    placed = app.browser_layout(screens)
    assert [round(placed[1][0]), placed[2]] == [1707, (-1080, -300)] and placed[1][1] == 0, placed
    work = [(e, (e[0], e[1], e[2], e[3] - 48), s) for e, s in screens]
    real, app.monitors = app.monitors, lambda: (work, 1)
    try:
        assert app.window_place() == ["--window-size=1440,929", "--window-position=1947,52"], app.window_place()
        app.monitors = lambda: (work, 7)  # Windows named a monitor we were not told about
        assert app.window_place() == ["--window-size=1440,940"]
    finally:
        app.monitors = real
    print("ok  window place")


def unseen_formats():
    """What three folders in formats it had never met got wrong the first time."""
    def hidden(text):
        s = Session(); d = s.check(text)
        return {i["value"]: i["type"] for i in d.items.values() if i["sure"] or not i["reason"].startswith("unusual")}
    got = hidden("PB-1,x,Cordelia Mbeki,Rasmus Eikeland,2026-10-30\nPB-2,y,Cordelia Mbeki,Unassigned,2026-10-31\n")
    assert got.get("Rasmus Eikeland") == "PERSON" and not any(",2026" in v for v in got), got
    got = hidden("Clicked: Cordelia Mbeki (Head Brewer), Aoife Brannock, Rasmus Eikeland\nAoife entered abrannock and a code.\n")
    assert not any("Eikeland Aoife" in v for v in got) and got.get("Rasmus Eikeland") == "PERSON", got
    got = hidden("the pw is Robes&Ribbons\nParking: the code for the gate is 4471#\nchat_id=-1001442871193\nextension is 3318\nDB_PASSWORD=Quill&Tern9\n")
    for v in ("Robes&Ribbons", "4471#", "-1001442871193", "Quill&Tern9"):
        assert v in got, (v, got)
    got = hidden("suser=KESTRELMOOR\\\\fpemberley\nSENTRY_DSN=https://abc@o448812.ingest.sentry.io/1\nIf I'm not here, call Domain Users.\n")
    assert got.get("fpemberley") == "USER" and not {"suser", "SENTRY_DSN", "If I'm", "I'm"} & got.keys(), got
    print("ok  unseen formats")


def second_review():
    """Found by an AI reading the safe copy, or by its answer coming back."""
    s = Session()
    clean = lambda text: s.build_doc(s.check(text, "Bluepeak Logistics"))[0].replace(s.code + "_", "")
    clean("talked to dana and omar about the server")
    safe = clean("Name\tRole\nDana Whitfield\tIT Director\nOmar Haddad\tSystems Administrator\n")
    people = {v: t for t, v in s.values.items() if "PERSON" in t}
    assert people["Omar Haddad"] == people["omar"] + "_FULL" and "omar" not in safe.lower() and "Haddad" not in safe, people
    assert people["Dana Whitfield"] == people["dana"] + "_FULL", people
    assert s.restore(f"[{people['Omar Haddad']}]")[0] == "Omar Haddad" and s.restore(f"[{people['dana']}]")[0] == "Dana"

    safe = clean("SMB \\\\BPL-FS02\\Payroll$\\2026 and \\\\BPL-FS02\\ADMIN$\nMAC Address: 00:1A:2B:3C:4D:5E (Dell)\n"
                 "postgres://bp_app:Qm7vRt2xLp9z@db1.corp.bluepeak.local:5432/x")
    assert "\\[SHARE_1]\\2026" in safe and "ADMIN$" in safe and safe.count("MAC Address:") == 1, safe
    assert "@[HOST_" in safe and ".corp.[DOMAIN_" in safe, safe

    host, ip = s.token_for("BPL-DC01", "HOST"), s.token_for("10.40.10.5", "IP")
    for mangled in ("**[%s]**", "[%s]'s", "\\[%s\\]", "[%s]"):
        assert s.restore(mangled % host)[0] == mangled.replace("\\[", "[").replace("\\]", "]").replace("[%s]", "%s") % "BPL-DC01", mangled
        assert not s.loose
    for text in (host.lower(), host.replace("_", "\\_"), host.replace("_", " ")):
        assert s.restore(f"[{text}]") == ("BPL-DC01", []), text
    assert s.restore(f"on {host} now") == ("on BPL-DC01 now", []) and s.loose == [host]
    s.restore(f"[{people['dana']} {people['omar']}]")
    assert len(s.loose) == 2
    assert s.restore("[X0X_HOST_0] [X0X_IP_PRIV_0_NET0] [HOST_0]") == ("[X0X_HOST_0] [X0X_IP_PRIV_0_NET0] [HOST_0]", []) and not s.other
    for invented in (f"{s.code}_HOST_99", f"[{s.code}_HOST_99]", f"[{s.code}_IP_PRIV_2]", f"[{host}-3]"):
        assert s.restore(invented) == (invented, [invented]) and not s.other, invented

    a = core.App(None, host_module)
    a_id = a.add("report.docx", open(check_samples.SAMPLES / "6_report.docx", "rb").read())
    a_id = a_id["id"] if isinstance(a_id, dict) else a_id
    parts = core.drive(a.open(a_id), host_module)["parts"]
    assert "Not in this text: 1 picture from" in a.parts[parts[0]["id"]]["text"] and len(parts) == 2


def run_codes():
    """An answer is only filled in with the data of the run it belongs to."""
    old, new = Session(), Session()
    new.code = "A3C" if old.code != "A3C" else "D4E"
    was, now = old.token_for("BPL-WEB01", "HOST"), new.token_for("NWT-SQL01", "HOST")
    for reply in (f"patch [{was}]", f"patch {was}", "patch [HOST_1]", "patch HOST_1", f"patch [{was.lower()}]"):
        text, unknown = new.restore(reply)
        assert text == reply and len(unknown) == 1 and new.other == unknown, (text, unknown)
    assert new.restore(f"patch [{now}]") == ("patch NWT-SQL01", []) and not new.other + new.loose

    # a client saved before there were codes: its old answers still work, and new placeholders get a code
    state = [{"bpl-dc01": "HOST_1"}, {"HOST_1": "BPL-DC01"}, {"bpl-dc01": ["BPL-DC01", "HOST"]}, {"HOST": 1}, {}, []]
    new.set_state(state)
    second = new.token_for("BPL-FS02", "HOST")
    assert second == new.code + "_HOST_2" and new.restore(f"[HOST_1] [{second}]") == ("BPL-DC01 BPL-FS02", [])
    # opened twice, with the second placeholder not saved the first time: the two can't be mixed up
    again = Session()
    again.code = "H6K" if new.code != "H6K" else "M7N"
    again.set_state([{"bpl-dc01": "HOST_1"}, {"HOST_1": "BPL-DC01"}, {}, {"HOST": 1}, {}, []])
    again.token_for("BPL-SQL03", "HOST")
    assert again.restore(f"[{second}]") == (f"[{second}]", [f"[{second}]"]) == (again.other[0], again.other)

    # part of a name that was only ever given out whole
    s = Session()
    dana, omar = s.token_for("Dana Whitfield", "PERSON"), s.token_for("omar", "PERSON")
    assert s.restore(f"Hi [{dana}_FIRST], [{dana}_LAST], [{dana}_FULL]") == ("Hi Dana, Whitfield, Dana Whitfield", [])
    assert s.loose == [f"{dana}_FIRST", f"{dana}_FULL", f"{dana}_LAST"]
    assert s.restore(f"[{omar}_LAST]") == (f"[{omar}_LAST]", [f"[{omar}_LAST]"])
    assert new.restore(f"[{dana}_FIRST]")[1]

    # CORP and corp.local are one domain, whichever comes first
    for first, then, end in (("BLUEPEAK", "bluepeak.local", "FULL"), ("bluepeak.local", "BLUEPEAK", "SHORT")):
        s = Session()
        one = s.token_for(first, "DOMAIN")
        two = s.token_for(then, "DOMAIN")
        assert two == f"{one}_{end}" and s.restore(f"[{one}] [{two}]") == (f"{first} {then}", []), (one, two)
        assert s.token_for("local", "DOMAIN").endswith("DOMAIN_2") and s.token_for("other.local", "DOMAIN").endswith("DOMAIN_3")

    s = Session()
    text = "Report, 14 November 2026. Tested Nov 3, 2026.\n2026-11-14 10:22:01 login ok\nmay 2026 changes"
    safe = s.build_doc(s.check(text))[0]
    assert safe.count("_DATE_") == 2 and "2026-11-14 10:22:01" in safe and "may 2026" in safe and s.restore(safe) == (text, []), safe


def third_review():
    """The client's full name stays whole, with or without the name typed in, and hard cases stay caught."""
    text = open(check_samples.SAMPLES / "1_report.txt", encoding="utf-8").read()
    for client in ("", "Bluepeak Logistics"):
        s = Session()
        safe = s.build_doc(s.check(text, client))[0].replace(s.code + "_", "")
        assert safe.startswith("[CLIENT_1] - Internal Network Penetration Test\n"), safe
        assert "on the [CLIENT_1] corporate network" in safe and "[ORG_" not in safe and "[PERSON_2] (IT Director" in safe, safe
    s = Session()
    text = "Contact Tomas Lindqvist <tomas@pinegate.com>\nWill Banks asked us to mark this. Mark Hill agrees; will Will send it?\n" \
           "a.b@corp-mail.org\nEND\naddress 10.77.\n3.15 mask 255.255.255.0"
    safe, leaks = s.build_doc(s.check(text))
    assert not leaks and s.restore(safe)[0].replace("\n", "") == text.replace("\n", ""), safe
    assert "Tomas" not in safe and "[" + s.code + "_USER_1] [" not in safe and "to mark this" in safe and "; will [" in safe, safe
    assert "10.77" not in safe and "255.255.255.0" in safe and "\nEND\n" in safe, safe
    assert check_samples.main(False) == 0


def fourth_review():
    """Three AI reviews of the sample folders: two names that got through, ordinary words that shouldn't be hidden, and wrong labels."""
    def safe(*texts, client=""):
        """The safe copies without run codes, checked in the window's order."""
        a = core.App(None, host_module)
        ids = [core.drive(a.open(a.add(f"{n}.txt", t.encode())["id"]), host_module)["parts"][0]["id"] for n, t in enumerate(texts)]
        for i in ids:
            core.drive(a.scan(i, client), host_module)
        while late := a.stale()["ids"]:
            for i in late:
                core.drive(a.scan(i, client), host_module)
        out = []
        for i, t in zip(ids, texts):
            r = core.drive(a.build(i, client), host_module)
            assert not r["leaks"] and a.session.restore(r["safe"]) == (t, []) or "\n" in t, (r, t)
            out.append(r["safe"].replace(a.session.code + "_", ""))
        assert not a.stale()["ids"], out
        return out

    # a name learned from a later file, glued into a file name of an earlier one, and an unknown word there without any help
    first, _ = safe("GET /backup-quillmere.zip 200", "Report for Quillmere Yachts, see quillmereyachts.com")
    assert "quillmere" not in first, first
    assert "quillmere" not in safe("GET /old-quillmere.zip 200")[0]
    assert "marrow" not in safe('config vpn ipsec phase1-interface\n    edit "to-marrow-bay"\n        set remote-gw 198.51.100.212\n')[0]

    # ordinary words, commands and field names stay
    for same in ("The core switch uses telnet and the same password is used on it.", "Invoke-Sqlcmd -Query x; New-Object PSCredential",
                 "config vpn ipsec phase1-interface", "hydra -l", "EndpointSuffix=core.windows.net", "IBAN and Workstation Name: are labels",
                 "https://hooks.slack.com/services", "PWD=/srv/data ; the key for backup"):
        assert safe(same) == [same], safe(same)
    cloud, chat = safe("AccountName=hgcustatements;EndpointSuffix=core.windows.net", "telnet on the core switch")
    assert chat == "telnet on the core switch" and "core.windows.net" in cloud and "hgcu" not in cloud, (cloud, chat)
    assert "Get-[" in safe("Get-QuillmereUsers")[0] or "Quillmere" not in safe("Get-QuillmereUsers")[0]

    # one value, one placeholder, of the right kind
    for text, want in (
            ('"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYHGCUEXAMPLE"', '"SecretAccessKey": "[SECRET_1]"'),
            ("bootKey: 0x8c1b4a3f6d2e9b7705f1c2d3e4a5b6c7", "bootKey: [HASH_1]"),
            ('-ServerInstance "HGCU-CORE01\\COREBANK"', '-ServerInstance "[HOST_1]\\[CUSTOM_1]"'),
            ("mongodb+srv://loanapp:p%40yday-Fri@cluster0.x7hgc.mongodb.net/admin", "mongodb+srv://[USER_1]:[PASSWORD_1]@[HOST_1].mongodb.net/admin"),
            ("https://hooks.slack.com/services/T0HGCU123/B0LOANS99/x8Kd93LsPq0a", "https://hooks.slack.com/services/[SECRET_1]"),
            ("Nov 12 03:14:09 tvfw01 sudo: iobi : TTY=pts/0 ; PWD=/home/iobi ; USER=root", "Nov 12 03:14:09 [HOST_1] sudo: [USER_1] : TTY=pts/0 ; PWD=/home/[USER_1] ; USER=root"),
            ("license key XK4T9-PLM2Q-77RVD-B3WHZ", "license key [KEY_1]"), ("Invoice QY-2026-00418", "Invoice [CUSTOM_1]"),
            ("Its name is QMYPLOT1.", "Its name is [HOST_1]."), ("ffuf -u https://crew.quillmereyachts.com/FUZZ", "ffuf -u https://[HOST_1].[DOMAIN_1]/FUZZ"),
            ("pay $4,310.00 now", "pay [AMOUNT_1] now"), ("jquill\\u0040tillermanvoss.com", "[BLOB_1]"),
            ("10.77.3.15 10.77.3[.]16 http://172819217/ http://0x0A4D0312/", "[IP_PRIV_1_NET1] [IP_PRIV_2_NET1] http://[IP_PRIV_3_NET1]/ http://[IP_PRIV_4_NET1]/"),
            ("[12/Nov/2026:03:15:01 +0000] ok", "[12/Nov/2026:03:15:01 +0000] ok"),
            ("Zmaja od Bosne 7, Sarajevo", "[ADDRESS_1]"),
            ("April Stone: April said the window is in April, not May.", "[PERSON_1]: [PERSON_1_FIRST] said the window is in April, not May.")):
        assert safe(text) == [want], (text, safe(text))
    hashed = safe("Hash of wstroud: 5f4dcc3b5aa765d6\n1d8327deb882cf99\n")[0]
    assert hashed.count("[HASH_1]") == 1 and "1d83" not in hashed, hashed
    people = safe("Name: Ignatius Obi\nWilhelmina Stroud owns it", "iobi and wstroud logged in")
    assert people[0].count("[PERSON_") == 2 and people[1].count("[USER_") == 2, people
    forms = safe("Tillerman Voss, tillermanvoss.com\nT\u0456ll\u0435rm\u0430n V\u043ess\nT I L L E R M A N   V O S S\n")[0]
    assert forms.count("[CLIENT_1") == 3 and "[CUSTOM" not in forms, forms

    s = Session()  # the only name known is a first name
    dmitri = s.token_for("Dmitri", "PERSON")
    assert s.restore(f"[{dmitri}_FIRST]") == ("Dmitri", []) and s.loose == [f"{dmitri}_FIRST"] and s.restore(f"[{dmitri}_LAST]")[1]


def storage():
    """Moving saved clients loses nothing, overwrites nothing and refuses places that would send them elsewhere."""
    from pathlib import Path
    home, other, third = (Path(tempfile.mkdtemp()) for _ in range(3))
    a = core.App(Vault(home / "clients.vault"), host)
    a.clients_unlock("correct horse battery")
    a.add("notes.txt", b"Northwind")
    a.clients_save("Northwind", ["Northwind"], True)
    a.host.pick_folder = lambda title: str(other)
    had = sorted(p.name for p in home.glob("*.vault"))
    assert len(had) == 2 and a.clients_folder()["moved"] == "moved"
    assert not list(home.glob("*.vault")) and sorted(p.name for p in other.glob("*.vault")) == had
    again = core.App(Vault(home / "clients.vault"), host)  # a restart finds them
    again.clients_unlock("correct horse battery")
    assert again.clients()["names"] == ["Northwind"] and "folder" not in again.prefs()

    (third / "clients.vault").write_bytes(b"someone else's")  # never overwritten: it is used, locked
    a.host.pick_folder = lambda title: str(third)
    assert a.clients_folder()["moved"] == "existing" and not a.clients()["unlocked"]
    assert (third / "clients.vault").read_bytes() == b"someone else's" and sorted(p.name for p in other.glob("*.vault")) == had

    gone = core.App(Vault(home / "clients.vault"), host)
    gone.vault.path = home / "unplugged" / "clients.vault"
    assert gone.clients()["missing"]
    try:
        gone.clients_unlock("correct horse battery")
        raise AssertionError("started a new empty file for a missing drive")
    except ValueError:
        pass

    synced = Path(tempfile.mkdtemp()) / "OneDrive - Acme"
    synced.mkdir()
    b = core.App(Vault(Path(tempfile.mkdtemp()) / "clients.vault"), host)
    b.host.pick_folder = lambda title: str(synced)
    assert b.clients_folder()["ask"] == str(synced) and b.vault.path.parent != synced
    assert b.clients_folder(yes=True)["folder"] == str(synced)
    real, host.on_network = host.on_network, lambda folder: True
    try:
        b.clients_folder()
        raise AssertionError("moved to a network share")
    except ValueError:
        pass
    finally:
        host.on_network = real

    good = {"dark": True, "colors": {k: "#1a2b3c" for k in core.COLORS}}
    assert core._is_theme(good) and b.prefs({"theme": "custom", "custom": good})["custom"] == good
    for bad in ({**good, "x": 1}, {"dark": 1, "colors": good["colors"]}, {"dark": True, "colors": {**good["colors"], "bg": "url(http://x)"}},
                {"dark": True, "colors": {"bg": "#000000"}}, "neon", None):
        assert not core._is_theme(bad), bad


def missed_once():
    """Each of these got through, or was hidden for nothing, in a real trial."""
    import engine
    safe = lambda s, text: (s.check(text, "Bluepeak Logistics"), s.build_doc(s.check(text, "Bluepeak Logistics"))[0])[1]

    out = safe(engine.Session(), "Testing began on the corporate network in Cedar \nRapids.")
    assert "Cedar" not in out and "Rapids" not in out, out  # a name cut in two by the end of a line

    s = engine.Session()
    report = s.check("The visit was to the river depot.", "Bluepeak Logistics")
    assert not s.missing(report.text, report.spans)
    s.check("The password is Kestrel#4471 for the depot.", "Bluepeak Logistics")
    assert not s.missing(report.text, report.spans)
    s.seen["river"] = ("river", "CUSTOM")  # as if a later file gave it away
    assert s.missing(report.text, report.spans)
    assert "river" not in s.build_doc(s.check("The visit was to the river depot."))[0]

    s = engine.Session()
    out = safe(s, "Affected: BPL-DC01.corp.bluepeak.local and BPL-DC01\nContact: Omar Haddad Systems Administrator\n"
                  'Body: {"account": "449012873"}\nX-Forwarded-For: 198.51.100.23\nBluepeak Logistics - Confidential\n'
                  "[*] Dumping Domain Credentials (domain\\uid:rid:lmhash:nthash)\n[+] CORP\\svc_backup:Backup#2025(Pwn3d!)")
    for kept in ("Systems Administrator", "X-Forwarded-For", "Confidential", "domain\\uid:rid:lmhash:nthash", "(Pwn3d!)"):
        assert kept in out, (kept, out)
    assert out.count(f"[{s.code}_HOST_1]") == 2 and "SSN_" not in out and "449012873" not in out, out

    s = engine.Session()
    s.token_for("dana", "PERSON")
    assert s.restore(f"Hi [{s.code}_PERSON_1]")[0] == "Hi Dana"


def limits():
    """A graphics card is used only if it reads like the processor, rests as told, and can fail without harm."""
    real, wrong = host.model, [False]

    class Card:  # stands in for a graphics card
        def __init__(self, name):
            self.name = name

        def run(self, _, feed):
            out = real(self.name).run(None, feed)
            if wrong[0] == "crash":
                raise RuntimeError
            return [out[0] * 0 + 5, *out[1:]] if wrong[0] and self.name == "read" else out

    fake = lambda name, gpu=False: Card(name) if gpu else real(name)
    fake.cache_clear = real.cache_clear
    host.model = fake
    try:
        host.set_limits(cpu=100, ram=1)
        assert host.limits["ram"] == 1000 and host.lanes() == 1 and host._threads() == host.CORES
        wrong[0] = True
        assert "differently" in host.set_limits(gpu=50) and host.limits["gpu"] == 0
        wrong[0] = False
        assert "Test page" in host.set_limits(gpu=50) and host.limits["gpu"] == 50
        line, busy, start = np.zeros((1, 3, 48, 320), np.float32), host.gpu_busy, time.perf_counter()
        for _ in range(10):
            host.run("read", line)
        assert 0.4 < (host.gpu_busy - busy) / (time.perf_counter() - start) < 0.55
        wrong[0] = "crash"
        assert host.run("read", line) and host.limits["gpu"] == 0
    finally:
        host.model = real


if __name__ == "__main__":
    main()
