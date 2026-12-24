All of this data is made up. On the first tab enter:

  Client name:   Bluepeak Logistics
  Always hide:   bluepeaklogistics.com
                 Dana Whitfield
                 Omar Haddad
                 BPL-*

Then drop in the seven numbered files. They line up on the right and get checked. Click one to review it.

What to check
  1_report.txt       Names, emails, IPs and passwords hidden. CVE numbers and versions stay readable.
  2_scan_output.txt  The same IP gets the same placeholder. The same /24 gets the same NET number.
  3_web_app.txt      Token, cookie, API key, base64 header and database URL are all hidden.
  4_tricky.txt       Messy chat notes, including a disguised domain (portal[.]...).
  5_screenshot.png   Pick Blur, then click a box: only that one changes. Drag to cover something else.
  6_report.docx      Word: text, table and page header come in, and its picture is listed separately.
  7_report.pdf       The same report as a PDF. Try "Redact its pages by hand" and save it as a new PDF.

The last line of 4_tricky.txt describes the client without naming it. It is offered as a guess.

Harder folders. Each is a different made-up client, so press Start over between them:
  1 Medium - Cedarwick Clinic           Emails, an nmap file, a web request with patient data, a user list, a terminal, a Word report.
  2 Hard - Harrowgate Credit Union      Switch config, dumped hashes, PowerShell history, cloud keys, chat, a banking page, a PDF.
  3 Extreme - Tillerman Voss            Names that are words (Will, Grace, Chase), disguised addresses, text cut by line ends,
                                        other alphabets, a photo of a screen, tiny grey text, a scanned letter, Word comments.
  4 Mixed - Quillmere Yachts            Firewall config, brute-force output, notes, mail headers, a database dump.
  5 Mixed - Ostrander Mill              Password spraying, a help desk ticket, Terraform, notes, a Windows event.
  6 Final - Brindlecote Legal           A .env file and Dockerfile, git log, curl and a traceback, WhatsApp, a Word report, a portal picture.
  7 Final - Tamsworth Schools           whoami and policy passwords, enum4linux and certipy, a student list, Palo Alto and Wi-Fi, a voicemail, a PDF.
  8 Final - Kestrelmoor Energy          Kubernetes, a plant network scan, a Python script, SOC logs, contact cards, a control screen picture.
What must be hidden in them is listed in source/sample_answers.json. "python check_samples.py" in source checks all of it.

Second look: tick it on the Review tab to see everything unusual that is still visible, in blue.

Hands off: choose "Hide everything, don't ask" before adding files, or press the big button while they are being checked.

Restore: placeholders carry a code for the run, so answers only work with the safe copy they were made from.
