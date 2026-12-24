<p align="center"><img src="images/logo.svg" width="96" alt="Redactor logo"></p>

<h1 align="center">Redactor</h1>

<p align="center"><b>Use AI on pentest reports without handing over your client.</b><br>
Swaps names, IPs and passwords for placeholders, then puts the real ones back in the answer. All on your own computer.</p>

<p align="center">
  <a href="https://github.com/Bosanac515/redactor/releases/latest"><img src="https://img.shields.io/github/v/release/Bosanac515/redactor?label=version&color=2457d6" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Windows-10%20%7C%2011-2457d6" alt="Windows 10 and 11">
  <a href="#install"><img src="https://img.shields.io/badge/Linux-from%20source-2457d6" alt="Linux, from source"></a>
  <a href="https://redactor.bosatek.com"><img src="https://img.shields.io/badge/website-live-2457d6" alt="Website version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2457d6" alt="MIT license"></a>
</p>

<picture><source media="(prefers-color-scheme: dark)" srcset="images/round-trip-dark.gif"><img src="images/round-trip-light.gif" alt="A report is checked, turned into a safe copy with placeholders, a terminal screenshot is relabelled, and an AI answer gets its real values back"></picture>

<div align="center">

### Get it

| Windows app | In your browser | Linux and Kali |
| :---: | :---: | :---: |
| [**Redactor.exe**](https://github.com/Bosanac515/redactor/releases/latest/download/Redactor.exe) | [**redactor.bosatek.com**](https://redactor.bosatek.com) | [run from source](#install) |
| Fastest, and it can save clients | Nothing to install, has sample files to try | Same app, needs Python |

</div>

> [!IMPORTANT]
> Read every safe copy before you paste it. Redactor catches a lot, but [it can miss things](#what-it-cant-promise).

<table align="center">
  <tr>
    <td align="center" valign="top" width="25%"><h3>747 of 747</h3>planted secrets hidden<br><sub>8 made-up clients, all in this repo</sub></td>
    <td align="center" valign="top" width="25%"><h3>2.4 s</h3>to check 5 files<br><sub>2 of them pictures, on 2 processor cores</sub></td>
    <td align="center" valign="top" width="25%"><h3>0</h3>uploads, accounts or telemetry<br><sub>works offline</sub></td>
    <td align="center" valign="top" width="25%"><h3>1 file</h3>to download<br><sub>no installer, no admin rights</sub></td>
  </tr>
</table>

<sub>It was tuned on those 8 clients. On made-up files in formats it had never seen, it caught 87% to 96% on the first try.</sub>

## What it does

| | |
| --- | --- |
| **You have** | Password reuse on `hrg-dc01` (`10.20.4.11`), found with `j.alvarez` / `Winter2026!` |
| **The AI sees** | Password reuse on `[K7M_HOST_1]` (`[K7M_IP_PRIV_1_NET1]`), found with `[K7M_USER_1]` / `[K7M_PASSWORD_1]` |
| **You get back** | Its answer, with `hrg-dc01` and the rest in place again |

- **The AI can still reason about it.** The same host is the same placeholder in every file, and IPs in one subnet share a number. It just never learns whose network it is.
- **It finds more than names.** People, companies, addresses, phones, emails, IPs, hosts, domains, users, shares, passwords, API keys, tokens, hashes, IDs and dates.
- **It reads what pentesters paste.** Nmap, NetExec, secretsdump, Burp, Nessus, firewall configs, cloud JSON, logs, chats, Word, PDF and screenshots.
- **It checks itself.** Before you can copy, a second pass looks for anything that would still leak, and refuses if it finds something.
- **Answers can't mix.** Every run has its own code. An answer from another client is never filled in with this one's data.

## Features

<table>
  <tr>
    <td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="images/labelled-dark.webp"><img src="images/labelled-light.webp" alt="A terminal screenshot with every host, user and password replaced by a label"></picture><br><b>Screenshots too</b><br>Text in pictures is found and painted over with the same placeholders, so an AI can still follow them.</td>
    <td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="images/picture-dark.webp"><img src="images/picture-light.webp" alt="Choosing between label, blur, black box and uncover on a screenshot"></picture><br><b>You have the last word</b><br>Label, blur, black out or uncover any spot. All of them erase the pixels underneath.</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="images/limits-dark.webp"><img src="images/limits-light.webp" alt="Sliders for memory, processor and graphics card"></picture><br><b>Your computer, your limits</b><br>Set how much memory, processor and graphics card it may use. More means more files at once.</td>
    <td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="images/themes-dark.webp"><img src="images/themes-light.webp" alt="The theme picker"></picture><br><b>Themes</b><br>Six looks, or make your own. It follows Windows until you choose.</td>
  </tr>
</table>

Also in the app: drop in a whole folder, hide everything with one click, redact by hand, save clients in an encrypted file, and lock after 15 minutes. The [guide](GUIDE.md) covers all of it.

## What protects you

- **It stays on your computer.** The app listens on 127.0.0.1 only, needs a secret made fresh at each start, and refuses outbound connections.
- **Nothing to crack.** Placeholders are counters, not hashes or encryption of the real value.
- **No AI service.** Pattern rules, a small language model that only spots names, and an offline text reader for pictures.
- **Saved clients are encrypted** with AES-256-GCM and a scrypt key. Work in progress is never written to disk.
- **The website cuts itself off.** After loading, it has the browser block every connection the page tries to make.

## What it can't promise

It can miss:
- usernames or names that are ordinary words, unless you list them
- descriptions that identify the client, such as "the largest hospital in the county"
- text in pictures that is tiny, handwritten or very low contrast, and logos and faces
- anything on a compromised computer, or in clipboard history and sync (turn those off for client work)

Redacted findings still describe a real client's weaknesses. Check your employer's AI policy and the client contract first.

**Did it miss something?** Open an [issue](https://github.com/Bosanac515/redactor/issues) with a made-up example in the same format. Never post real client data.

## Install

**Windows.** Download [Redactor.exe](https://github.com/Bosanac515/redactor/releases/latest/download/Redactor.exe) and double-click it. The first start unpacks itself, which needs about 200 MB.

The file isn't signed, so Windows may say "unknown publisher". Compare its fingerprint with the one in the [release](../../releases/latest) first, then choose More info, Run anyway:

```powershell
Get-FileHash Redactor.exe
```

**Linux, Kali, or if antivirus blocks the exe.** Needs Python 3.11 to 3.13. The first start downloads the Python packages it needs.

```sh
git clone https://github.com/Bosanac515/redactor
cd redactor/source
sh run.sh        # on Windows: run.bat
```

## FAQ

<details><summary><b>Should I use the app or the website?</b></summary><br>
The app for real client data, the website for trying it out or when you can't install anything. Whoever controls a website can change it, while an exe you checked stays the same.
</details>

<details><summary><b>Which AI does it work with?</b></summary><br>
Any chat you can paste into. Redactor never talks to one itself.
</details>

<details><summary><b>Can I close it and restore an answer later?</b></summary><br>
Yes, if you save the client in the app first, or keep the token map file on the website. Otherwise closing it forgets everything.
</details>

<details><summary><b>Where are saved clients kept?</b></summary><br>
Encrypted, in <code>%LOCALAPPDATA%\Redactor</code>, outside OneDrive. If you lose the passphrase, they can't be recovered.
</details>

## Build it yourself

| In `source/` | What it is |
| --- | --- |
| `engine.py`, `names.py` | Finds and replaces, spots names |
| `ocr.py`, `screens.py` | Reads and covers pictures |
| `files.py`, `core.py` | Opens documents, ties it all together |
| `app.py`, `web/` | The desktop app, the website |

- **Exe:** `build/build.sh`, on Linux with Go and mingw-w64.
- **Website:** `npm ci`, then `python build.py`, in `web/`. It writes to `docs/`, which is the live site.
- **Tests:** `test_engine.py` (must pass), `check_samples.py` (the made-up clients), `stress_test.py` (text), `stress_screens.py` (screenshots).

All names, passwords and keys in `samples/` and the tests are made up.

## Thanks to

Python, numpy, ONNX Runtime, Pillow, pypdfium2, phonenumbers, cryptography and Pyodide; spaCy's English name model; PP-OCR's text reader; the SCOWL word list; the Public Suffix List.
Their licences are in [NOTICE.txt](source/models/NOTICE.txt), [words-LICENSE.txt](source/words-LICENSE.txt) and [licenses.txt](docs/licenses.txt), and inside the exe.

## License

[MIT](LICENSE), by [BosaTek](https://bosatek.com). The parts above keep their own licences.
