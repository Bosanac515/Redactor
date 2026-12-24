# Redactor guide

How every part works. New here? Start with the [README](README.md).

## Use
1. **Add.** Enter the client name and anything that must always be hidden. Drop in files or a whole folder, or paste.
   They line up on the right and are checked one by one. You can work on one while the others wait.
   "What should happen to what it finds?" is remembered: ask you about guesses, hide everything, hide everything and anything unusual, or no check at all.
   Changed your mind while files are being checked? The big "Hide everything, don't ask" button at the top of the file list does it for every file in that batch.
2. **Review.** Green is hidden. Yellow is a guess: Y hides, N keeps. Select anything missed and press H.
   **Second look** shows everything unusual that is still visible.
3. **Safe copy.** A second check runs first and refuses if something would still leak. Then copy, or save one or all.
4. **Restore.** Paste the AI's answer to get the real values back, then press Copy result. On Windows the app keeps that copy out of the clipboard history and off your other devices.
   Every placeholder starts with a code for the run it was made in, such as `K7M_HOST_1`. An answer from another run or client is not filled in. Save the client if you'll need to restore answers later.
   It lists anything it left alone, and anything it filled in although the brackets were gone or the AI used only part of a name.
   `PERSON_2_FIRST` or `_LAST` means the same person as `PERSON_2`; `_SHORT`, `_FULL` and `_FORM` with a number work the same way for client names and domains.

Written dates such as "14 November 2026" are guesses. Dates in logs (2026-11-14) stay, because the AI often needs their order.

Wording such as "the only ... company" or "next to the ... airport" can identify a client with every name hidden, so it shows up as a guess too. It is a list of phrasings, so still read the safe copy.

**Pictures:** pick Label (L), Blur (B), Black box (K) or Uncover (S), then click a word or drag over an area. Each area can have its own style. Ctrl+Z undoes.

**By hand:** tick it for a file to decide everything yourself. The app then only warns about what can still be read.
A PDF also has "Redact its pages by hand", which saves a new PDF made of pictures only: no hidden text, no metadata.

**Saved clients:** names, terms and token maps in one encrypted file, and the client's files too if you tick that. If you lose the passphrase, it can't be recovered.

**Lock after 15 minutes without use:** a tick box under Client, then "Save client and auto-lock", off at first. It warns you a minute before, then clears all files and placeholders and locks your saved clients. You unlock with the same passphrase you made for saved clients.

**Speed timer:** the Files bar shows how long the last check took. "Share this" copies a picture with the numbers only, no file or client names.

**Themes:** the Theme button has six looks plus Match Windows, and you can make your own or paste one.
Time you spend in the AI chat counts as time without use, so save the client first if you'll come back to restore an answer. It waits while files are being checked.

**Limits:** the button at the top right sets how much memory, processor and graphics card the app may use, and shows what it uses now.
More memory and processor lets it check up to 6 files at once. That takes about 6 GB; anything above that only leaves room for more files.
The limits cover the app itself. Its window is a separate Edge process with its own memory.
The graphics card is off until you raise its slider. It must first read a test page exactly like the processor does.

## What protects you
- The app listens on 127.0.0.1 only, needs a secret made fresh at each start, and refuses outbound connections. Its window can't reach the internet either.
- Placeholders are counters, not hashes or encryption of the value, so there is nothing to crack.
- Labels, blur and black boxes all erase the pixels. The blur is painted on, so there is nothing underneath to recover.
- Finished pictures are read again before you get them, and carry no metadata.
- What is hidden in one file is hidden in all of them.
- Saved clients use AES-256-GCM with a scrypt key. They start in `%LOCALAPPDATA%\Redactor`, outside OneDrive. "Change folder" moves them; network drives are refused and a cloud-synced folder asks first.
- Work in progress is never written to disk. Closing the window forgets it, unless you save a client and tick "Keep the files with this client", which stores it encrypted.

## The website version
`docs/` is the same tool as a static site: the same engine, running inside the browser page. It has no saved clients; use the token map file on the Restore tab instead.
It loads about 40 MB on the first visit, checks every file against a fingerprint, then has the browser block every further connection.
A website can be changed by whoever controls its GitHub account, so use the app for real client data and the website for demos or when you can't install anything.

To publish your own copy: Settings, Pages, "Deploy from a branch", branch `main`, folder `/docs`.
Give it its own address, such as redactor.example.com. Sites under the same github.io address can reach into each other.
If the address is managed at Cloudflare, set its record to "DNS only", so that nothing between GitHub and the visitor can change the page.
