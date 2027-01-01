# CyberPro

CyberPro is an offline desktop demo for reviewing suspicious messages, redacting selected text in PDFs, and spotting potential secrets in source code. It uses local rules and shows the reasons behind each finding. A finding calls for human review, and rules can miss real problems.

## Install and launch

Use a current 64-bit Python 3.12, 3.13, or 3.14 installation. Open a terminal in the project directory, which contains `requirements.txt`. Setup can require internet access. Once installed, the app runs offline. It has no account, service, telemetry, or file upload.

### Linux

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m cyberpro
```

On Debian-based systems, install `python3-venv` if Python cannot create the environment. If Qt reports a missing XCB platform dependency, start by checking `libxcb-cursor0`. A normal launch needs a graphical desktop session. [Qt for Python setup guide](https://doc.qt.io/qtforpython-6/gettingstarted.html)

For screenshot OCR on Debian, Ubuntu, or Kali, install Tesseract and the English data. On Fedora the corresponding packages are `tesseract` and `tesseract-langpack-eng`. [Tesseract installation guide](https://github.com/tesseract-ocr/tessdoc/blob/main/Installation.md)

```sh
sudo apt install tesseract-ocr tesseract-ocr-eng
tesseract --list-langs
```

Look for `eng` in the output. If Tesseract is installed alongside Python in the virtual environment, CyberPro can also find it there when launched directly with `.venv/bin/python`.

### Windows

In PowerShell, from the project directory:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m cyberpro
```

For screenshot OCR, use a current Tesseract 5 Windows build with English language data. The Tesseract project links to a Windows installer from UB Mannheim. Add the directory containing `tesseract.exe` to your user `Path`, then reopen PowerShell. [Windows setup in the Tesseract installation guide](https://github.com/tesseract-ocr/tessdoc/blob/main/Installation.md#windows)

```powershell
tesseract --list-langs
```

If you prefer to leave `Path` alone, set the executable for the current PowerShell session, adjusting it to match your installation:

```powershell
$env:CYBERPRO_TESSERACT = 'C:\Program Files\Tesseract-OCR\tesseract.exe'
& $env:CYBERPRO_TESSERACT --list-langs
.\.venv\Scripts\python.exe -m cyberpro
```

`CYBERPRO_TESSERACT` also works on Linux. Check that `eng` is installed and that any custom `TESSDATA_PREFIX` points to the directory containing `eng.traineddata`. Tesseract is needed only for screenshots. Windows execution still needs verification. The [acceptance checklist](ACCEPTANCE.md) lists the Windows checks.

## Three-minute college demo

1. Open **Phishing Detector**. In **Paste text**, click **Load demo** and **Analyze message**. Explain the urgency and credential-request findings. Switch to **Email file**, load its demo, and show how a visible link label can differ from the stored destination. If OCR is installed, repeat in **Screenshot** and compare the extracted text with [the sample screenshot](samples/message.png). Paste [the benign message](samples/benign.txt) to show the contrast.
2. Open **Document Privacy Checker**. Load the demo and click **Check PDF**. Select just the email and save to a new PDF path. Open the exported copy to show the black redaction. Search the copy for `alex@example.org`, then search for `CP-420042` to show the unselected ID remains searchable. The original [contact sheet](samples/contact-sheet.pdf) stays intact.
3. Open **Source Code Scanner**. Load the demo and click **Scan project**. Select a finding and explain the file, line, and masked result. Choose `samples/clean_project` to show a simple project that reads its credential from the environment.

For comparison, use **Choose file** in **Email file** to open [the rehearsal email](samples/benign.eml). It returns **No indicators found**. Use **Choose PDF** to open [the club agenda](samples/club-agenda.pdf). It returns zero privacy findings.

The sample data is fictional. Email domains are reserved for examples, and the IP address is in a documentation range. The example project files can be scanned as-is.

## Rules and supported inputs

### Phishing Detector

- Pasted text and decoded email content up to 200,000 characters. The `.eml` file limit is 8 MB. CyberPro reads the subject, ordinary text or HTML body, and available From, Reply-To, and link information. It inspects HTML as data and shows plain text. It leaves links, remote resources, and attachments unopened.
- PNG, JPEG, BMP, and TIFF screenshots up to 16 MB. The app runs Tesseract locally with its English model and shows the extracted text for review. Use a clear, single-image capture. Recognition can misread small or stylized text, and OCR times out after 30 seconds.
- Urgent language, IP address links, a different Reply-To domain, and different sender/link domains count one point each. A request for sign-in details or an HTML link with a misleading destination counts two points each. Zero points yields **No indicators found**, one to three yields **Suspicious**, and four or more yields **High concern**.
- Domain checks use simple comparisons without querying DNS, checking email authentication, or looking up reputation. Legitimate messages often use third-party senders or links. Pasted text and screenshots usually lack the stored destination and sender metadata available in an email file.

### Document Privacy Checker

- Static, unencrypted text-based PDFs up to 32 MB and 150 pages. The app detects email addresses, formatted North American phone numbers, and the explicit demo pattern `Student ID: CP-123456`. It matches within one extracted horizontal text line and lists each occurrence separately, up to 2,000 findings.
- Export applies PDF redaction to selected page text, then writes a fresh copy. CyberPro refuses to overwrite existing files. It uses the document bytes loaded when the check ran. Recheck the PDF if you edit it before exporting.
- Image-only and blank PDFs have no text to check. Mixed PDFs can have unchecked image-only pages. Rotated or vertical text, unusual encoding, and matches split across lines may be missed. Interactive forms, password-protected PDFs, and PDFs with unapplied redaction marks are outside this demo's scope.
- The app checks page text. Images, annotations, attachments, and PDF metadata can still contain information. Other occurrences of a value remain unless selected. Closely overlapping text can also be affected by redaction. Review the copy before sharing. [PyMuPDF redaction behavior](https://pymupdf.readthedocs.io/en/latest/classes/page/redaction.html)

### Source Code Scanner

- Reads UTF-8 and UTF-8-with-BOM source and configuration files, including Python, JavaScript, TypeScript, JSON, TOML, YAML, shell scripts, PowerShell, Ruby, PHP, Java, Go, Rust, C#, and `.env`, INI, CFG, CONF, or properties files. Common exclusions include `.git`, `.hg`, `.svn`, `node_modules`, `vendor`, virtual environments, caches, build folders, symlinks, junctions, and package lockfiles.
- Flags single-line literals of at least four characters assigned to names ending in terms such as `password`, `api_key`, `token`, `secret`, and `private_key`. It also recognizes private-key headers and common GitHub token shapes. Findings show the relative path and line. Matched credential values are fully hidden.
- The additional rule flags calls to `ssl._create_unverified_context` and assignments of zero to `NODE_TLS_REJECT_UNAUTHORIZED`, both associated with disabled TLS certificate checking.
- Heuristics can flag strings in comments or sample data and miss values assembled at runtime or spread across lines. The scanner does not check credential validity. It skips unsupported or binary files, unreadable files, and files over 1 MB. It stops at a folder traversal limit of 20,000 entries, a read limit of 64 MB, or 1,000 findings and marks the results as partial. Scanning leaves source files untouched.

## Tests

Run the engine and Qt workflow checks from the project root:

```sh
.venv/bin/python -m unittest discover -s tests -v
```

On Windows, use `.\.venv\Scripts\python.exe` in place of `.venv/bin/python`. The real OCR check runs when Tesseract is discoverable. See the [acceptance checklist](ACCEPTANCE.md) for test outcomes, independent checks, and outstanding platform verification.
