# CyberPro acceptance checklist

## Platform status

| Platform | Result | Coverage |
| --- | --- | --- |
| Kali Linux x86-64 | Passed | X11 startup smoke test, 18 automated tests, independent Qt workflow tests, visual review, and real Tesseract OCR. |
| Windows | Not run | Setup reviewed. A Windows machine is still needed to check startup and scaling, native dialogs and paths, Tesseract discovery and English OCR, and PDF export and overwrite protection. |

Linux used Python 3.14.10, PySide6 Essentials 6.12.1, PyMuPDF 1.27.2.3, and Tesseract 5.5.4 with English data.

## Application

- [x] Started on Linux under X11 and accessed all three sections through the sidebar in Qt workflow tests.
- [x] Ran all 18 automated tests in a disconnected Linux network namespace. Permission-bypass capabilities were dropped so the unreadable-file test also ran.
- [x] Checked common invalid inputs, including empty text, malformed files, missing dependencies, and unreadable paths.
- [x] Recorded Linux and Windows results separately.

## Phishing Detector

- [x] Analyzed pasted demo text and verified explainable urgency, credential, and numeric-link findings.
- [x] Opened the synthetic `.eml` through a file picker and checked the actual link destination and reply-domain findings.
- [x] Ran real OCR on the synthetic screenshot and checked the extracted text in the desktop assessment.
- [x] Removed Tesseract from discovery and confirmed that the UI showed installation guidance.
- [x] Analyzed the benign example and received **No indicators found**.
- [x] Confirmed that the email workflow treated HTML as data and left links and attachments unopened. The engine regression also guards against launching a browser or subprocess during email analysis.

## Document Privacy Checker

- [x] Checked the synthetic PDF and observed selectable email, phone, and student ID findings.
- [x] Saved a separate copy through the desktop flow, verified original bytes were unchanged, and confirmed existing destinations were refused.
- [x] Verified with both PyMuPDF and Poppler text extraction that selected text disappeared. Unselected values remained searchable.
- [x] Checked empty, unreadable, unsupported, malformed, and image-only PDFs.
- [x] Rechecked compact line spacing, individually selected repeated addresses, and select-all. Rendered the demo original and output to inspect readability.

## Source Code Scanner

- [x] Scanned the demo and verified file paths, line numbers, finding types, and explanations.
- [x] Verified complete matched credential values were absent from results, widget text, and captured output.
- [x] Checked the clean sample and exclusion of version-control, dependency, and virtual-environment folders.
- [x] Compared project bytes before and after scanning.
- [x] Checked binary, oversized, unsupported, and genuinely inaccessible files. Readable files still produced their findings.
- [x] Rechecked responsiveness with a 250 KB hyphenated source line.

## Documentation and delivery

- [x] Reviewed Linux and Windows setup, launch, and English OCR instructions. Only Linux setup was executed.
- [x] Documented supported formats, local operation, detection rules, limitations, and a short demo sequence.
- [x] Included synthetic examples for pasted text, email, OCR, PDF redaction, and a source project, plus benign and clean comparisons.
- [x] Recorded remaining limitations and the outstanding Windows run.

## Independent verification

The independent tester used Qt on Linux in a disconnected network namespace. The tester exercised actual file, save, and folder dialogs, checked all three sections at 940 × 635, and verified errors, selection, masking, unchanged originals, and Poppler text extraction. After fixes, the tester repeated compact PDF redaction and duplicate-occurrence checks, confirmed the long-line scanner completed promptly, and completed five consecutive real OCR runs. The tester also ran all 18 bundled tests in a non-root Linux environment and reviewed the README.

The PDF checker covers selected page text. Close visual overlap can affect neighboring glyphs, and images, metadata, and other embedded information may remain. Screenshot OCR requires a local Tesseract installation and English data.
