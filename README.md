# Email Header Analyzer

A small web app that reads the headers of an email, checks its **SPF**, **DKIM** and **DMARC** results, compares the sender domains, and gives a verdict on whether the message looks spoofed.

Built with **Python** (all the logic) and **Streamlit** (the UI). Everything runs locally, so your emails are never uploaded anywhere.

![Spoofed email result](screenshots/spoofed.png)
*A spoofed email: DMARC and SPF fail, and the sender domains don't match.*

![Legitimate email result](screenshots/legit.png)
*A legitimate email: all three checks pass.*

## Features

- Upload an `.eml` file, or paste raw headers
- Extracts only the headers; the email body is ignored
- Shows SPF, DKIM and DMARC results as colored cards
- Flags suspicious signs:
  - DMARC, SPF or DKIM failures
  - From domain differs from the Return-Path domain
  - From domain differs from the Reply-To domain
  - DKIM signing domain differs from the From domain
- Gives one of four verdicts: **Likely spoofed**, **Suspicious**, **Likely legitimate**, **Inconclusive**
- Lists every finding with a severity (high, medium, low)
- Shows the full header table

## Project structure

```
header-analyzer/
├── analyzer.py        # all the logic (no Streamlit)
├── app.py             # the Streamlit UI only
├── requirements.txt
├── samples/           # test emails, one per verdict
└── README.md
```

The logic and the UI are kept separate on purpose. `analyzer.py` has no Streamlit imports, so it can be tested on its own or reused in a command-line tool.

## Getting started

Requires Python 3.9 or newer.

```bash
# 1. Create and activate a virtual environment
python -m venv venv

# Windows (PowerShell)
venv\Scripts\Activate.ps1
# Mac / Linux
source venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
streamlit run app.py
```

The app opens at `http://localhost:8501`.

## How to use it

1. Get the email as an `.eml` file:
   - **Gmail:** three dots, then **Download message**
   - **Outlook:** drag the email to your desktop
   - Or copy the raw headers (Gmail: **Show original**) and paste them into the text box
2. Drop the file into the uploader, or paste the headers.
3. Click **Analyze**.

## How the verdict works

| Verdict | When |
|---|---|
| Likely spoofed | DMARC fails, or two or more high-severity findings |
| Suspicious | At least one high or medium finding |
| Inconclusive | No SPF, DKIM or DMARC results in the headers |
| Likely legitimate | Authentication present and no findings |

| Severity | Examples |
|---|---|
| High | DMARC fail, SPF fail, DKIM fail |
| Medium | SPF softfail or neutral, domain mismatches |
| Low | No authentication results found |

## Samples

Besides the fake files in `samples/`, you can test the app with real phishing emails from the public [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) collection:

1. Open a sample file in the repo and download the raw `.eml`.
2. Upload it to the app and click **Analyze**.

**Safety notes**
- The app only reads headers, so analyzing a file is safe.
- Don't open these files in an email client or click any links inside them.
- These emails come from honeypots, so many have no `Authentication-Results` header and will show as *Inconclusive* or *Suspicious*. That reflects what the headers contain, not a bug.

## Limitations

- **This is a heuristic, not proof.** Forwarded mail and mailing lists often break SPF or cause domain mismatches, so "Suspicious" does not always mean malicious.
- **It trusts the `Authentication-Results` header.** That header is added by the receiving mail server, so it is only reliable when it comes from your own mail provider.
- It does not check the Received chain, lookalike domains (for example `paypa1.com`), or display-name spoofing.
- Domain matching is simple (equal or subdomain). A more precise version would use the Public Suffix List.
- Only `.eml` files and pasted headers are supported, not Outlook `.msg` files.

## Possible improvements

- Parse the `Received` chain and show the originating IP
- Detect display-name spoofing and lookalike domains
- Live DNS checks for the sender's SPF and DMARC records
- Unit tests with `pytest`

## Tech

Python, Streamlit, and the standard library (`email`, `re`).

## About this project

Developed with AI assistance (Claude). I reviewed, tested and extended the code.