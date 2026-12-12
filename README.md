# PassGuard

Reused and leaked passwords are a common way accounts get taken over, and tampered downloads
spread malware. PassGuard helps with both, with no server and no tracking.

## Features
- Strength estimate with specific advice
- Breach check using Have I Been Pwned's k-anonymity API
- Passphrase generator using the browser's secure random source, without modulo bias
- SHA-256 file verification
- Content Security Policy that only allows the breach API

## Run
```bash
python -m http.server   # http://localhost:8000
node --test
```

## Threat model and limits
Passwords stay in the page. This does not protect against a compromised device, malicious
browser extensions or tampered hosting. The strength score is a heuristic, not a guarantee.

Word list: EFF large wordlist (CC BY 3.0 US).
