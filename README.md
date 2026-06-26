# Password Strength Analyzer

A small client-side web tool that evaluates the strength of a user-entered
password: length, complexity, entropy, common/breached-list membership,
weak patterns (sequences/repeats), and reuse against a local "old
passwords" list. It also generates stronger password suggestions using the
browser's CSPRNG (`crypto.getRandomValues`).

Everything runs **entirely in the browser** — no backend, no network calls,
nothing is logged or transmitted anywhere.

## Features

- ✅ Length, uppercase/lowercase, digit, and symbol checks
- ✅ Shannon-style entropy estimate (bits)
- ✅ Lookup against a sample common/breached password list (`common-passwords.txt`)
- ✅ Detection of obvious patterns (`1234`, `qwerty`, `aaaa`, etc.)
- ✅ Three CSPRNG-generated stronger password suggestions, with copy-to-clipboard
- ✅ Optional "don't reuse old passwords" check (stored in memory for the session only)

## Project structure

```
password-strength-analyzer/
├── index.html            # markup
├── style.css              # terminal-themed styling
├── script.js               # all analysis logic
├── common-passwords.txt    # sample common/breached password list
└── README.md
```

## Running it locally (Kali Linux)

The page uses `fetch()` to load `common-passwords.txt`, which most browsers
block on a plain `file://` page (CORS). So instead of double-clicking
`index.html`, serve the folder with a tiny local web server.

```bash
# 1. Move into the project folder
cd password-strength-analyzer

# 2. Start a local web server (Python 3 ships with Kali by default)
python3 -m http.server 8000
```

Then open a browser and go to:

```
http://localhost:8000
```

Stop the server any time with `Ctrl+C`.

### Alternative: Node's http-server

```bash
sudo apt install nodejs npm -y
npx http-server -p 8000
```

## Extending the "database" check

The brief's optional feature — "integrate with a database to prevent reuse
of old passwords" — is implemented two ways here:

1. **Local session list** (built-in, no setup): the "uniqueness check" panel
   on the page lets you add old passwords to an in-memory list that the
   current password is checked against.
2. **Real breach database (advanced, optional)**: for a production tool you
   could call the [Have I Been Pwned Pwned Passwords API](https://haveibeenpwned.com/API/v3#PwnedPasswords)
   using the k-anonymity model (only the first 5 characters of the SHA-1
   hash are sent, never the password itself). That's left out of this
   version to keep everything 100% offline and dependency-free, but the
   `common-passwords.txt` lookup in `script.js` is the place you'd swap in
   a real API call if you want to go further.

## License

MIT — do whatever you like with it.
