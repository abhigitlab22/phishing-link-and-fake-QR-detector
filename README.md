# Link & QR Code Threat Detector

A fast, native Windows C11 CLI security tool that analyzes **URLs/links** and **QR code images** (`.png`, `.jpg`, `.bmp`, `.pnm`) for phishing attempts, brand impersonation, malicious URI schemes, and invalid TLS/SSL certificates—**without opening a browser, downloading webpage HTML/JS, or requiring WSL2 or Docker**.

---

## Key Features

- **Zero-Body Inspection**: Never opens links in a browser or fetches HTML/JavaScript. Live checks perform only DNS resolution and a `WinHTTP` `HEAD /` request with redirects and cookies disabled.
- **QR Code Image Scanning**: Safely loads images with bounded memory (`<= 5 MB`) and dimension pre-checks (`<= 4096x4096`) via `stb_image.h`, converts to grayscale (`Y800`), and extracts QR payloads using `ZBar` with NUL-byte sanitization.
- **QR Sticker / Brand Spoofing Detection (`--expect`)**: Compares the decoded URL or scheme against an expected official domain (including strict subdomain matching).
- **URL & Typosquatting Heuristics**:
  - `@` userinfo/redirect traps (e.g. `https://paypal.com@evil-login.top`)
  - Raw dotted IPv4, IPv6, and obfuscated integer/hex/octal IPs (e.g. `http://2130706433/admin`)
  - Homoglyph normalization (`rn` -> `m`, `0` -> `o`, `1` -> `l`, `3` -> `e`, `4` -> `a`, `5` -> `s`, `7` -> `t`) + Levenshtein edit distance against 17 built-in official brands
  - Punycode (`xn--`), URL shorteners, high-abuse TLDs, executable downloads, deep subdomains (with 2-level ccTLD awareness), and phishing keywords
  - Dangerous non-web URI schemes (`javascript:`, `data:`, `file:`, `smb:`, `upi://`, etc.)
- **SSRF Protection**: Blocks live probes and DNS responses resolving to loopback, RFC 1918 private, link-local (`169.254.0.0/16`), CGNAT, multicast, or private/IPv4-mapped IPv6 addresses.
- **Offline & Scriptable Modes**: Supports `--offline` for zero network traffic, an interactive terminal menu, and structured process exit codes (`0` = Safe, `1` = Suspicious, `2` = Dangerous, `3` = Error).

---

## How It Works

```mermaid
flowchart TD
    A["CLI Flags or Interactive Menu (main.c)"] --> B{"Input Type"}
    B -- "--qr image" --> C["Bounded File Read <= 5 MB & Dimension Check <= 4096x4096 (qr_check.c)"]
    C --> D["Grayscale Decode (stb_image) -> QR Payload (ZBar)"]
    D --> E["URL / URI Parser (url_check.c)"]
    B -- "--url link" --> E
    E -- "Malformed" --> F["+50 pts -> SUSPICIOUS"]
    E -- "Non-web URI" --> G["Scheme Risk + Expected Check -> Verdict"]
    E -- "http / https" --> H["Heuristics, Homoglyphs & Typosquatting"]
    H --> I{"--offline?"}
    I -- "Yes" --> J["Compute Score & Verdict"]
    I -- "No" --> K["DNS Lookup + Private IP / SSRF Filter (net_check.c)"]
    K --> L{"HTTPS / Port 443?"}
    L -- "Yes" --> M["WinHTTP HEAD / (No Redirects/Cookies) -> TLS Cert Check"]
    L -- "No" --> J
    M --> J
```

### Verdict Thresholds

| Score Range | Verdict | Exit Code |
| --- | --- | --- |
| `0 – 24` | `SAFE` | `0` |
| `25 – 59` | `SUSPICIOUS` | `1` |
| `60 – 100` | `DANGEROUS / PHISHING` | `2` |
| — | CLI / QR / Startup Error | `3` |

---

## Threat Detection Rules

| Category | Rule / Check | Risk Points |
| --- | --- | --- |
| **Syntax** | Invalid or malformed URL syntax (or control characters) | `+50` |
| **Non-Web URIs** | `javascript:`, `data:`, `file:`, `smb:` | `+75` |
| | `upi://` payment link (verify recipient manually) | `+30` |
| | Other non-web schemes (`vbscript:`, `tel:`, `sms:`, `mailto:`, `wifi:`, etc.) | `+25` |
| **Spoofing** | `--expect` domain mismatch (or non-web URI when domain expected) | `+55` |
| | `@` redirect / userinfo trap | `+45` |
| **Network Structure** | Raw or numeric/integer IP address instead of domain | `+40` |
| | Private / loopback IP (`+35` structural, `+35` if live probe blocked) | `+35` / `+70` |
| | Plain `http://` or missing scheme | `+12` |
| | Unusual web port (not `80` or `443`) | `+20` |
| | Excessive subdomain depth (`>= 3` subdomains) | `+18` |
| **Obfuscation & Risk** | Punycode (`xn--`) homograph domain | `+35` |
| | Known URL shortener (`bit.ly`, `tinyurl.com`, `t.co`, `rb.gy`, etc.) | `+25` |
| | High-abuse TLD (`.xyz`, `.top`, `.tk`, `.zip`, `.mov`, `.icu`, etc.) | `+20` |
| | Direct executable/installer file extension (`.exe`, `.apk`, `.msi`, `.ps1`, etc.) | `+45` |
| **Brand & Content** | Brand domain embedded in spoofed subdomain | `+40` |
| | Brand impersonation (homoglyph-normalized) or typosquatting (edit distance) | `+35` |
| | Phishing keywords in non-brand host (`>= 1`) / path (`>= 2`) | `+20` / `+12` |
| **Live Checks** | DNS lookup failed or no reachable public IP | `+35` |
| | Domain resolves to private/reserved IP (SSRF blocked) | `+50` |
| | WinHTTP TLS error (revoked `+50`, untrusted CA / CN mismatch `+40`, expired/invalid `+35`, connect/other `+18`) | `+18` to `+50` |

---

## Project Structure

```text
link-qr-scanner/
├── scanner.h                  # Shared structs, constants, and module declarations
├── main.c                     # CLI parser, interactive menu, Winsock2 lifecycle, report output
├── url_check.c                # URL parser, homoglyph & edit-distance checks, heuristic scoring
├── net_check.c                # IPv4/IPv6 SSRF filter, DNS lookup, WinHTTP TLS cert verification
├── qr_check.c                 # Bounded image loader (stb_image.h) and QR decoder (ZBar)
├── test.c                     # Offline unit test suite (<assert.h>)
├── Makefile                   # GCC build targets (scanner.exe, test, clean)
└── .vscode/                   # Preconfigured VS Code tasks, GDB launch configs, and IntelliSense
    ├── c_cpp_properties.json
    ├── launch.json
    ├── settings.json
    └── tasks.json
```

---

## Prerequisites & Setup (Windows 11)

This project compiles natively on Windows using **MSYS2 UCRT64** (`gcc`, `ZBar`, `stb`, `Winsock2`, and `WinHTTP`).

1. **Install MSYS2** from PowerShell:
   ```powershell
   winget install MSYS2.MSYS2
   ```
2. **Install the toolchain and libraries** inside the **MSYS2 UCRT64** terminal:
   ```bash
   pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-gdb mingw-w64-ucrt-x86_64-zbar mingw-w64-ucrt-x86_64-stb make
   ```

> **Note:** If you use VS Code, `.vscode/tasks.json` and `.vscode/launch.json` already point to `C:\msys64\ucrt64\bin`, so you do not need to modify your system `PATH`.

---

## Building & Running

### Option 1: VS Code
1. Open the `link-qr-scanner` folder in VS Code (`File -> Open Folder...`).
2. Install the Microsoft **C/C++** extension (`ms-vscode.cpptools`) if prompted.
3. Build or run using any of the built-in shortcuts:
   - **`Ctrl+Shift+B`** — Build `scanner.exe`
   - **`F5`** — Build and launch/debug `scanner.exe` in GDB
   - **`Terminal -> Run Task...`** — Choose `Run scanner.exe (Interactive)` or `Run Unit Tests`

### Option 2: Terminal (`Makefile`)
In a PowerShell or MSYS2 UCRT64 terminal inside the project folder:

```powershell
# In PowerShell, add MSYS2 UCRT64 bin to PATH for the current session
$env:PATH = "C:\msys64\ucrt64\bin;$env:PATH"

# Build scanner.exe
make

# Build and run unit tests (test_runner.exe)
make test

# Remove compiled binaries
make clean
```

---

## CLI Usage & Examples

```text
Usage:
  scanner.exe                      Start interactive menu
  scanner.exe --url <link>         Scan a URL
  scanner.exe --qr <image_path>    Decode and scan a QR code image

Options:
  --expect <domain>       Check if link matches expected brand (fake QR check)
  --offline               Skip live DNS and SSL certificate checks
  -h, --help              Show help
```

### Examples

```powershell
# Launch interactive terminal menu
.\scanner.exe

# Scan a URL with live DNS + Windows TLS certificate verification
.\scanner.exe --url "https://github.com/login"

# Scan strictly offline (zero network traffic)
.\scanner.exe --url "http://paypa1-verify.xyz/account/login" --offline

# Generate a test QR code image (with '@' trap) using Python and scan it
python -m pip install qrcode[pil]
python -c "import qrcode; qrcode.make('https://paypal.com@evil-login.top/signin').save('fake_qr.png')"
.\scanner.exe --qr fake_qr.png --expect paypal.com --offline
```

---

## Unit Tests

Run `make test` (or the `Run Unit Tests` task in VS Code) to execute `test.c`, which validates:
- **`test_url_parsing`**: Domain normalization, default HTTPS port (`443`), `@` redirect traps, integer IPv4 (`2130706433` -> `127.0.0.1`), and non-web schemes (`upi://`).
- **`test_ip_checks`**: Public vs. private/reserved IPv4 filtering (`127.0.0.1`, `10.0.0.1`, `192.168.1.1`, `169.254.169.254` vs. `8.8.8.8`).
- **`test_threat_scoring`**: Official brand detection, typosquatting & edit distance (`paypa1` vs. `paypal`), `--expect` mismatch scoring, and `@` trap brand disqualification.
- **`test_qr_error`**: Error reporting for missing QR image files.

---

## Security Design & Limitations

- **Image Safety Bounds**: Rejects QR image files larger than `5 MB` or dimensions exceeding `4096 x 4096` before allocating pixel buffers (`stbi_info_from_memory`).
- **Built-In Brand List**: Official brand recognition checks against 17 predefined major domains (`OFFICIAL_BRANDS` in `url_check.c`). Legitimate domains outside that list are labeled `"Unverified / third-party domain"` without incurring penalty points on their own.
- **No Redirect Expansion**: URL shorteners (e.g., `bit.ly`, `tinyurl.com`) are flagged (`+25` pts) rather than followed, preserving zero-navigation safety.
- **Extension Suffix Check**: Executable extension matching inspects the end of the parsed path (including any query string, e.g., `?param=1`).

## One-Time Windows 11 Toolchain Setup (No WSL2)

Windows does not include a C compiler by default. Install MSYS2 UCRT64 once so VS Code can compile and debug `scanner.exe`:

1. Install **MSYS2** from PowerShell:
   ```powershell
   winget install MSYS2.MSYS2
   ```
2. Open the **MSYS2 UCRT64** terminal from the Start Menu and run:
   ```bash
   pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-gdb mingw-w64-ucrt-x86_64-zbar mingw-w64-ucrt-x86_64-stb make
   ```

*(You do not need to edit Windows PATH manually for VS Code—`.vscode/tasks.json` and `.vscode/launch.json` automatically point to `C:\msys64\ucrt64\bin`.)*

---

## Running Directly in VS Code

1. Unzip `link-qr-scanner.zip` and open the `link-qr-scanner` folder in **VS Code** (`File -> Open Folder...`).
2. Install the Microsoft **C/C++** extension (`ms-vscode.cpptools`) in VS Code if prompted.
3. Choose any way to build and run:
   * **Press `F5`** (or `Run -> Start Debugging`) to build and launch the interactive `scanner.exe` in VS Code.
   * **Press `Ctrl+Shift+B`** to compile `scanner.exe`.
   * **`Terminal -> Run Task...`**:
     * `Run scanner.exe (Interactive)` — builds and launches the interactive menu.
     * `Run Unit Tests` — builds and runs `test_runner.exe`.

---
