# WebFuzz Pro

Full-auto website security fuzzing tool. Needs `requests`.

Fuzzes directories/files and parameters on a website, with baseline
calibration, response filters, and a full-auto mode.

> **For authorized penetration testing, CTFs and security research only.**

![Demo: local test page, fictitious content](docs/demo.gif)

## Requirements

```sh
pip install requests
```

## Usage

```sh
python3 webfuzz.py -u https://example.com/FUZZ
python3 webfuzz.py -u https://example.com/FUZZ --auto
python3 webfuzz.py -u https://example.com/FUZZ -m POST -d "user=FUZZ" --mc 200
python3 webfuzz.py -u https://example.com/FUZZ -r --depth 3 -e .php,.bak
```

## Options

```
usage: webfuzz [-h] -u URL [-w WORDLIST]
               [--mode {dirs,files,params,extensions,sqli,xss,lfi,rce,ssti,open_redirect}]
               [-m {GET,POST,PUT,DELETE,HEAD,OPTIONS,PATCH}] [-t THREADS]
               [--timeout TIMEOUT] [--delay DELAY] [--rate RATE] [-H HEADER]
               [-b COOKIE] [-d DATA] [-x PROXY] [-L] [-k] [--fc FC] [--mc MC]
               [--fs FS] [--fw FW] [--mr MR] [-r] [--depth DEPTH]
               [-e EXTENSIONS] [-o OUTPUT] [--format {json,csv,txt}] [-v]
               [--no-calibrate] [--auto] [--no-color]

options:
  -h, --help            show this help message and exit
  -u URL, --url URL     Target URL. Place FUZZ as the injection point.
  -w WORDLIST, --wordlist WORDLIST
                        Path to external wordlist file.
  --mode {dirs,files,params,extensions,sqli,xss,lfi,rce,ssti,open_redirect}
                        Built-in wordlist (default: dirs)
  -m {GET,POST,PUT,DELETE,HEAD,OPTIONS,PATCH}, --method {GET,POST,PUT,DELETE,HEAD,OPTIONS,PATCH}
                        HTTP method (default: GET)
  -t THREADS, --threads THREADS
                        Concurrent threads (default: 50)
  --timeout TIMEOUT     Request timeout seconds (default: 10)
  --delay DELAY         Per-request delay in seconds (default: 0)
  --rate RATE           Max requests/sec; 0 = unlimited
  -H HEADER, --header HEADER
                        Extra header: 'Name: Value' (repeatable)
  -b COOKIE, --cookie COOKIE
                        Cookie string: 'name=val; name2=val2'
  -d DATA, --data DATA  POST body (use FUZZ as injection point)
  -x PROXY, --proxy PROXY
                        HTTP proxy URL e.g. http://127.0.0.1:8080
  -L, --follow-redirects
                        Follow HTTP redirects
  -k, --insecure        Skip TLS verification (default: True)
  --fc FC               Filter status codes (csv): 404,400
  --mc MC               Match status codes (csv): 200,301,403
  --fs FS               Filter response sizes in bytes (csv)
  --fw FW               Filter response word counts (csv)
  --mr MR               Only show URLs matching this regex
  -r, --recursive       Recursive directory fuzzing
  --depth DEPTH         Max recursion depth (default: 2)
  -e EXTENSIONS, --extensions EXTENSIONS
                        Append extensions to each word: .php,.bak,.html
  -o OUTPUT, --output OUTPUT
                        Save results to file
  --format {json,csv,txt}
                        Output format (default: json)
  -v, --verbose         Verbose output
  --no-calibrate        Skip baseline calibration
  --auto                Full auto mode — runs all discovery + probe phases
  --no-color            Disable ANSI colors

EXAMPLES
  # Quick directory scan (built-in wordlist):
  python webfuzz.py -u https://target.com/FUZZ

  # Full auto mode (all phases, no FUZZ keyword needed):
  python webfuzz.py -u https://target.com --auto

  # Custom wordlist with extension appending:
  python webfuzz.py -u https://target.com/FUZZ -w /usr/share/wordlists/dirb/common.txt -e .php,.bak

  # POST login fuzzing (username brute):
  python webfuzz.py -u https://target.com/login -m POST -d "user=FUZZ&pass=secret"

  # LFI probe:
  python webfuzz.py -u "https://target.com/?file=FUZZ" --mode lfi --mc 200

  # Filter noise, 50 threads, save to file:
  python webfuzz.py -u https://target.com/FUZZ -t 50 --fc 404,400 -o results.json

  # Through Burp proxy:
  python webfuzz.py -u https://target.com/FUZZ -x http://127.0.0.1:8080
```

## Notes

Only fuzz systems you have explicit written authorization to test.

## License

All rights reserved. © 2026 London088. Source is published for review and
transparency; no license to use, copy, modify or redistribute is granted.
