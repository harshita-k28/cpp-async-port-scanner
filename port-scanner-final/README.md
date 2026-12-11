# TCP Port Scanner

A C++17 TCP connect scanner built with Boost.Asio.

## Features
- Scans a port range, a comma-separated list, or a mixture of both.
- Supports IP addresses and domain names (DNS resolution).
- Uses asynchronous TCP connections and a bounded number of concurrent scans.
- Uses an Asio strand to safely coordinate shared scan state.
- Applies a connection timeout and a separate banner-read timeout.
- Reports OPEN, CLOSED, or FILTERED.
- Shows a basic service label and optionally prints received banners.
- Validates command-line arguments instead of silently changing invalid input.

## Build on Windows with MSYS2 UCRT64

Install the compiler and Boost if not already installed:

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-boost
```

From the project folder:

```bash
g++ -std=c++17 -O2 -Wall -Wextra src/main.cpp src/PortScanner.cpp -o scanner.exe -lws2_32 -lmswsock -pthread
```

## Run

```bash
./scanner.exe --host 127.0.0.1 --ports 1-100 --threads 20 --timeout 1000
```

Other examples:

```bash
./scanner.exe -i scanme.nmap.org -p 22,80,443 -t 10 -e 1500 -v
./scanner.exe --host 127.0.0.1 --ports 1-100,443,8000-8010
./scanner.exe --help
```

Only scan systems you own or have explicit permission to test.

## Notes
- `OPEN` means the TCP connection succeeded. A service label is only a common-port guess, not verified service identification.
- Banner grabbing is best-effort. Many services do not send a banner until the client sends a protocol-specific request.
- `FILTERED` means the connection did not complete before the timeout or failed for a reason other than an explicit refusal; it does not prove that a firewall is present.
- This is a TCP connect scanner, not a stealth scanner.
