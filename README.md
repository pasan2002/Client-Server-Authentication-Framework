# Secure Authentication CLI System

A sophisticated client-server architecture built with a C backend and a Python frontend, demonstrating secure user authentication, session management, and robust abuse protection.

## Project Overview

This project implements a resilient network application consisting of a high-performance C-based server and an interactive Python-based CLI client. The system manages user registration and authentication with a strong emphasis on security best practices, utilizing SHA-512 password hashing, cryptographically secure session tokens, custom payload framing, and active network defense mechanisms like rate limiting and account lockouts.

### Key Features
- **Secure Authentication:** Utilizes SHA-512 password hashing combined with randomized salts for maximum credential security.
- **Robust Session Management:** Generates secure 32-hex-character session tokens for authenticated users, backed by an enforced idle timeout.
- **Active Abuse Protection:** 
  - Integrated rate limiting to mitigate denial-of-service attempts.
  - Brute-force protection featuring automatic temporary account lockouts after multiple failed login attempts.
- **Custom Network Protocol:** Implements a length-prefixed framing protocol (`LEN:<bytes>\n<payload>`) for reliable TCP stream parsing.
- **Comprehensive Audit Logging:** Tracks platform activities server-side for system monitoring.
- **Cross-Language Communication:** Seamless interoperability via sockets between the C backend capabilities and the user-friendly Python CLI.

## Repository Contents

* `server_0258.c`: The core C server handling concurrent socket connections, credential storage, and security mechanisms.
* `client_0258.py`: The interactive Python client command-line interface.
* `Makefile_0258`: The build configuration file for compiling the C server.

## Getting Started

### Prerequisites
- Build tools (GCC Compiler, Make)
- Python 3.x
- Linux/Unix environment (relies on `crypt.h` and `/dev/urandom`)

### Building the Server
Use the provided makefile to compile the server binary:
```bash
make -f Makefile_0258
```

### Running the System
1. **Start the Server:**
   ```bash
   ./server
   ```
   *(Note: Ensure the server process has sufficient file permissions to write to the designated storage root, defined by default as `/srv/ie2102/IT24100258` in `server_0258.c`)*

2. **Start the Client:**
   In a separate terminal session, launch the interactive Python client:
   ```bash
   python3 client_0258.py
   ```

### Usage Instructions
Once the client application connects to the server, you will be presented with an interactive prompt supporting the following commands:
- `register <username> <password>`: Create a new account securely.
- `login <username> <password>`: Authenticate to receive your secure session token.
- `status <token>`: Verify the validity and details of your currently active session.
- `logout`: Terminate the session and invalidate the associated token.
- `help`: Display the available CLI utilities and syntax.
- `exit`: Safely disconnect the socket and exit the application.

## Security Policies & Constraints
- **Session Tokens:** 16 pseudo-random bytes (represented as 32 hex characters).
- **Session Timeout:** 300 seconds (5 minutes) of inactivity before invalidation.
- **Rate Limit Strategy:** 2 requests permitted per 60-second sliding window per session block.
- **Lockout Policy:** 120 seconds (2 minutes) temporary suspension after 3 sequential failed login attempts.
- **Credential Requirements:** Passwords must meet a strict 6 to 128 character length requirement.

