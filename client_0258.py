import socket

# Connection configuration 
HOST = "127.0.0.1"
PORT = 50258

# Sends one framed protocol message and returns a single-line server response.
def send_message(sock, sock_file, message):
    # Protocol payload is sent as: LEN:<bytes>\n<payload>
    payload = message.encode()
    packet = f"LEN:{len(payload)}\n".encode() + payload

    print("\n--- SENT TO SERVER ---")
    print(packet.decode(errors="ignore"))
    print("----------------------")

    sock.sendall(packet)
    response = sock_file.readline()
    if not response:
        raise ConnectionError("Server closed the connection")
    return response.strip()

# Prints available CLI commands and usage examples.
def show_help():
    print("\n" + "="*60)
    print("AVAILABLE COMMANDS")
    print("="*60)
    print("REGISTRATION & LOGIN:")
    print("  register <username> <password>  - Register a new user")
    print("  login <username> <password>     - Login and get token")
    print()
    print("SESSION COMMANDS:")
    print("  status <token>                  - View authenticated status")
    print("  logout                          - Logout and clear session")
    print()
    print("OTHER:")
    print("  help  - Show this help message")
    print("  exit  - Disconnect and exit")
    print("="*60 + "\n")

# Parses raw user input into (command, arg1, arg2) for main loop dispatch.
def parse_command(command):
    parts = command.split(maxsplit=2)
    if not parts:
        return None, None, None
    
    cmd = parts[0].lower()
    
    if cmd == "register" and len(parts) == 3:
        return "register", parts[1], parts[2]
    elif cmd == "login" and len(parts) == 3:
        return "login", parts[1], parts[2]
    elif cmd == "status" and len(parts) == 2:
        return "status", parts[1], None
    elif cmd in ["logout", "help", "exit"]:
        return cmd, None, None
    else:
        return None, None, None

# Main client lifecycle: connect, read banner, process interactive commands.
def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        # Text wrapper simplifies reading line-based server responses.
        sock_file = s.makefile("r", encoding="utf-8", newline="\n")
        print("Connected to server.\n")

        # Read server welcome banner (if any) immediately after connect.
        welcome = sock_file.readline().strip()
        if welcome:
            print("Server:", welcome)

        show_help()

        while True:
            try:
                user_input = input(">> ").strip()
                
                if not user_input:
                    continue
                
                cmd, username, password = parse_command(user_input)
                
                if cmd == "exit":
                    print("Disconnecting...")
                    break
                elif cmd == "help":
                    show_help()
                elif cmd == "register":
                    # REGISTER does not require existing token/session.
                    message = f"REGISTER {username} {password}"
                    response = send_message(s, sock_file, message)
                    print("Server:", response)
                elif cmd == "login":
                    message = f"LOGIN {username} {password}"
                    response = send_message(s, sock_file, message)
                    print("Server:", response)
                    # Capture token from successful login response for STATUS usage.
                    if "TOKEN:" in response:
                        token = response.split("TOKEN:")[1].split()[0]
                        print(f"\nToken saved (use for protected commands): {token}\n")
                elif cmd == "status":
                    # `username` variable carries the second parsed arg for status, i.e. token.
                    message = f"STATUS {username}"
                    response = send_message(s, sock_file, message)
                    print("Server:", response)
                elif cmd == "logout":
                    message = "LOGOUT"
                    response = send_message(s, sock_file, message)
                    print("Server:", response)
                else:
                    print("Invalid command. Type 'help' for available commands.")
                    
            except KeyboardInterrupt:
                print("\nDisconnecting...")
                break
            except Exception as e:
                print(f"Error: {e}")
                break

if __name__ == "__main__":
    main()


