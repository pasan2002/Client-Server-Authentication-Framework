#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include <limits.h>
#include <crypt.h>
#include <ctype.h>

#define PORT 50258
#define SID "1002"
#define BUFFER_SIZE 8192
#define MAX_PAYLOAD 4096

//assignment storage locations
#define REGNO "IT24100258"
#define STORAGE_ROOT "/srv/ie2102"
#define STORAGE_REGNO STORAGE_ROOT "/" REGNO

//session and security settings
#define TOKEN_BYTES 16
#define TOKEN_HEX_LEN (TOKEN_BYTES * 2)
#define SESSION_TIMEOUT_SEC 300

#define RATE_LIMIT_REQUESTS 2
#define RATE_LIMIT_WINDOW_SEC 60
#define MAX_FAILED_LOGINS 3
#define LOGIN_LOCKOUT_SEC 120

#define AUDIT_LOG_FILE "server_" REGNO ".log"

//track client authentication and abuse protection 
//every new connection gets a new session_t struct
typedef struct {
    int authenticated;
    char username[64];
    char token[TOKEN_HEX_LEN + 1];
    time_t last_activity;
    int request_count;
    time_t rate_limit_start;
    int failed_login_attempts;
    time_t lockout_until;
} session_t;

//send standard response to the client
void send_response(int client_fd, int ok, int code, const char *msg) {
    char response[512];

    if (ok)
        snprintf(response, sizeof(response), "OK %d SID:%s %s\n", code, SID, msg);
    else
        snprintf(response, sizeof(response), "ERR %d SID:%s %s\n", code, SID, msg);

    send(client_fd, response, strlen(response), 0);
}

//send intial help banner to the client
static void send_welcome_banner(int client_fd) {
    send_response(client_fd, 1, 100,
                  "Welcome. Commands: REGISTER <user> <pass> | LOGIN <user> <pass> | STATUS <token> | LOGOUT");
}

/*
 * username policy:
 * 1) Non empty
 * 2) max length < 64
 * 3) only allowed special character is underscore
*/
static int is_valid_username(const char *user) {
    int i;
    if (!user || user[0] == '\0' || strlen(user) >= 64) return 0;

    for (i = 0; user[i] != '\0'; i++) {
        if (!isalnum((unsigned char)user[i]) && user[i] != '_') {
            return 0;
        }
    }
    return 1;
}

/*
 *Password Policy:
  password length cannot be less than 6 and cannot be greater than 128
*/
static int is_valid_password(const char *pass) {
    if (!pass || pass[0] == '\0') return 0;
    if (strlen(pass) < 6 || strlen(pass) > 128) return 0;
    return 1;
}

//make sure whole folder path exists by creating any missing directories one by one
static int mkdir_recursive(const char *path) {
    char tmp[PATH_MAX];
    char *p = NULL;
    size_t len;

    strncpy(tmp, path, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    len = strlen(tmp);
    if (len > 0 && tmp[len - 1] == '/') tmp[len - 1] = '\0';

    for (p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0700) < 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }

    if (mkdir(tmp, 0700) < 0 && errno != EEXIST) return -1;
    return 0;
}

//fill the buffer with secure random bytes which is going to used for security
//values like password salts and session tokens
static int random_bytes(unsigned char *out, size_t len) {
    FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp) return -1;
    if (fread(out, 1, len, fp) != len) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    return 0;
}

//generate a random SHA-512 salt format string which is use to create 
//password hash value
static int make_salt_spec(char *salt_spec, size_t size) {
    static const char alphabet[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./";
    unsigned char rnd[16];
    char salt[17];
    int i;

    if (random_bytes(rnd, sizeof(rnd)) < 0) return -1;
    for (i = 0; i < 16; i++) salt[i] = alphabet[rnd[i] % (sizeof(alphabet) - 1)];
    salt[16] = '\0';

    if (snprintf(salt_spec, size, "$6$%s$", salt) >= (int)size) return -1;
    return 0;
}

//find users credntial file location
static int user_auth_path(const char *user, char *out, size_t out_size) {
    if (snprintf(out, out_size, "%s/%s/auth.hash", STORAGE_REGNO, user) >= (int)out_size) return -1;
    return 0;
}

//generate a 32-hex-character session token
static int generate_token(char *token_hex, size_t size) {
    static const char hex[] = "0123456789abcdef";
    unsigned char rnd[16];
    size_t i;

    if (size < 33) return -1;
    if (random_bytes(rnd, sizeof(rnd)) < 0) return -1;

    for (i = 0; i < 16; i++) {
        token_hex[i * 2] = hex[(rnd[i] >> 4) & 0x0F];
        token_hex[i * 2 + 1] = hex[rnd[i] & 0x0F];
    }
    token_hex[32] = '\0';
    return 0;
}

//create a user directory and save the password hash
static int register_user(const char *user, const char *pass, char *err_msg, size_t err_size) {
    char user_dir[PATH_MAX];
    char auth_path[PATH_MAX];
    char salt_spec[32];
    char *hash;
    FILE *fp;
    struct stat st;
    int stat_rc;

    if (!is_valid_username(user)) {
        snprintf(err_msg, err_size, "Invalid username (alphanumeric + underscore, 1-63 chars)");
        return 400;
    }

    if (!is_valid_password(pass)) {
        snprintf(err_msg, err_size, "Invalid password (6-128 characters required)");
        return 400;
    }

    if (snprintf(user_dir, sizeof(user_dir), "%s/%s", STORAGE_REGNO, user) >= (int)sizeof(user_dir)) {
        snprintf(err_msg, err_size, "Path too long");
        return 500;
    }

    stat_rc = stat(user_dir, &st);
    if (stat_rc == 0) {
        snprintf(err_msg, err_size, "User already exists");
        return 409;
    }

    if (errno != ENOENT) {
        snprintf(err_msg, err_size, "Cannot access user directory");
        return 500;
    }

    if (mkdir_recursive(user_dir) < 0) {
        snprintf(err_msg, err_size, "Cannot create user directory");
        return 500;
    }

    if (user_auth_path(user, auth_path, sizeof(auth_path)) < 0) {
        snprintf(err_msg, err_size, "Path too long");
        return 500;
    }

    if (make_salt_spec(salt_spec, sizeof(salt_spec)) < 0) {
        snprintf(err_msg, err_size, "Salt generation failed");
        return 500;
    }

    hash = crypt(pass, salt_spec);
    if (!hash) {
        snprintf(err_msg, err_size, "Hashing failed");
        return 500;
    }

    fp = fopen(auth_path, "w");
    if (!fp) {
        snprintf(err_msg, err_size, "Cannot write auth file");
        return 500;
    }

    if (fprintf(fp, "%s\n", hash) < 0) {
        fclose(fp);
        snprintf(err_msg, err_size, "Cannot write auth file");
        return 500;
    }

    fclose(fp);
    snprintf(err_msg, err_size, "Registered");
    return 201;
}

//compare given password with hashed password
static int verify_user_password(const char *user, const char *pass) {
    char auth_path[PATH_MAX];
    char stored[256];
    char *calc;
    FILE *fp;

    if (user_auth_path(user, auth_path, sizeof(auth_path)) < 0) return 0;

    fp = fopen(auth_path, "r");
    if (!fp) return 0;

    if (!fgets(stored, sizeof(stored), fp)) {
        fclose(fp);
        return 0;
    }
    fclose(fp);

    stored[strcspn(stored, "\r\n")] = '\0';
    if (stored[0] == '\0') return 0;

    calc = crypt(pass, stored);
    if (!calc) return 0;

    return strcmp(calc, stored) == 0;
}

//initialize all session fields
static void session_init(session_t *s) {
    s->authenticated = 0;
    s->username[0] = '\0';
    s->token[0] = '\0';
    s->last_activity = 0;
    s->request_count = 0;
    s->rate_limit_start = 0;
    s->failed_login_attempts = 0;
    s->lockout_until = 0;
}

static void session_clear(session_t *s) {
    session_init(s);
}

//refresh last activity timestamp for timeout tracking
static void session_touch(session_t *s) {
    s->last_activity = time(NULL);
}

//automatically logout authenticated session after inactivity timeout
static void session_expire_if_needed(session_t *s) {
    time_t now;
    if (!s->authenticated) return;
    now = time(NULL);
    if (now - s->last_activity > SESSION_TIMEOUT_SEC) {
        session_clear(s);
    }
}

//check client session requests to enforce lockout
static int session_check_rate_limit(session_t *s) {
    time_t now = time(NULL);

    if (s->rate_limit_start == 0 || now - s->rate_limit_start >= RATE_LIMIT_WINDOW_SEC) {
        s->rate_limit_start = now;
        s->request_count = 1;
        return 0;
    }

    s->request_count++;
    if (s->request_count > RATE_LIMIT_REQUESTS) return -1;

    return 0;
}

//enforce the temporary lockout after failed logins
static int session_check_login_lockout(session_t *s) {
    time_t now = time(NULL);

    if (s->lockout_until > 0 && now < s->lockout_until) {
        return -1;
    }

    if (s->lockout_until > 0 && now >= s->lockout_until) {
        s->lockout_until = 0;
        s->failed_login_attempts = 0;
    }

    return 0;
}

//Records failed login and starts lockout when threshold is hit.
static void session_record_failed_login(session_t *s) {
    s->failed_login_attempts++;
    if (s->failed_login_attempts >= MAX_FAILED_LOGINS) {
        s->lockout_until = time(NULL) + LOGIN_LOCKOUT_SEC;
    }
}

//reset failed login counter after successful login
static void session_clear_failed_logins(session_t *s) {
    s->failed_login_attempts = 0;
    s->lockout_until = 0;
}

//write audit log line into log file
static void write_audit_log(const char *client_ip, int client_port, int child_pid,
                            const char *username, const char *command,
                            int ok, int code, const char *msg) {
    FILE *fp;
    time_t now;
    struct tm tm_now;
    char ts[32];

    now = time(NULL);
    localtime_r(&now, &tm_now);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_now);

    fp = fopen(AUDIT_LOG_FILE, "a");
    if (!fp) return;

    fprintf(fp,
            "%s | %s:%d | pid:%d | user:%s | cmd:%s | result:%s %d %s\n",
            ts,
            client_ip ? client_ip : "unknown",
            client_port,
            child_pid,
            (username && username[0]) ? username : "-",
            command ? command : "-",
            ok ? "OK" : "ERR",
            code,
            msg ? msg : "");
    fclose(fp);
}

//wrapper function for responds to client and write audit log
static void send_and_log(int client_fd, int ok, int code, const char *msg,
                         const char *client_ip, int client_port, int child_pid,
                         const char *username, const char *command) {
    send_response(client_fd, ok, code, msg);
    write_audit_log(client_ip, client_port, child_pid, username, command, ok, code, msg);
}

//passes and execute command payload from a client
static void process_command(int client_fd, const char *payload, session_t *session,
                            const char *client_ip, int client_port, int child_pid) {
    char cmdline[MAX_PAYLOAD + 1];
    char *saveptr = NULL;
    char *cmd;
    char *arg1;
    char *arg2;

    strncpy(cmdline, payload, sizeof(cmdline) - 1);
    cmdline[sizeof(cmdline) - 1] = '\0';

    session_expire_if_needed(session);

    if (session_check_rate_limit(session) < 0) {
        send_and_log(client_fd, 0, 429, "Rate limit exceeded",
                     client_ip, client_port, child_pid,
                     session->authenticated ? session->username : "-", "RATE_LIMIT");
        return;
    }

    cmd = strtok_r(cmdline, " \t\r\n", &saveptr);
    if (!cmd) {
        send_and_log(client_fd, 0, 400, "Empty command",
                     client_ip, client_port, child_pid,
                     session->authenticated ? session->username : "-", "UNKNOWN");
        return;
    }

    if (strcmp(cmd, "REGISTER") == 0) {
        char msg[128];
        int code;
        arg1 = strtok_r(NULL, " \t\r\n", &saveptr);
        arg2 = strtok_r(NULL, " \t\r\n", &saveptr);
        if (!arg1 || !arg2 || strtok_r(NULL, " \t\r\n", &saveptr) != NULL) {
            send_and_log(client_fd, 0, 400, "Usage: REGISTER <user> <pass>",
                         client_ip, client_port, child_pid,
                         session->authenticated ? session->username : "-", "REGISTER");
            return;
        }

        code = register_user(arg1, arg2, msg, sizeof(msg));
        send_and_log(client_fd, (code >= 200 && code < 300), code, msg,
                     client_ip, client_port, child_pid,
                     session->authenticated ? session->username : "-", "REGISTER");
        return;
    }

    if (strcmp(cmd, "LOGIN") == 0) {
        char msg[128];
        arg1 = strtok_r(NULL, " \t\r\n", &saveptr);
        arg2 = strtok_r(NULL, " \t\r\n", &saveptr);
        if (!arg1 || !arg2 || strtok_r(NULL, " \t\r\n", &saveptr) != NULL) {
            send_and_log(client_fd, 0, 400, "Usage: LOGIN <user> <pass>",
                         client_ip, client_port, child_pid,
                         session->authenticated ? session->username : "-", "LOGIN");
            return;
        }

        if (session_check_login_lockout(session) < 0) {
            send_and_log(client_fd, 0, 429, "Account locked due to failed login attempts",
                         client_ip, client_port, child_pid,
                         session->authenticated ? session->username : "-", "LOGIN");
            return;
        }

        if (!verify_user_password(arg1, arg2)) {
            session_record_failed_login(session);
            send_and_log(client_fd, 0, 401, "Invalid credentials",
                         client_ip, client_port, child_pid,
                         session->authenticated ? session->username : "-", "LOGIN");
            return;
        }

        if (generate_token(session->token, sizeof(session->token)) < 0) {
            send_and_log(client_fd, 0, 500, "Token generation failed",
                         client_ip, client_port, child_pid,
                         session->authenticated ? session->username : "-", "LOGIN");
            return;
        }

        session->authenticated = 1;
        strncpy(session->username, arg1, sizeof(session->username) - 1);
        session->username[sizeof(session->username) - 1] = '\0';
        session_touch(session);
        session_clear_failed_logins(session);

        snprintf(msg, sizeof(msg), "TOKEN:%s Login successful", session->token);
        send_and_log(client_fd, 1, 200, msg,
                     client_ip, client_port, child_pid, session->username, "LOGIN");
        return;
    }

    if (strcmp(cmd, "LOGOUT") == 0) {
        if (!session->authenticated) {
            send_and_log(client_fd, 0, 401, "Not logged in",
                         client_ip, client_port, child_pid,
                         session->authenticated ? session->username : "-", "LOGOUT");
            return;
        }
        send_and_log(client_fd, 1, 200, "Logged out",
                     client_ip, client_port, child_pid, session->username, "LOGOUT");
        session_clear(session);
        return;
    }

    if (strcmp(cmd, "STATUS") == 0) {
        char msg[256];
        arg1 = strtok_r(NULL, " \t\r\n", &saveptr);
        if (!arg1 || strtok_r(NULL, " \t\r\n", &saveptr) != NULL) {
            send_and_log(client_fd, 0, 400, "Usage: STATUS <token>",
                         client_ip, client_port, child_pid,
                         session->authenticated ? session->username : "-", "STATUS");
            return;
        }

        if (!session->authenticated || strcmp(session->token, arg1) != 0) {
            send_and_log(client_fd, 0, 401, "Invalid token",
                         client_ip, client_port, child_pid,
                         session->authenticated ? session->username : "-", "STATUS");
            return;
        }

        session_touch(session);
        snprintf(msg, sizeof(msg), "Authenticated as: %s", session->username);
        send_and_log(client_fd, 1, 200, msg,
                     client_ip, client_port, child_pid, session->username, "STATUS");
        return;
    }

    send_and_log(client_fd, 0, 400, "Unknown command",
                 client_ip, client_port, child_pid,
                 session->authenticated ? session->username : "-", cmd);
}

//Reaps exited child processes to avoid zombies in forking server model.
static void sigchld_handler(int signo) {
    int saved_errno = errno;
    (void)signo;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
    }
    errno = saved_errno;
}

static void term_handler(int signo) {
    (void)signo;
}

//Installs process signal handlers for child cleanup and shutdown signals.
static int install_handlers(void) {
    struct sigaction sa_chld;
    struct sigaction sa_term;

    memset(&sa_chld, 0, sizeof(sa_chld));
    sa_chld.sa_handler = sigchld_handler;
    sigemptyset(&sa_chld.sa_mask);
    sa_chld.sa_flags = SA_RESTART | SA_NOCLDSTOP;
    if (sigaction(SIGCHLD, &sa_chld, NULL) < 0) {
        return -1;
    }

    memset(&sa_term, 0, sizeof(sa_term));
    sa_term.sa_handler = term_handler;
    sigemptyset(&sa_term.sa_mask);
    sa_term.sa_flags = 0;
    if (sigaction(SIGINT, &sa_term, NULL) < 0) {
        return -1;
    }

    if (sigaction(SIGTERM, &sa_term, NULL) < 0) {
        return -1;
    }

    return 0;
}

int main(void) {
    int server_fd, client_fd;
    struct sockaddr_in server, client;
    socklen_t len = sizeof(client);

    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("Socket failed");
        exit(EXIT_FAILURE);
    }

    memset(&server, 0, sizeof(server));
    server.sin_family = AF_INET;
    server.sin_port = htons(PORT);
    server.sin_addr.s_addr = INADDR_ANY;

    if (bind(server_fd, (struct sockaddr *)&server, sizeof(server)) < 0) {
        perror("Bind failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    if (listen(server_fd, 10) < 0) {
        perror("Listen failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    if (install_handlers() < 0) {
        perror("sigaction failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }	

    printf("Server running on port %d...\n", PORT);

    //Parent process accepts clients and forks one child per connection.
    while (1) {
        client_fd = accept(server_fd, (struct sockaddr *)&client, &len);
        if (client_fd < 0) {
            if (errno == EINTR) {
                break;
            }
            perror("Accept failed");
            continue;
        }

        pid_t pid = fork();

        if (pid < 0) {
            perror("fork failed");
            close(client_fd);
            continue;
        } else if (pid == 0) {
            char buffer[BUFFER_SIZE];
            int buffer_len = 0;
            session_t session;
            pid_t child_pid = getpid();
            char client_ip[INET_ADDRSTRLEN];
            int client_port = ntohs(client.sin_port);

            close(server_fd);
            printf("Client connected.\n");

            if (!inet_ntop(AF_INET, &client.sin_addr, client_ip, sizeof(client_ip))) {
                strncpy(client_ip, "unknown", sizeof(client_ip) - 1);
                client_ip[sizeof(client_ip) - 1] = '\0';
            }

            session_init(&session);
            send_welcome_banner(client_fd);
	    
	    //Child receives framed requests and may process multiple commands.
            while (1) {
                int n = recv(client_fd, buffer + buffer_len, BUFFER_SIZE - buffer_len - 1, 0);
                if (n <= 0) break;

                buffer_len += n;
                buffer[buffer_len] = '\0';
		
		//Parse as many complete LEN:<n>\n<payload> frames as available.
                while (1) {
                    int i;
                    int payload_len;
                    int total;
                    char payload[MAX_PAYLOAD + 1];
                    int valid_payload = 1;

                    if (buffer_len < 4) break;
		    
		    //Protocol framing must start with LEN:.
                    if (strncmp(buffer, "LEN:", 4) != 0) {
                        send_response(client_fd, 0, 400, "Invalid format");
                        buffer_len = 0;
                        break;
                    }

                    for (i = 0; i < buffer_len; i++) {
                        if (buffer[i] == '\n') break;
                    }

                    if (i == buffer_len) break;
		    
		    //Header must contain a positive payload length.
                    if (sscanf(buffer, "LEN:%d", &payload_len) != 1 || payload_len <= 0) {
                        send_response(client_fd, 0, 400, "Invalid length");
                        buffer_len = 0;
                        break;
                    }

                    if (payload_len > MAX_PAYLOAD) {
                        send_response(client_fd, 0, 413, "Payload too large");
                        buffer_len = 0;
                        break;
                    }

                    total = i + 1 + payload_len;
                    if (buffer_len < total) break;

                    memcpy(payload, buffer + i + 1, payload_len);
                    payload[payload_len] = '\0';
		    
		    //Reject control characters except common whitespace.
                    for (i = 0; i < payload_len; i++) {
                        unsigned char c = (unsigned char)payload[i];
                        if (c < 9 || (c > 13 && c < 32) || c == 127) {
                            valid_payload = 0;
                            break;
                        }
                    }

                    if (!valid_payload) {
                        send_response(client_fd, 0, 400, "Invalid payload format");
                        memmove(buffer, buffer + total, buffer_len - total);
                        buffer_len -= total;
                        continue;
                    }

                    printf("Payload: %s\n", payload);
                    process_command(client_fd, payload, &session, client_ip, client_port, (int)child_pid);

                    //Remove consumed frame and continue parsing remaining bytes.
		    memmove(buffer, buffer + total, buffer_len - total);
                    buffer_len -= total;
                }
            }

            close(client_fd);
            printf("Client disconnected.\n");
            _exit(0);
        } else {
            close(client_fd);
        }
    }

    close(server_fd);
    return 0;
}

