/* Stand-in for `ollama serve` in the playbook-fix demo container.
 * Reads OLLAMA_HOST the way Ollama does (optional scheme, host[:port], default
 * 127.0.0.1:11434; an empty host binds every interface) and listens. The binary
 * is installed as /usr/local/bin/ollama so /proc/<pid>/comm is "ollama".
 * Compiles on the box (no extra packages). The container stays on --network none.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void parse_host(const char *raw, char *host, size_t hostsz, int *port) {
    char buf[256];
    const char *s = raw ? raw : "";
    const char *slash;
    *port = 11434;
    host[0] = '\0';
    if (strncmp(s, "http://", 7) == 0) { s += 7; *port = 80; }
    else if (strncmp(s, "https://", 8) == 0) { s += 8; *port = 443; }
    strncpy(buf, s, sizeof buf - 1);
    buf[sizeof buf - 1] = '\0';
    slash = strchr(buf, '/');
    if (slash) * (char *)slash = '\0';
    if (buf[0] == '[') {
        char *end = strchr(buf, ']');
        if (end) {
            *end = '\0';
            strncpy(host, buf + 1, hostsz - 1);
            if (end[1] == ':') *port = atoi(end + 2);
            return;
        }
    }
    {
        char *colon = strrchr(buf, ':');
        if (colon) {
            *colon = '\0';
            *port = atoi(colon + 1);
        }
        strncpy(host, buf, hostsz - 1);
    }
}

int main(void) {
    char host[128];
    int port, s, one = 1;
    struct sockaddr_in a;
    const char *raw = getenv("OLLAMA_HOST");
    parse_host(raw, host, sizeof host, &port);
    if (host[0] == '\0') strncpy(host, "0.0.0.0", sizeof host - 1);
    if (port <= 0 || port > 65535) { fprintf(stderr, "bad port\n"); return 2; }
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { perror("socket"); return 1; }
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &a.sin_addr) != 1) {
        fprintf(stderr, "bad address %s\n", host);
        return 2;
    }
    if (bind(s, (struct sockaddr *)&a, sizeof a) < 0) { perror("bind"); return 1; }
    if (listen(s, 1) < 0) { perror("listen"); return 1; }
    signal(SIGCHLD, SIG_IGN);
    for (;;) pause();
}
