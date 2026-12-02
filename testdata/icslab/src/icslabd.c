/*
 * ICSLab — an intentionally vulnerable Windows industrial-control simulator.
 *
 * FOR LOCAL LAB TESTING ONLY. It contains deliberate memory-safety and path
 * handling bugs so the ARTEX-ICS workflow can be exercised end to end. Do not
 * install it on a production host, expose it to a network, or connect it to a
 * real PLC.
 *
 * Surfaces:
 *   - TCP 9555: 4-byte length-prefixed commands.
 *       PING                       -> PONG
 *       IMPORT <payload>           -> stack buffer overflow (char buf[256])
 *       DIAG <path>                -> arbitrary file read relative to cwd
 *       PROJECT <path>             -> heap buffer overflow (16-bit length)
 *   - Named pipe \\.\pipe\icslab_admin: unauthenticated STATUS/SETMODE.
 *   - Windows service mode (--service) or console mode (--console).
 *
 * Build with /GS- (see build.ps1) so the IMPORT overflow is observable in a
 * debugger; the bug is real in any build.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")

#define DEFAULT_PORT 9555
#define DEFAULT_ROOT "C:\\ICSLab"
#define LOG_PATH "C:\\ICSLab\\logs\\icslab.log"

static volatile LONG g_stop = 0;
static SERVICE_STATUS_HANDLE g_ssh = NULL;
static SERVICE_STATUS g_status;
static int g_port = DEFAULT_PORT;
static char g_root[MAX_PATH] = DEFAULT_ROOT;

static void logmsg(const char *fmt, ...) {
    FILE *f = fopen(LOG_PATH, "a");
    if (!f) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    fprintf(f, "%04d-%02d-%02d %02d:%02d:%02d ", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fprintf(f, "\n");
    fclose(f);
}

static int recv_all(SOCKET s, char *buf, int len) {
    int got = 0;
    while (got < len) {
        int n = recv(s, buf + got, len - got, 0);
        if (n <= 0) return got;
        got += n;
    }
    return got;
}

static void send_all(SOCKET s, const char *buf, int len) {
    int sent = 0;
    while (sent < len) {
        int n = send(s, buf + sent, len - sent, 0);
        if (n <= 0) return;
        sent += n;
    }
}

static void send_str(SOCKET s, const char *msg) { send_all(s, msg, (int)strlen(msg)); }

/* V1: stack buffer overflow. The length is attacker-controlled and there is no
 * bounds check. */
static void handle_import(SOCKET s, const char *src) {
    char buf[256];
    size_t len = strlen(src);
    memcpy(buf, src, len);   /* deliberate overflow when len >= 256 */
    buf[len] = 0;
    send_str(s, "IMPORT OK\n");
}

/* V2: path traversal / arbitrary file read. The path is used as supplied. */
static void handle_diag(SOCKET s, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        send_str(s, "ERR cannot open\n");
        return;
    }
    char chunk[1024];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        send_all(s, chunk, (int)n);
    }
    fclose(f);
}

/* V3: heap buffer overflow. A 16-bit length from the project file is trusted
 * and copied into a fixed 1024-byte heap buffer. */
static void handle_project(SOCKET s, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        send_str(s, "ERR cannot open project\n");
        return;
    }
    unsigned char lenbuf[2] = {0, 0};
    if (fread(lenbuf, 1, 2, f) != 2) {
        fclose(f);
        send_str(s, "ERR short project\n");
        return;
    }
    unsigned len = (unsigned)lenbuf[0] | ((unsigned)lenbuf[1] << 8);
    char *buf = (char *)malloc(1024);
    if (!buf) {
        fclose(f);
        send_str(s, "ERR oom\n");
        return;
    }
    size_t got = fread(buf, 1, len, f); /* deliberate heap overflow when len > 1024 */
    fclose(f);
    char reply[64];
    snprintf(reply, sizeof(reply), "PROJECT OK %u/%u\n", (unsigned)got, len);
    send_str(s, reply);
    free(buf);
}

static DWORD WINAPI client_thread(LPVOID param) {
    SOCKET s = (SOCKET)(uintptr_t)param;
    char hdr[4];
    if (recv_all(s, hdr, 4) == 4) {
        uint32_t len = (uint32_t)(unsigned char)hdr[0] |
                       ((uint32_t)(unsigned char)hdr[1] << 8) |
                       ((uint32_t)(unsigned char)hdr[2] << 16) |
                       ((uint32_t)(unsigned char)hdr[3] << 24);
        if (len > (1u << 20)) len = 1u << 20;
        char *data = (char *)malloc(len + 1);
        if (data) {
            int got = recv_all(s, data, (int)len);
            if (got < 0) got = 0;
            data[got] = 0;
            logmsg("tcp command len=%u", len);
            if (strncmp(data, "IMPORT ", 7) == 0) {
                handle_import(s, data + 7);
            } else if (strncmp(data, "DIAG ", 5) == 0) {
                handle_diag(s, data + 5);
            } else if (strncmp(data, "PROJECT ", 8) == 0) {
                handle_project(s, data + 8);
            } else if (strcmp(data, "PING") == 0) {
                send_str(s, "PONG\n");
            } else {
                send_str(s, "ERR unknown command\n");
            }
            free(data);
        }
    }
    closesocket(s);
    return 0;
}

static DWORD WINAPI tcp_server(LPVOID param) {
    (void)param;
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        logmsg("WSAStartup failed");
        return 1;
    }
    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv == INVALID_SOCKET) {
        logmsg("socket failed");
        WSACleanup();
        return 1;
    }
    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((u_short)g_port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        logmsg("bind failed port=%d err=%d", g_port, WSAGetLastError());
        closesocket(srv);
        WSACleanup();
        return 1;
    }
    listen(srv, SOMAXCONN);
    logmsg("tcp listening on 127.0.0.1:%d", g_port);
    while (!g_stop) {
        SOCKET c = accept(srv, NULL, NULL);
        if (c == INVALID_SOCKET) {
            if (g_stop) break;
            continue;
        }
        HANDLE h = CreateThread(NULL, 0, client_thread, (LPVOID)(uintptr_t)c, 0, NULL);
        if (h) CloseHandle(h);
        else closesocket(c);
    }
    closesocket(srv);
    WSACleanup();
    logmsg("tcp stopped");
    return 0;
}

static DWORD WINAPI pipe_server(LPVOID param) {
    (void)param;
    logmsg("pipe server started");
    while (!g_stop) {
        HANDLE p = CreateNamedPipeA("\\\\.\\pipe\\icslab_admin",
                                    PIPE_ACCESS_DUPLEX,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                    PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, NULL);
        if (p == INVALID_HANDLE_VALUE) {
            Sleep(500);
            continue;
        }
        BOOL ok = ConnectNamedPipe(p, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (ok) {
            char buf[512];
            DWORD n = 0;
            if (ReadFile(p, buf, sizeof(buf) - 1, &n, NULL)) {
                buf[n] = 0;
                logmsg("pipe command: %s", buf);
                if (_strnicmp(buf, "STATUS", 6) == 0) {
                    const char *r = "STATUS OK mode=run\n";
                    DWORD w;
                    WriteFile(p, r, (DWORD)strlen(r), &w, NULL);
                } else if (_strnicmp(buf, "SETMODE", 7) == 0) {
                    const char *r = "SETMODE OK\n"; /* no authentication */
                    DWORD w;
                    WriteFile(p, r, (DWORD)strlen(r), &w, NULL);
                } else {
                    const char *r = "ERR unknown\n";
                    DWORD w;
                    WriteFile(p, r, (DWORD)strlen(r), &w, NULL);
                }
            }
            FlushFileBuffers(p);
            DisconnectNamedPipe(p);
        }
        CloseHandle(p);
    }
    logmsg("pipe server stopped");
    return 0;
}

static void load_config(void) {
    FILE *f = fopen("C:\\ICSLab\\icslab.ini", "r");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *k = line;
        char *v = eq + 1;
        while (*v == ' ' || *v == '\t') v++;
        char *end = v + strlen(v);
        while (end > v && (end[-1] == '\r' || end[-1] == '\n' || end[-1] == ' ')) *--end = 0;
        if (_stricmp(k, "Port") == 0) {
            int p = atoi(v);
            if (p > 0 && p < 65536) g_port = p;
        } else if (_stricmp(k, "Root") == 0) {
            strncpy(g_root, v, sizeof(g_root) - 1);
        }
    }
    fclose(f);
}

static void run_servers(void) {
    CreateDirectoryA("C:\\ICSLab", NULL);
    CreateDirectoryA("C:\\ICSLab\\logs", NULL);
    load_config();
    logmsg("ICSLab starting port=%d root=%s", g_port, g_root);
    HANDLE t1 = CreateThread(NULL, 0, tcp_server, NULL, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, pipe_server, NULL, 0, NULL);
    if (t1) CloseHandle(t1);
    if (t2) CloseHandle(t2);
    while (!g_stop) Sleep(200);
    logmsg("ICSLab stopping");
}

static void WINAPI service_ctrl(DWORD ctrl) {
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        g_status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_ssh, &g_status);
        InterlockedExchange(&g_stop, 1);
        break;
    default:
        break;
    }
    SetServiceStatus(g_ssh, &g_status);
}

static void WINAPI service_main(DWORD argc, char **argv) {
    (void)argc; (void)argv;
    g_ssh = RegisterServiceCtrlHandlerA("ICSLab", service_ctrl);
    if (!g_ssh) return;
    ZeroMemory(&g_status, sizeof(g_status));
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = SERVICE_START_PENDING;
    g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    SetServiceStatus(g_ssh, &g_status);
    g_status.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_ssh, &g_status);
    run_servers();
    g_status.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_ssh, &g_status);
}

int main(int argc, char **argv) {
    if (argc > 1 && _stricmp(argv[1], "--service") == 0) {
        SERVICE_TABLE_ENTRYA table[] = {
            {(LPSTR) "ICSLab", service_main},
            {NULL, NULL},
        };
        if (!StartServiceCtrlDispatcherA(table)) {
            logmsg("StartServiceCtrlDispatcher failed %lu", GetLastError());
            return 1;
        }
        return 0;
    }
    logmsg("ICSLab console mode");
    run_servers();
    return 0;
}
