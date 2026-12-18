#include "scanner.h"

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>

bool is_public_ipv4(uint32_t ip) {
    uint8_t b0 = (uint8_t)((ip >> 24) & 0xFFu);
    uint8_t b1 = (uint8_t)((ip >> 16) & 0xFFu);
    if (b0 == 0 || b0 == 10 || b0 == 127) return false;
    if (b0 == 100 && (b1 >= 64 && b1 <= 127)) return false;
    if (b0 == 169 && b1 == 254) return false;
    if (b0 == 172 && (b1 >= 16 && b1 <= 31)) return false;
    if (b0 == 192 && b1 == 168) return false;
    if (b0 >= 224) return false;
    return true;
}

bool is_public_ipv6(const uint8_t a[16]) {
    bool all_zero = true, loopback = true;
    for (int i = 0; i < 16; ++i) {
        if (a[i] != 0) all_zero = false;
        if (i < 15 && a[i] != 0) loopback = false;
    }
    if (all_zero || (loopback && a[15] == 1)) return false;

    bool v4_mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (a[i] != 0) v4_mapped = false;
    }
    if (v4_mapped && a[10] == 0xFF && a[11] == 0xFF) {
        uint32_t v4 = ((uint32_t)a[12] << 24) | ((uint32_t)a[13] << 16) |
                      ((uint32_t)a[14] << 8) | (uint32_t)a[15];
        return is_public_ipv4(v4);
    }

    if ((a[0] & 0xFEu) == 0xFCu) return false;
    if (a[0] == 0xFEu && (a[1] & 0xC0u) == 0x80u) return false;
    if (a[0] == 0xFFu) return false;
    return true;
}

static bool check_sockaddr_public(const struct sockaddr *sa, char *ip_out, size_t len) {
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)sa;
        inet_ntop(AF_INET, (void *)&s->sin_addr, ip_out, len);
        return is_public_ipv4(ntohl(s->sin_addr.s_addr));
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        inet_ntop(AF_INET6, (void *)&s6->sin6_addr, ip_out, len);
        return is_public_ipv6(s6->sin6_addr.s6_addr);
    }
    return false;
}

static void wide_to_utf8_oneline(const wchar_t *ws, char *out, size_t out_len) {
    if (!out || out_len == 0) return;
    out[0] = '\0';
    if (!ws) return;

    int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, out, (int)out_len, NULL, NULL);
    if (n <= 0) {
        out[0] = '\0';
        return;
    }
    for (size_t i = 0; out[i] != '\0'; ++i) {
        if (out[i] == '\r' || out[i] == '\n') {
            out[i] = ' ';
        }
    }
    trim_str(out);
}

static void format_filetime_date(const FILETIME *ft, char *out, size_t out_len) {
    SYSTEMTIME st;
    if (ft && FileTimeToSystemTime(ft, &st)) {
        snprintf(out, out_len, "%04u-%02u-%02u", st.wYear, st.wMonth, st.wDay);
    }
}

static void describe_winhttp_tls_error(DWORD err, char *out, size_t out_len, ScanResult *res) {
    switch (err) {
#ifdef ERROR_WINHTTP_SECURE_INVALID_CA
        case ERROR_WINHTTP_SECURE_INVALID_CA:
            safe_copy(out, "Untrusted root Certificate Authority (CA)", out_len);
            add_flag(res, 40, "SSL certificate issued by an untrusted CA");
            break;
#endif
#ifdef ERROR_WINHTTP_SECURE_CERT_CN_INVALID
        case ERROR_WINHTTP_SECURE_CERT_CN_INVALID:
            safe_copy(out, "SSL certificate domain name mismatch", out_len);
            add_flag(res, 40, "SSL certificate does not match domain name");
            break;
#endif
#ifdef ERROR_WINHTTP_SECURE_CERT_DATE_INVALID
        case ERROR_WINHTTP_SECURE_CERT_DATE_INVALID:
            safe_copy(out, "SSL certificate expired or not yet valid", out_len);
            add_flag(res, 35, "SSL certificate is expired or has invalid dates");
            break;
#endif
#ifdef ERROR_WINHTTP_SECURE_CERT_REVOKED
        case ERROR_WINHTTP_SECURE_CERT_REVOKED:
            safe_copy(out, "SSL certificate has been revoked", out_len);
            add_flag(res, 50, "SSL certificate has been revoked");
            break;
#endif
#ifdef ERROR_WINHTTP_SECURE_FAILURE
        case ERROR_WINHTTP_SECURE_FAILURE:
            safe_copy(out, "TLS/SSL certificate verification failed", out_len);
            add_flag(res, 35, "TLS/SSL security verification failed");
            break;
#endif
        default:
            snprintf(out, out_len, "HTTPS check failed (WinHTTP error %lu)",
                     (unsigned long)err);
            add_flag(res, 18, "Could not complete HTTPS verification (error %lu)",
                     (unsigned long)err);
            break;
    }
}

static void inspect_winhttp_tls(const ParsedURL *url, AuthInfo *auth, ScanResult *res) {
    auth->tls_checked = true;

    wchar_t whost[MAX_HOST_LEN];
    if (MultiByteToWideChar(CP_UTF8, 0, url->host, -1, whost, MAX_HOST_LEN) <= 0) {
        safe_copy(auth->tls_status, "Invalid hostname encoding", sizeof(auth->tls_status));
        return;
    }

    HINTERNET hSession = WinHttpOpen(L"LinkQRScanner/1.0",
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        safe_copy(auth->tls_status, "WinHTTP initialization failed", sizeof(auth->tls_status));
        return;
    }

    WinHttpSetTimeouts(hSession, 5000, 5000, 5000, 5000);

    HINTERNET hConnect = WinHttpConnect(hSession, whost, (INTERNET_PORT)url->port, 0);
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        safe_copy(auth->tls_status, "HTTPS connect failed", sizeof(auth->tls_status));
        add_flag(res, 18, "HTTPS connect failed on port %d", url->port);
        return;
    }

    /* Use HEAD with redirects and cookies disabled: verifies TLS cert without loading page body. */
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"HEAD", L"/",
                                            NULL, WINHTTP_NO_REFERER,
                                            WINHTTP_DEFAULT_ACCEPT_TYPES,
                                            WINHTTP_FLAG_SECURE);
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return;
    }

    DWORD disable_flags = WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES;
    WinHttpSetOption(hRequest, WINHTTP_OPTION_DISABLE_FEATURE,
                     &disable_flags, sizeof(disable_flags));

    BOOL ok = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                                 WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    if (ok) {
        ok = WinHttpReceiveResponse(hRequest, NULL);
    }

    if (!ok) {
        DWORD err = GetLastError();
        describe_winhttp_tls_error(err, auth->tls_status, sizeof(auth->tls_status), res);
    } else {
        auth->tls_valid = true;
        safe_copy(auth->tls_status, "Trusted Windows CA certificate matches domain",
                  sizeof(auth->tls_status));

        WINHTTP_CERTIFICATE_INFO certInfo;
        memset(&certInfo, 0, sizeof(certInfo));
        DWORD cbSize = sizeof(certInfo);
        if (WinHttpQueryOption(hRequest, WINHTTP_OPTION_SECURITY_CERTIFICATE_STRUCT,
                               &certInfo, &cbSize)) {
            wide_to_utf8_oneline(certInfo.lpszIssuerInfo,
                                 auth->tls_issuer, sizeof(auth->tls_issuer));
            format_filetime_date(&certInfo.ftStart, auth->tls_from, sizeof(auth->tls_from));
            format_filetime_date(&certInfo.ftExpiry, auth->tls_to, sizeof(auth->tls_to));

            if (certInfo.lpszSubjectInfo) LocalFree((HLOCAL)certInfo.lpszSubjectInfo);
            if (certInfo.lpszIssuerInfo)  LocalFree((HLOCAL)certInfo.lpszIssuerInfo);
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
}

void check_domain_authenticity(const ParsedURL *url, AuthInfo *auth, ScanResult *res) {
    if (!url || !auth || !res || !url->valid || !url->is_web) return;
    memset(auth, 0, sizeof(*auth));

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", url->port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *list = NULL;
    int rc = getaddrinfo(url->host, port_str, &hints, &list);
    if (rc != 0 || !list) {
        add_flag(res, 35, "Domain does not exist or failed DNS lookup");
        return;
    }

    bool have_public = false;
    for (struct addrinfo *p = list; p; p = p->ai_next) {
        char ipbuf[64];
        if (!check_sockaddr_public(p->ai_addr, ipbuf, sizeof(ipbuf))) {
            auth->blocked_private_ip = true;
            safe_copy(auth->ip, ipbuf, sizeof(auth->ip));
            break;
        }
        if (!have_public) {
            safe_copy(auth->ip, ipbuf, sizeof(auth->ip));
            have_public = true;
        }
    }
    freeaddrinfo(list);

    if (auth->blocked_private_ip) {
        add_flag(res, 50, "Domain resolves to private IP '%s' (SSRF blocked)", auth->ip);
        return;
    }
    if (!have_public) {
        add_flag(res, 35, "No reachable public IP found for domain");
        return;
    }

    auth->dns_ok = true;
    if (strcmp(url->scheme, "https") == 0 || url->port == 443) {
        inspect_winhttp_tls(url, auth, res);
    }
}
