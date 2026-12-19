#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <openssl/ssl.h>

#define MAX_CONNS 64
#define MAX_FRAME_BUF 8192

typedef struct {
    int fd;
    SSL *ssl;
    uint32_t sid;
    int ready;
    pthread_mutex_t lock;
    int lock_init;
} H2Conn;

static SSL_CTX *g_ctx = NULL;
static SSL_SESSION *g_sess = NULL;
static H2Conn g_pool[MAX_CONNS];
static int g_pool_len = 0;

static const uint8_t H2_PREFACE[52] = {
    'P','R','I',' ','*',' ','H','T','T','P','/','2','.','0','\r','\n',
    '\r','\n','S','M','\r','\n','\r','\n',
    0x00, 0x00, 0x06, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x0f, 0xff, 0xff
};

static inline void write_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

static void init_ssl_ctx(void) {
    if (g_ctx) return;
    SSL_library_init();
    g_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(g_ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(g_ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_session_cache_mode(g_ctx, SSL_SESS_CACHE_CLIENT);
    SSL_CTX_set_options(g_ctx, SSL_OP_NO_COMPRESSION);
#ifdef SSL_OP_ENABLE_KTLS
    SSL_CTX_set_options(g_ctx, SSL_OP_ENABLE_KTLS);
#endif
    SSL_CTX_set_ciphersuites(g_ctx, "TLS_AES_128_GCM_SHA256");
    SSL_CTX_set_cipher_list(g_ctx, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256");
    static const unsigned char alpn[] = { 2, 'h', '2' };
    SSL_CTX_set_alpn_protos(g_ctx, alpn, sizeof(alpn));
}

static void ensure_slot_locks(void) {
    for (int i = 0; i < MAX_CONNS; i++) {
        if (!g_pool[i].lock_init) {
            pthread_mutex_init(&g_pool[i].lock, NULL);
            g_pool[i].lock_init = 1;
            g_pool[i].fd = -1;
        }
    }
}

static void close_slot_locked(int i) {
    if (g_pool[i].ssl) {
        SSL_set_shutdown(g_pool[i].ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
        SSL_free(g_pool[i].ssl);
        g_pool[i].ssl = NULL;
    }
    if (g_pool[i].fd > 0) {
        close(g_pool[i].fd);
        g_pool[i].fd = -1;
    }
    g_pool[i].ready = 0;
    g_pool[i].sid = 0;
}

static int open_slot_locked(int i, const char *ip, const char *sni, int port) {
    close_slot_locked(i);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;

    int one = 1;
    int buf_sz = 1024 * 1024;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef TCP_QUICKACK
    setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &one, sizeof(one));
#endif
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

    struct timeval tv = { .tv_sec = 3, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        close(fd);
        return 0;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 0;
    }

    SSL *ssl = SSL_new(g_ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, sni);
    if (g_sess) SSL_set_session(ssl, g_sess);

    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        close(fd);
        return 0;
    }

    if (!g_sess) g_sess = SSL_get1_session(ssl);

    if (SSL_write(ssl, H2_PREFACE, sizeof(H2_PREFACE)) <= 0) {
        SSL_set_shutdown(ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
        SSL_free(ssl);
        close(fd);
        return 0;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    g_pool[i].fd = fd;
    g_pool[i].ssl = ssl;
    g_pool[i].sid = 1;
    g_pool[i].ready = 1;
    return 1;
}

static int ssl_write_nonblock(int slot, const uint8_t *buf, int len) {
    H2Conn *c = &g_pool[slot];
    int r = SSL_write(c->ssl, buf, len);
    if (r > 0) return 1;
    int err = SSL_get_error(c->ssl, r);
    if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
        return 0;
    }
    close_slot_locked(slot);
    return 0;
}

int fast_h2_warm(const char *ip, const char *sni, int port, int count) {
    if (count > MAX_CONNS) count = MAX_CONNS;
    if (count < 1) count = 1;
    init_ssl_ctx();
    ensure_slot_locks();
    int ok = 0;
    for (int i = 0; i < count; i++) {
        pthread_mutex_lock(&g_pool[i].lock);
        if (open_slot_locked(i, ip, sni, port)) ok++;
        pthread_mutex_unlock(&g_pool[i].lock);
    }
    g_pool_len = count;
    return ok;
}

int fast_h2_fire_one(int slot, const uint8_t *buf, size_t len, size_t data_off) {
    if (slot < 0 || slot >= g_pool_len || !buf || len < 18 || len > MAX_FRAME_BUF) return 0;
    uint8_t tmp[MAX_FRAME_BUF];
    memcpy(tmp, buf, len);
    pthread_mutex_lock(&g_pool[slot].lock);
    H2Conn *c = &g_pool[slot];
    int ok = 0;
    if (c->ready && c->ssl) {
        uint32_t sid = c->sid;
        c->sid += 2;
        write_be32(tmp + 5, sid);
        write_be32(tmp + data_off + 5, sid);
        ok = ssl_write_nonblock(slot, tmp, (int)len);
    }
    pthread_mutex_unlock(&g_pool[slot].lock);
    return ok;
}

int fast_h2_fire_all(const uint8_t *buf, size_t len, size_t data_off, int count) {
    if (!buf || len < 18 || len > MAX_FRAME_BUF || g_pool_len <= 0) return 0;
    uint8_t tmp[MAX_FRAME_BUF];
    memcpy(tmp, buf, len);
    int sent = 0;
    for (int i = 0; i < count; i++) {
        int slot = i % g_pool_len;
        pthread_mutex_lock(&g_pool[slot].lock);
        H2Conn *c = &g_pool[slot];
        if (c->ready && c->ssl) {
            uint32_t sid = c->sid;
            c->sid += 2;
            write_be32(tmp + 5, sid);
            write_be32(tmp + data_off + 5, sid);
            if (ssl_write_nonblock(slot, tmp, (int)len)) sent++;
        }
        pthread_mutex_unlock(&g_pool[slot].lock);
    }
    return sent;
}

int fast_h2_keepalive(const uint8_t *ka_buf, size_t len, const char *ip, const char *sni, int port) {
    if (!ka_buf || len < 9 || len > MAX_FRAME_BUF) return 0;
    uint8_t tmp[MAX_FRAME_BUF];
    memcpy(tmp, ka_buf, len);
    int ok = 0;
    for (int i = 0; i < g_pool_len; i++) {
        pthread_mutex_lock(&g_pool[i].lock);
        H2Conn *c = &g_pool[i];
        if (!c->ready || !c->ssl) {
            open_slot_locked(i, ip, sni, port);
            pthread_mutex_unlock(&g_pool[i].lock);
            continue;
        }
        uint8_t discard[4096];
        while (SSL_read(c->ssl, discard, sizeof(discard)) > 0) {}
        uint32_t sid = c->sid;
        c->sid += 2;
        write_be32(tmp + 5, sid);
        if (ssl_write_nonblock(i, tmp, (int)len)) ok++;
        else open_slot_locked(i, ip, sni, port);
        pthread_mutex_unlock(&g_pool[i].lock);
    }
    return ok;
}

int fast_h2_read_raw(int slot, uint8_t *out, int out_cap) {
    if (slot < 0 || slot >= g_pool_len || !out || out_cap <= 0) return 0;
    pthread_mutex_lock(&g_pool[slot].lock);
    H2Conn *c = &g_pool[slot];
    int total = 0;
    if (c->ready && c->ssl) {
        while (total < out_cap) {
            int r = SSL_read(c->ssl, out + total, out_cap - total);
            if (r > 0) total += r;
            else break;
        }
    }
    pthread_mutex_unlock(&g_pool[slot].lock);
    return total;
}

void fast_h2_close(void) {
    for (int i = 0; i < MAX_CONNS; i++) {
        if (g_pool[i].lock_init) {
            pthread_mutex_lock(&g_pool[i].lock);
            close_slot_locked(i);
            pthread_mutex_unlock(&g_pool[i].lock);
        }
    }
    g_pool_len = 0;
}