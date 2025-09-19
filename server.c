#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <unistd.h>
#include <arpa/inet.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#define PORT 6000
#define BUF_SIZE 1024
#define KEY_LEN 32

SSL_CTX *ctx;
SSL *ssl;

int client_sock;

// 64-bit network byte order helpers
uint64_t ntohll(uint64_t val) {
    uint32_t high = ntohl(val >> 32);
    uint32_t low = ntohl(val & 0xFFFFFFFF);
    return ((uint64_t)low << 32) | high;
}

uint64_t htonll(uint64_t val) {
    uint32_t high = htonl(val >> 32);
    uint32_t low = htonl(val & 0xFFFFFFFF);
    return ((uint64_t)low << 32) | high;
}

// Generate random authentication key
void generate_key(char *key, int len) {
    const char *chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for(int i = 0; i < len; i++)
        key[i] = chars[rand() % 62];
    key[len] = '\0';
}

void *recv_thread(void *arg) {
    SSL *ssl_conn = (SSL*)arg;
    char buf[BUF_SIZE];

    while(1) {
        char type;
        int n = SSL_read(ssl_conn, &type, 1);
        if(n <= 0) break;

        if(type == 'M') {
            uint32_t len;
            SSL_read(ssl_conn, &len, 4);
            len = ntohl(len);
            char *msg = malloc(len + 1);
            SSL_read(ssl_conn, msg, len);
            msg[len] = '\0';
            printf("\nClient: %s\n> ", msg);
            fflush(stdout);
            free(msg);
        } else if(type == 'F') {
            uint32_t fname_len;
            SSL_read(ssl_conn, &fname_len, 4);
            fname_len = ntohl(fname_len);
            char *fname = malloc(fname_len + 1);
            SSL_read(ssl_conn, fname, fname_len);
            fname[fname_len] = '\0';

            uint64_t fsize;
            SSL_read(ssl_conn, &fsize, 8);
            fsize = ntohll(fsize);

            FILE *fp = fopen(fname, "wb");
            if(!fp) { perror("fopen"); free(fname); continue; }

            uint64_t received = 0;
            while(received < fsize) {
                int chunk = SSL_read(ssl_conn, buf, BUF_SIZE);
                fwrite(buf, 1, chunk, fp);
                received += chunk;
            }
            fclose(fp);
            printf("\nFile received: %s (%llu bytes)\n> ", fname, (unsigned long long)fsize);
            fflush(stdout);
            free(fname);
        }
    }
    return NULL;
}

int main() {
    srand((unsigned int)time(NULL));

    // Generate authentication key
    char auth_key[KEY_LEN + 1];
    generate_key(auth_key, KEY_LEN);
    printf("Server authentication key for this session: %s\n", auth_key);

    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    ctx = SSL_CTX_new(TLS_server_method());
    if(!ctx) { ERR_print_errors_fp(stderr); exit(1); }

    if(SSL_CTX_use_certificate_file(ctx, "server.crt", SSL_FILETYPE_PEM) <= 0 ||
       SSL_CTX_use_PrivateKey_file(ctx, "server.key", SSL_FILETYPE_PEM) <= 0) {
        ERR_print_errors_fp(stderr);
        exit(1);
    }

    int sockfd;
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if(sockfd < 0) { perror("socket"); exit(1); }

    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    if(bind(sockfd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("bind"); exit(1); }
    listen(sockfd, 1);
    printf("Waiting for connection on port %d...\n", PORT);

    client_sock = accept(sockfd, (struct sockaddr*)&addr, &addrlen);
    if(client_sock < 0) { perror("accept"); exit(1); }

    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, client_sock);
    if(SSL_accept(ssl) <= 0) { ERR_print_errors_fp(stderr); exit(1); }
    printf("TLS connection established!\n");

    // Receive auth key from client
    char recv_key[KEY_LEN + 1];
    SSL_read(ssl, recv_key, KEY_LEN);
    recv_key[KEY_LEN] = '\0';

    if(strcmp(auth_key, recv_key) != 0) {
        printf("Client provided wrong key. Disconnecting.\n");
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(client_sock);
        SSL_CTX_free(ctx);
        return 1;
    }

    printf("Client authenticated successfully!\n> ");

    pthread_t t;
    pthread_create(&t, NULL, recv_thread, ssl);

    char input[BUF_SIZE];
    while(fgets(input, sizeof(input), stdin)) {
        input[strcspn(input, "\n")] = 0;

        if(strncmp(input, "/send ", 6) == 0) {
            char *filename = input + 6;
            FILE *fp = fopen(filename, "rb");
            if(!fp) { perror("fopen"); continue; }

            fseek(fp, 0, SEEK_END);
            uint64_t fsize = ftell(fp);
            fseek(fp, 0, SEEK_SET);

            uint32_t fname_len = htonl(strlen(filename));
            uint64_t net_fsize = htonll(fsize);
            char type = 'F';

            SSL_write(ssl, &type, 1);
            SSL_write(ssl, &fname_len, 4);
            SSL_write(ssl, filename, strlen(filename));
            SSL_write(ssl, &net_fsize, 8);

            char buf[BUF_SIZE];
            size_t n;
            while((n = fread(buf, 1, BUF_SIZE, fp)) > 0)
                SSL_write(ssl, buf, n);
            fclose(fp);
            printf("File sent: %s (%llu bytes)\n> ", filename, (unsigned long long)fsize);
        } else {
            char type = 'M';
            uint32_t len = htonl(strlen(input));
            SSL_write(ssl, &type, 1);
            SSL_write(ssl, &len, 4);
            SSL_write(ssl, input, strlen(input));
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(client_sock);
    SSL_CTX_free(ctx);
    return 0;
}
