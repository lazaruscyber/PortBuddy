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

#define BUF_SIZE 1024
#define KEY_LEN 32

SSL_CTX *ctx;
SSL *ssl;
int sockfd;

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
            printf("\nServer: %s\n> ", msg);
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

int main(int argc, char *argv[]) {
    if(argc < 3) {
        printf("Usage: %s <server_ip> <server_port>\n", argv[0]);
        return 1;
    }

    char *server_ip = argv[1];
    int port = atoi(argv[2]);

    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    ctx = SSL_CTX_new(TLS_client_method());
    if(!ctx) { ERR_print_errors_fp(stderr); exit(1); }

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if(sockfd < 0) { perror("socket"); exit(1); }

    struct sockaddr_in server_addr;
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(port);
    inet_pton(AF_INET, server_ip, &server_addr.sin_addr);

    if(connect(sockfd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
        perror("connect"); exit(1);
    }

    ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sockfd);

    if(SSL_connect(ssl) <= 0) {
        ERR_print_errors_fp(stderr);
        exit(1);
    }
    printf("TLS connection established!\n");

    // PROMPT USER FOR SERVER AUTH KEY
    char auth_key[KEY_LEN + 1];
    printf("Enter server authentication key: ");
    fgets(auth_key, sizeof(auth_key), stdin);
    auth_key[strcspn(auth_key, "\n")] = 0; // Remove newline

    // Send authentication key to server
    SSL_write(ssl, auth_key, KEY_LEN);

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
        printf("> ");
        fflush(stdout);
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sockfd);
    SSL_CTX_free(ctx);
    return 0;
}
