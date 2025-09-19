# Detect OS
UNAME_S := $(shell uname -s)

# Default flags
CFLAGS = -Wall -Wextra -O2 -pthread
LDFLAGS =

ifeq ($(UNAME_S),Linux)
    CC = clang
    LDFLAGS = -lssl -lcrypto
endif

ifeq ($(UNAME_S),Darwin)
    CC = clang
    # Homebrew OpenSSL path
    OPENSSL_PREFIX := /opt/homebrew/opt/openssl@3
    CFLAGS += -I$(OPENSSL_PREFIX)/include
    LDFLAGS += -L$(OPENSSL_PREFIX)/lib -lssl -lcrypto
endif

ifeq ($(OS),Windows_NT)
    CC = gcc
    # Update paths for your Windows OpenSSL installation
    CFLAGS += -I"C:/OpenSSL-Win64/include"
    LDFLAGS += -L"C:/OpenSSL-Win64/lib" -lssl -lcrypto -lws2_32 -lcrypt32
endif

all: server client

server: server.c
	$(CC) $(CFLAGS) server.c -o server $(LDFLAGS)

client: client.c
	$(CC) $(CFLAGS) client.c -o client $(LDFLAGS)

clean:
	rm -f server client
