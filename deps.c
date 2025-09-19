#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

int main() {
    printf("Checking for OpenSSL development libraries...\n");

#ifdef _WIN32
    // Windows: Check for OpenSSL folder
    if (GetFileAttributes("C:\\OpenSSL-Win64") == INVALID_FILE_ATTRIBUTES) {
        printf("OpenSSL not found.\n");
        printf("Please install OpenSSL for Windows:\n");
        printf("https://slproweb.com/products/Win32OpenSSL.html\n");
        return 1;
    } else {
        printf("OpenSSL detected.\n");
    }
#else
    // Linux/macOS: try to see if openssl command exists
    if (system("which openssl > /dev/null 2>&1") != 0) {
        printf("OpenSSL not found. Installing...\n");

#ifdef __APPLE__
        if (system("brew install openssl") != 0) {
            printf("Failed to install OpenSSL via Homebrew. Please install manually.\n");
            return 1;
        }
#elif __linux__
        if (system("sudo apt update && sudo apt install -y libssl-dev") != 0) {
            printf("Failed to install libssl-dev. Please install manually.\n");
            return 1;
        }
#endif

        printf("OpenSSL installed.\n");
    } else {
        printf("OpenSSL detected.\n");
    }
#endif

    printf("Dependency check complete. You can now run 'make'.\n");
    return 0;
}
