#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <openssl/md5.h>
#include <stdlib.h>

// Function to compute MD5 hash
void computeMD5(unsigned char* input, size_t length, uint8_t output[16]) {
    MD5_CTX ctx;
    MD5_Init(&ctx);
    MD5_Update(&ctx, input, length);
    MD5_Final(output, &ctx);
}

int main() {

    FILE* fp = fopen("EnclavePubKey.bin", "r");


    int size;
    fscanf(fp, "%d", &size);
    printf("size: %d\n", size);

    int exp;
    fscanf(fp, "%d", &exp);
    printf("exp: %d\n", exp);


    unsigned char* in = (unsigned char*) malloc(sizeof(unsigned char) * size);
    for (int i = 0; i < size; i++) {
        unsigned int byte;
        fscanf(fp, "%x", &byte);
        in[i] = (unsigned char)byte;
        printf("%02X ", in[i]);
    }
    printf("\n");
    fclose(fp);



    unsigned char input[] = ""; // Example input
    uint8_t rand[16];

    // Compute MD5 hash
    computeMD5(in, strlen((char*)in), rand);


    FILE* fp1 = fopen("Nonce.bin", "wb");
    // Print the MD5 hash in hexadecimal format
    fprintf(fp1, "%d\n", 16);
    printf("MD5(input) = ");
    for (int i = 0; i < 16; ++i) {
        fprintf(fp1, "%c", rand[i]);
        printf("%02X", rand[i]);
    }
    printf("\n");

    fclose(fp1);
    return 0;
}
