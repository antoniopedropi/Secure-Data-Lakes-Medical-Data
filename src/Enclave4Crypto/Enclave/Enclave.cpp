/*
 * Copyright (C) 2011-2021 Intel Corporation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *   * Neither the name of Intel Corporation nor the names of its
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include "Enclave.h"
#include "Enclave_t.h" /* print_string */
#include <stdarg.h>
#include <stdio.h> /* vsnprintf */
#include <string.h>
#include "sgx_tcrypto.h"

void* pubkeyOurEnclave;
uint8_t* outmac = (uint8_t*) malloc(sizeof(uint8_t) * SGX_AESGCM_MAC_SIZE);
sgx_aes_gcm_128bit_tag_t* mac = (sgx_aes_gcm_128bit_tag_t*) malloc(sizeof(sgx_aes_gcm_128bit_tag_t) * SGX_AESGCM_MAC_SIZE);


// const sgx_aes_gcm_128bit_key_t key1 = {
//     0x00, 0x01, 0x02, 0x03, 
//     0x04, 0x05, 0x06, 0x07, 
//     0x08, 0x09, 0x0A, 0x0B, 
//     0x0C, 0x0D, 0x0E, 0x0F 
// };

const sgx_aes_gcm_128bit_key_t key1 = {
    0xAB, 0xF2, 0x3D, 0x8E,
    0x57, 0x0A, 0xC9, 0x6B,
    0xD4, 0x1F, 0xE8, 0x9C, 
    0x24, 0x5B, 0xA3, 0x70
};

    const uint8_t iv[12] = { 
    0xA0, 0xA1, 0xA2, 0xA3, 
    0xA4, 0xA5, 0xA6, 0xA7, 
    0xA8, 0xA9, 0xAA, 0xAB 
};

// const uint8_t aad[20] = {
//     0x00, 0x01, 0x02, 0x03, 
//     0x04, 0x05, 0x06, 0x07, 
//     0x08, 0x09, 0x0A, 0x0B, 
//     0x0C, 0x0D, 0x0E, 0x0F, 
//     0x10, 0x11, 0x12, 0x13 
// };

const uint8_t aad[] = {};

/* 
 * printf: 
 *   Invokes OCALL to display the enclave buffer to the terminal.
 */
int printf(const char* fmt, ...)
{
    char buf[BUFSIZ] = { '\0' };
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, BUFSIZ, fmt, ap);
    va_end(ap);
    ocall_print_string(buf);
    return (int)strnlen(buf, BUFSIZ - 1) + 1;
}


void print_hex(const unsigned char* array, int size) {
    printf("\n");
    for (int i = 0; i < size; i++) {
        printf("%02X", array[i]);
        if ((i + 1) % 16 == 0) {
            printf("\n");
        } else {
            printf(" ");
        }
    }
    printf("\n");
}


sgx_status_t create_symmetricKey(int n_byte_size, int e_byte_size, unsigned char* p_n, unsigned char* symmetric){
    
    //printf("\nFROM ENCLAVE: %d\n ", n_byte_size);


    //print_hex(p_n, n_byte_size);

    unsigned char p_e[e_byte_size] = {0x01, 0x00, 0x01, 0x00}; // Public exponent 0x10001

    sgx_status_t status;

    status = sgx_create_rsa_pub1_key(n_byte_size, e_byte_size, p_n, p_e, &pubkeyOurEnclave);
    
    if (status != SGX_SUCCESS) {
        printf("Failed to create rsa pub key\n");
        return status;
    }

    printf("\nSymmetric key (Just for Demonstration Porpuse):\n");
    for(int i = 0; i < 16; i++){
        printf("0x%02x ", key1[i]);
    }
    printf("\n");

     // Data to encrypt - Key
    unsigned char data1[] = "AB F2 3D 8E 57 0A C9 6B D4 1F E8 9C 24 5B A3 70";
        

    uint32_t data_size1 = (uint32_t)strlen((char*)data1);
    // uint32_t data_size1 = 16;
    //printf("%d\n", data_size1);

    

    unsigned char encrypted_data1[n_byte_size];
    size_t encrypted_data_size1 = n_byte_size;

    status = sgx_rsa_pub_encrypt_sha256(pubkeyOurEnclave, encrypted_data1, &encrypted_data_size1, data1, data_size1);
    if (status != SGX_SUCCESS) {
        printf("Failed to encrypt data\n");
        return status;
    }

    // printf("Encrypted Data:\n");
    // printf("%s\n", encrypted_data1);
    // print_hex(encrypted_data1, encrypted_data_size1);

    // printf("%ld\n", encrypted_data_size1 );

    // memcpy(symmetric, encrypted_data1, encrypted_data_size1);

     for(int i = 0; i < encrypted_data_size1; i++){
        symmetric[i] = encrypted_data1[i];
    }

    // encrypted_data_size = (int)encrypted_data_size1;

    // status = sgx_create_rsa_pub1_key(n_byte_size, e_byte_size, p_n, p_e, &pubkeyOurEnclave);
    return SGX_SUCCESS;
}

uint8_t* cipher_wSymmetric(uint8_t* text, uint32_t sz, uint32_t ciphersz){
    // printf("\n text: ["); 
    // for(int i = 0; i < sz; i++){
    //     printf("%c", text[i]); 
    // }
    // printf("]\n"); 

    sgx_status_t status;

    // outmac = (uint8_t*) malloc(sizeof(uint8_t) * SGX_AESGCM_MAC_SIZE);
    // outmac = (uint8_t*) malloc(sizeof(uint8_t) * 16);s
    // outmac = NULL;

    
    uint32_t text_len = sz;
    uint8_t* enc_data = (uint8_t*) malloc(sizeof(uint8_t) * sz);
    // uint8_t* enc_data = (uint8_t*) malloc(sizeof(uint8_t) * sz);
    // uint8_t* decrypted_data = (uint8_t*) malloc(sizeof(uint8_t) * sz);
    uint8_t* decrypted_data = NULL;


    // printf("\nFUCKING KEY MEN\n");
    // for(int i = 0; i < SGX_AESGCM_MAC_SIZE; i++){
    //     printf("b'%02x' ", key1[i]);
    // }
    // printf("\nFUCKING KEY MEN\n");
    // uint8_t decrypted_data[text_len];

    // Perform AES-GCM encryption
    status = sgx_rijndael128GCM_encrypt(&key1, text, sz, enc_data, iv, sizeof(iv), aad, sizeof(aad), mac);
    if (status != SGX_SUCCESS) {
        printf("AES-GCM encryption failed: 0x%x\n", status);
        // return status;
    }

    // Copy the MAC value to the provided buffer
    // for (int i = 0; i < SGX_AESGCM_MAC_SIZE; i++) {
    //     outmac[i] = (*mac)[i];
    // }

    uint32_t enc_size = (uint32_t)strlen((char*)enc_data);
    ciphersz = enc_size;
    decrypted_data = (uint8_t*) malloc(sizeof(uint8_t) * enc_size);

 

    //  memcpy(globalMac, mac, SGX_AESGCM_MAC_SIZE * sizeof(sgx_aes_gcm_128bit_tag_t));

    // Print the MAC (tag)
    // printf("\nMAC (tag): ");
    for (int i = 0; i < SGX_AESGCM_MAC_SIZE; i++) {
        for (size_t j = 0; j < sizeof(sgx_aes_gcm_128bit_tag_t); j++) {
        outmac[j] = (uint8_t)mac[i][j];
        // printf("%hx ", mac[i]);
        // printf("%x-", mac[i]);
        // printf("%x ", globalMac[i]);
        // printf("%c ", mac[i]);
        // printf("\n");
        }
        break;
    }
    // printf("\n");

    //   printf("\nGLOBALMAC (tag): ");
    // for (int i = 0; i < SGX_AESGCM_MAC_SIZE; i++) {
    //         for (size_t j = 0; j < sizeof(sgx_aes_gcm_128bit_tag_t); j++) {

    //     // printf("%hx ", mac[i]);
    //     printf(" %c ", mac[i][j]);
    //     }
    //     break;
    // }

    // printf("\noutmac: \n");
    // for (int i = 0; i < SGX_AESGCM_MAC_SIZE; i++) {
    //     printf("[%x] ", outmac[i]);
    // }        
    //  printf("\n\nAES rijndaell Encrypted data: ");
    // printf("["); 
    // for(uint32_t i = 0; i < enc_size; i++){
    //     // cipher[i] = enc_data[i];
    //     printf("%c ", enc_data[i]);
    // }
    // printf("]\n"); 

    status = sgx_rijndael128GCM_decrypt(&key1, enc_data, enc_size, decrypted_data, iv, sizeof(iv), aad, sizeof(aad), mac);
    if (status != SGX_SUCCESS) {
        printf("AES-GCM decryption failed: 0x%x\n", status);
        // return status;
    }

    printf("\n["); 
    for(int i = 0; i < sz; i++){
        printf("%c", decrypted_data[i]); 
    }
    printf("]\n"); 


    // printf("\nFROM ENCLAVE: %s\n", data);

    return enc_data;
}

uint8_t* getMac(){
    return outmac;
}