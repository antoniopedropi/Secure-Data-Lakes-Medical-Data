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
#include <cstring>
#include "Enclave.h"
#include "Enclave_t.h" /* print_string */
#include <stdarg.h>
#include <stdio.h> /* vsnprintf */
#include <string.h>
#include <vector>
#define SIZE 1000000

#include <assert.h>
#include "sgx_tkey_exchange.h"
#include "sgx_tcrypto.h"
#include "string.h"
#include "sgx_key.h"
#include "sgx_urts.h"
#include <sgx_report.h>
#include "sgx_utils.h"
#include <iostream>

using namespace std;

char* medicalbuf[SIZE];
// Pointer to store the newly created RSA public key


// int mod_size = sizeof(modulus);
// int exp_size = sizeof(public_exponent);

//fill(begin(medicalbuf), end(medicalbuf), "Empty");

void printStorage();
int findEmpty();

sgx_report_t create_enclave_report(const sgx_target_info_t* target_info) {
    sgx_report_t report;
    sgx_status_t ret;
    ret=sgx_create_report(target_info, nullptr, &report);
    return report;
}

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

//char* medicaldata[10];



// Function for securely storing medical data
void secure_store_data(char* data) {
    // printStorage();

    int index = findEmpty();
    // printf("next index: %d\n", index);s

    medicalbuf[index] = new char[strlen(data) + 1];
    strncpy(const_cast<char*>(medicalbuf[index]), data, strlen(data) + 1);
    // int index1 = findEmpty();
    // printf("next index: %d\n", index1);
    // printf("FROM INSIDE OF THE ENCLAVE: %s\n", data);
    printStorage();
}

// Function for securely computing the mean of two numbers
void secure_compute_mean() {
    float mean = 0;
    float counter = 0;
    for(int i = 0; i < SIZE; i++){
         char* current = medicalbuf[i];
        if(NULL != current){
            int currentInt = atoi(current);
            mean += currentInt;
            counter++;
        }
    }
    ocall_send_output(mean/counter);
}

// void toUntrusted(int data) {
//     // Invoke the OCALL function to pass data to untrusted part
//     ocall_send_output(data);
// }

void printStorage(){
    printf("\n{\n");
    for(int i = 0; i < SIZE; i++){
        const char* current = medicalbuf[i];
        if(((NULL == current) == 1)) break;
        printf("%s\n", medicalbuf[i]);
    }
    printf("}\n\n\n");
}

int findEmpty(){
        //printf("ST: %s\n", medicalbuf[0]);
        // printf("INT_MAX: %d\n", INT_MAX);
     for(int i = 0; i < SIZE; i++){
        const char* current = medicalbuf[i];
        // printf("CURRENT: %s\n", current);
        // printf("%d | %s\n", NULL == current, current);
        if((NULL == current) == 1) {
        //  printf("VALUE OF I: %d\n", i);
            return i; 
        }
    }
    return -1;
}

// This is the public EC key of the SP. The corresponding private EC key is
// used by the SP to sign data used in the remote attestation SIGMA protocol
// to sign channel binding data in MSG2. A successful verification of the
// signature confirms the identity of the SP to the ISV app in remote
// attestation secure channel binding. The public EC key should be hardcoded in
// the enclave or delivered in a trustworthy manner. The use of a spoofed public
// EC key in the remote attestation with secure channel binding session may lead
// to a security compromise. Every different SP the enclave communicates to
// must have a unique SP public key. Delivery of the SP public key is
// determined by the ISV. The TKE SIGMA protocol expects an Elliptical Curve key
// based on NIST P-256
static const sgx_ec256_public_t g_sp_pub_key = {
    {
        0x72, 0x12, 0x8a, 0x7a, 0x17, 0x52, 0x6e, 0xbf,
        0x85, 0xd0, 0x3a, 0x62, 0x37, 0x30, 0xae, 0xad,
        0x3e, 0x3d, 0xaa, 0xee, 0x9c, 0x60, 0x73, 0x1d,
        0xb0, 0x5b, 0xe8, 0x62, 0x1c, 0x4b, 0xeb, 0x38
    },
    {
        0xd4, 0x81, 0x40, 0xd9, 0x50, 0xe2, 0x57, 0x7b,
        0x26, 0xee, 0xb7, 0x41, 0xe7, 0xc6, 0x14, 0xe2,
        0x24, 0xb7, 0xbd, 0xc9, 0x03, 0xf2, 0x9a, 0x28,
        0xa8, 0x3c, 0xc8, 0x10, 0x11, 0x14, 0x5e, 0x06
    }

};


// static const sgx_ec256_public_t pubkey = {
//     0x4d,0x46,0x6b,0x77,0x45,0x77,0x59,0x48,0x4b,0x6f,0x5a,0x49,0x7a,0x6a,0x30,0x43,
//     0x41,0x51,0x59,0x49,0x4b,0x6f,0x5a,0x49,0x7a,0x6a,0x30,0x44,0x41,0x51,0x63,0x44,
//     0x51,0x67,0x41,0x45,0x2b,0x2f,0x4e,0x6a,0x35,0x6e,0x76,0x33,0x52,0x69,0x32,0x31,
//     0x46,0x4b,0x6f,0x71,0x51,0x66,0x6c,0x79,0x66,0x58,0x39,0x49,0x38,0x68,0x34,0x6f,
//     0x44,0x68,0x6b,0x75,0x2b,0x4f,0x69,0x7a,0x59,0x43,0x57,0x33,0x72,0x2b,0x4c,0x70,
//     0x4b,0x6a,0x58,0x4b,0x4c,0x4c,0x33,0x70,0x32,0x49,0x4a,0x4e,0x45,0x74,0x37,0x68,
//     0x4e,0x42,0x59,0x6d,0x35,0x48,0x58,0x44,0x68,0x31,0x32,0x49,0x4f,0x62,0x36,0x37,
//     0x4f,0x36,0x64,0x61,0x5a,0x6d,0x6a,0x4f,0x2b,0x77,0x3d,0x3d
//     };


// static const sgx_ec256_private_t privkey = {
//     0x4d,0x48,0x63,0x43,0x41,0x51,0x45,0x45,0x49,0x46,0x75,0x4f,0x58,0x52,0x74,0x65,
//     0x72,0x58,0x51,0x33,0x33,0x76,0x63,0x36,0x69,0x49,0x77,0x44,0x34,0x73,0x6d,0x46,
//     0x38,0x65,0x4f,0x76,0x6a,0x65,0x52,0x4d,0x75,0x33,0x55,0x66,0x47,0x70,0x67,0x76,
//     0x46,0x56,0x61,0x6b,0x6f,0x41,0x6f,0x47,0x43,0x43,0x71,0x47,0x53,0x4d,0x34,0x39,
//     0x41,0x77,0x45,0x48,0x6f,0x55,0x51,0x44,0x51,0x67,0x41,0x45,0x2b,0x2f,0x4e,0x6a,
//     0x35,0x6e,0x76,0x33,0x52,0x69,0x32,0x31,0x46,0x4b,0x6f,0x71,0x51,0x66,0x6c,0x79,
//     0x66,0x58,0x39,0x49,0x38,0x68,0x34,0x6f,0x44,0x68,0x6b,0x75,0x2b,0x4f,0x69,0x7a,
//     0x59,0x43,0x57,0x33,0x72,0x2b,0x4c,0x70,0x4b,0x6a,0x58,0x4b,0x4c,0x4c,0x33,0x70,
//     0x32,0x49,0x4a,0x4e,0x45,0x74,0x37,0x68,0x4e,0x42,0x59,0x6d,0x35,0x48,0x58,0x44,
//     0x68,0x31,0x32,0x49,0x4f,0x62,0x36,0x37,0x4f,0x36,0x64,0x61,0x5a,0x6d,0x6a,0x4f,
//     0x2b,0x77,0x3d,0x3d
//     };


sgx_status_t generate_key_pair(sgx_ec256_private_t* private_key, sgx_ec256_public_t* public_key) {
    sgx_ecc_state_handle_t ecc_handle;
    sgx_status_t ret;

    ret = sgx_ecc256_open_context(&ecc_handle);
    if (ret != SGX_SUCCESS) {
        return ret;
    }

    ret = sgx_ecc256_create_key_pair(private_key, public_key, ecc_handle);

    sgx_ecc256_close_context(ecc_handle);

    return ret;
}

sgx_status_t enclave_init() {
    // Perform any initialization tasks here if needed
    return SGX_SUCCESS;
}

// Used to store the secret passed by the SP in the sample code. The
// size is forced to be 8 bytes. Expected value is
// 0x01,0x02,0x03,0x04,0x0x5,0x0x6,0x0x7
uint8_t g_secret[8] = {0};


#ifdef SUPPLIED_KEY_DERIVATION

#pragma message ("Supplied key derivation function is used.")

typedef struct _hash_buffer_t
{
    uint8_t counter[4];
    sgx_ec256_dh_shared_t shared_secret;
    uint8_t algorithm_id[4];
} hash_buffer_t;

const char ID_U[] = "SGXRAENCLAVE";
const char ID_V[] = "SGXRASERVER";

// Derive two keys from shared key and key id.
bool derive_key(
    const sgx_ec256_dh_shared_t *p_shared_key,
    uint8_t key_id,
    sgx_ec_key_128bit_t *first_derived_key,
    sgx_ec_key_128bit_t *second_derived_key)
{
    sgx_status_t sgx_ret = SGX_SUCCESS;
    hash_buffer_t hash_buffer;
    sgx_sha_state_handle_t sha_context;
    sgx_sha256_hash_t key_material;

    memset(&hash_buffer, 0, sizeof(hash_buffer_t));
    /* counter in big endian  */
    hash_buffer.counter[3] = key_id;

    /*convert from little endian to big endian */
    for (size_t i = 0; i < sizeof(sgx_ec256_dh_shared_t); i++)
    {
        hash_buffer.shared_secret.s[i] = p_shared_key->s[sizeof(p_shared_key->s)-1 - i];
    }

    sgx_ret = sgx_sha256_init(&sha_context);
    if (sgx_ret != SGX_SUCCESS)
    {
        return false;
    }
    sgx_ret = sgx_sha256_update((uint8_t*)&hash_buffer, sizeof(hash_buffer_t), sha_context);
    if (sgx_ret != SGX_SUCCESS)
    {
        sgx_sha256_close(sha_context);
        return false;
    }
    sgx_ret = sgx_sha256_update((uint8_t*)&ID_U, sizeof(ID_U), sha_context);
    if (sgx_ret != SGX_SUCCESS)
    {
        sgx_sha256_close(sha_context);
        return false;
    }
    sgx_ret = sgx_sha256_update((uint8_t*)&ID_V, sizeof(ID_V), sha_context);
    if (sgx_ret != SGX_SUCCESS)
    {
        sgx_sha256_close(sha_context);
        return false;
    }
    sgx_ret = sgx_sha256_get_hash(sha_context, &key_material);
    if (sgx_ret != SGX_SUCCESS)
    {
        sgx_sha256_close(sha_context);
        return false;
    }
    sgx_ret = sgx_sha256_close(sha_context);

    assert(sizeof(sgx_ec_key_128bit_t)* 2 == sizeof(sgx_sha256_hash_t));
    memcpy(first_derived_key, &key_material, sizeof(sgx_ec_key_128bit_t));
    memcpy(second_derived_key, (uint8_t*)&key_material + sizeof(sgx_ec_key_128bit_t), sizeof(sgx_ec_key_128bit_t));

    // memset here can be optimized away by compiler, so please use memset_s on
    // windows for production code and similar functions on other OSes.
    memset(&key_material, 0, sizeof(sgx_sha256_hash_t));

    return true;
}

//isv defined key derivation function id
#define ISV_KDF_ID 2

typedef enum _derive_key_type_t
{
    DERIVE_KEY_SMK_SK = 0,
    DERIVE_KEY_MK_VK,
} derive_key_type_t;

sgx_status_t key_derivation(const sgx_ec256_dh_shared_t* shared_key,
    uint16_t kdf_id,
    sgx_ec_key_128bit_t* smk_key,
    sgx_ec_key_128bit_t* sk_key,
    sgx_ec_key_128bit_t* mk_key,
    sgx_ec_key_128bit_t* vk_key)
{
    bool derive_ret = false;

    if (NULL == shared_key)
    {
        return SGX_ERROR_INVALID_PARAMETER;
    }

    if (ISV_KDF_ID != kdf_id)
    {
        //fprintf(stderr, "\nError, key derivation id mismatch in [%s].", __FUNCTION__);
        return SGX_ERROR_KDF_MISMATCH;
    }

    derive_ret = derive_key(shared_key, DERIVE_KEY_SMK_SK,
        smk_key, sk_key);
    if (derive_ret != true)
    {
        //fprintf(stderr, "\nError, derive key fail in [%s].", __FUNCTION__);
        return SGX_ERROR_UNEXPECTED;
    }

    derive_ret = derive_key(shared_key, DERIVE_KEY_MK_VK,
        mk_key, vk_key);
    if (derive_ret != true)
    {
        //fprintf(stderr, "\nError, derive key fail in [%s].", __FUNCTION__);
        return SGX_ERROR_UNEXPECTED;
    }
    return SGX_SUCCESS;
}
#else
#pragma message ("Default key derivation function is used.")
#endif

// This ecall is a wrapper of sgx_ra_init to create the trusted
// KE exchange key context needed for the remote attestation
// SIGMA API's. Input pointers aren't checked since the trusted stubs
// copy them into EPC memory.
//
// @param b_pse Indicates whether the ISV app is using the
//              platform services.
// @param p_context Pointer to the location where the returned
//                  key context is to be copied.
//
// @return Any error returned from the trusted key exchange API
//         for creating a key context.

sgx_status_t enclave_init_ra(
    int b_pse,
    sgx_ra_context_t *p_context)
{
    // isv enclave call to trusted key exchange library.
    sgx_status_t ret;
#ifdef SUPPLIED_KEY_DERIVATION
    ret = sgx_ra_init_ex(&g_sp_pub_key, b_pse, key_derivation, p_context);
#else
    ret = sgx_ra_init(&g_sp_pub_key, b_pse, p_context);
#endif
    return ret;
}


// Closes the tKE key context used during the SIGMA key
// exchange.
//
// @param context The trusted KE library key context.
//
// @return Return value from the key context close API

sgx_status_t SGXAPI enclave_ra_close(
    sgx_ra_context_t context)
{
    sgx_status_t ret;
    ret = sgx_ra_close(context);
    return ret;
}


// Verify the mac sent in att_result_msg from the SP using the
// MK key. Input pointers aren't checked since the trusted stubs
// copy them into EPC memory.
//
//
// @param context The trusted KE library key context.
// @param p_message Pointer to the message used to produce MAC
// @param message_size Size in bytes of the message.
// @param p_mac Pointer to the MAC to compare to.
// @param mac_size Size in bytes of the MAC
//
// @return SGX_ERROR_INVALID_PARAMETER - MAC size is incorrect.
// @return Any error produced by tKE  API to get SK key.
// @return Any error produced by the AESCMAC function.
// @return SGX_ERROR_MAC_MISMATCH - MAC compare fails.

sgx_status_t verify_att_result_mac(sgx_ra_context_t context,
                                   uint8_t* p_message,
                                   size_t message_size,
                                   uint8_t* p_mac,
                                   size_t mac_size)
{
    sgx_status_t ret;
    sgx_ec_key_128bit_t mk_key;

    if(mac_size != sizeof(sgx_mac_t))
    {
        ret = SGX_ERROR_INVALID_PARAMETER;
        return ret;
    }
    if(message_size > UINT32_MAX)
    {
        ret = SGX_ERROR_INVALID_PARAMETER;
        return ret;
    }

    do {
        uint8_t mac[SGX_CMAC_MAC_SIZE] = {0};

        ret = sgx_ra_get_keys(context, SGX_RA_KEY_MK, &mk_key);
        if(SGX_SUCCESS != ret)
        {
            break;
        }
        ret = sgx_rijndael128_cmac_msg(&mk_key,
                                       p_message,
                                       (uint32_t)message_size,
                                       &mac);
        if(SGX_SUCCESS != ret)
        {
            break;
        }
        if(0 == consttime_memequal(p_mac, mac, sizeof(mac)))
        {
            ret = SGX_ERROR_MAC_MISMATCH;
            break;
        }

    }
    while(0);

    return ret;
}

// sgx_status_t generate_rsa_key_pair(int n_byte_size, int e_byte_size,
//                                    unsigned char *p_n, unsigned char *p_d, unsigned char *p_e,
//                                    unsigned char *p_p, unsigned char *p_q,
//                                    unsigned char *p_dmp1, unsigned char *p_dmq1,
//                                    unsigned char *p_iqmp) {
//     // Call sgx_create_rsa_key_pair function
//     sgx_status_t status = sgx_create_rsa_key_pair(n_byte_size, e_byte_size, p_n, p_d, p_e,
//                                                   p_p, p_q, p_dmp1, p_dmq1, p_iqmp);
//     return status;
// }

// Generate a secret information for the SP encrypted with SK.
// Input pointers aren't checked since the trusted stubs copy
// them into EPC memory.
//
// @param context The trusted KE library key context.
// @param p_secret Message containing the secret.
// @param secret_size Size in bytes of the secret message.
// @param p_gcm_mac The pointer the the AESGCM MAC for the
//                 message.
//
// @return SGX_ERROR_INVALID_PARAMETER - secret size if
//         incorrect.
// @return Any error produced by tKE  API to get SK key.
// @return Any error produced by the AESGCM function.
// @return SGX_ERROR_UNEXPECTED - the secret doesn't match the
//         expected value.

sgx_status_t put_secret_data(
    sgx_ra_context_t context,
    uint8_t *p_secret,
    uint32_t secret_size,
    uint8_t *p_gcm_mac)
{
    sgx_status_t ret = SGX_SUCCESS;
    sgx_ec_key_128bit_t sk_key;

    do {
        if(secret_size != 8)
        {
            ret = SGX_ERROR_INVALID_PARAMETER;
            break;
        }

        ret = sgx_ra_get_keys(context, SGX_RA_KEY_SK, &sk_key);
        if(SGX_SUCCESS != ret)
        {
            break;
        }

        uint8_t aes_gcm_iv[12] = {0};
        ret = sgx_rijndael128GCM_decrypt(&sk_key,
                                         p_secret,
                                         secret_size,
                                         &g_secret[0],
                                         &aes_gcm_iv[0],
                                         12,
                                         NULL,
                                         0,
                                         (const sgx_aes_gcm_128bit_tag_t *)
                                            (p_gcm_mac));

        uint32_t i;
        bool secret_match = true;
        for(i=0;i<secret_size;i++)
        {
            if(g_secret[i] != i)
            {
                secret_match = false;
            }
        }

        if(!secret_match)
        {
            ret = SGX_ERROR_UNEXPECTED;
        }

        // Once the server has the shared secret, it should be sealed to
        // persistent storage for future use. This will prevents having to
        // perform remote attestation until the secret goes stale. Once the
        // enclave is created again, the secret can be unsealed.
    } while(0);
    return ret;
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

// sgx_status_t generate_rsa_key_pair() {
    // const int n_byte_size = 256; //      bits / 8 bits per byte
    // const int e_byte_size = 4;   // Typically 4 bytes for the public exponent

    // unsigned char p_n[n_byte_size];
    // unsigned char p_d[n_byte_size];
    // unsigned char p_e[e_byte_size] = {0x01, 0x00, 0x01, 0x00}; // Public exponent 0x10001
    // unsigned char p_p[n_byte_size / 2];
    // unsigned char p_q[n_byte_size / 2];
    // unsigned char p_dmp1[n_byte_size / 2];
    // unsigned char p_dmq1[n_byte_size / 2];
    // unsigned char p_iqmp[n_byte_size / 2];

    // sgx_status_t status = sgx_create_rsa_key_pair(
    //     n_byte_size,
    //     e_byte_size,
    //     p_n,
    //     p_d,
    //     p_e,
    //     p_p,
    //     p_q,
    //     p_dmp1,
    //     p_dmq1,
    //     p_iqmp
    // );

    // if (status != SGX_SUCCESS) {
    //     // Handle the error accordingly
    //     return status;
    // }

    // // Print the generated key components
    // printf("Public Modulus (n):\n");
    // print_hex(p_n, n_byte_size);

    // printf("Private Exponent (d):\n");
    // print_hex(p_d, n_byte_size);

    // printf("Public Exponent (e):\n");
    // print_hex(p_e, e_byte_size);

    // printf("Prime 1 (p):\n");
    // print_hex(p_p, n_byte_size / 2);

    // printf("Prime 2 (q):\n");
    // print_hex(p_q, n_byte_size / 2);

    // printf("Exponent 1 (dmp1):\n");
    // print_hex(p_dmp1, n_byte_size / 2);

    // printf("Exponent 2 (dmq1):\n");
    // print_hex(p_dmq1, n_byte_size / 2);

    // printf("Coefficient (iqmp):\n");
    // print_hex(p_iqmp, n_byte_size / 2);



    
    // status = sgx_create_rsa_pub1_key(n_byte_size, e_byte_size, p_n, p_e, &public_key);

    // status = sgx_create_rsa_priv1_key(n_byte_size, e_byte_size, n_byte_size, p_n, p_e, p_d, &private_key);
    
    // // Data to encrypt
    // unsigned char data[] = "Hello, SGX!";
    // uint32_t data_size = (uint32_t)strlen((char*)data);
    // unsigned char encrypted_data[n_byte_size];
    // size_t encrypted_data_size = n_byte_size;

    // // Encrypt the data
    // status = sgx_rsa_pub_encrypt_sha256(public_key, encrypted_data, &encrypted_data_size, data, data_size);
    // if (status != SGX_SUCCESS) {
    //     printf("Failed to encrypt data\n");
    //     return status;
    // }

    // printf("Encrypted Data:\n");
    // printf("%s\n", encrypted_data);
    // print_hex(encrypted_data, encrypted_data_size);

    // // Decrypt the data
    // unsigned char decrypted_data[n_byte_size];
    // size_t decrypted_data_size = n_byte_size;

    // status = sgx_rsa_priv_decrypt_sha256(private_key, decrypted_data, &decrypted_data_size, encrypted_data, encrypted_data_size);
    // if (status != SGX_SUCCESS) {
    //     printf("Failed to decrypt data\n");
    //     return status;
    // }

    // // Null terminate the decrypted data
    // decrypted_data[decrypted_data_size] = '\0';

    // printf("Decrypted Data: %s\n", decrypted_data);

    // // Clean up keys
    // //sgx_free_rsa_key(public_key1, SGX_RSA_PUBLIC_KEY);
    // //sgx_free_rsa_key(private_key1, SGX_RSA_PRIVATE_KEY);

    // return SGX_SUCCESS;
// }



void* public_key;
void* private_key;
uint8_t* key = (uint8_t*) malloc(sizeof(uint8_t) * 16);

    const uint8_t iv[12] = { 
    0xA0, 0xA1, 0xA2, 0xA3, 
    0xA4, 0xA5, 0xA6, 0xA7, 
    0xA8, 0xA9, 0xAA, 0xAB 
};

// const sgx_aes_gcm_128bit_key_t key1 = {
//     0x00, 0x01, 0x02, 0x03, 
//     0x04, 0x05, 0x06, 0x07, 
//     0x08, 0x09, 0x0A, 0x0B, 
//     0x0C, 0x0D, 0x0E, 0x0F 
// };

sgx_aes_gcm_128bit_tag_t* aeskey = (sgx_aes_gcm_128bit_tag_t*) malloc(sizeof(sgx_aes_gcm_128bit_tag_t) * SGX_AESGCM_MAC_SIZE);


const uint8_t aad[] = {};


sgx_status_t enclave_create_pk(int n_byte_size, int e_byte_size, unsigned char* p_n1) {
    
    unsigned char p_n[n_byte_size];
    unsigned char p_d[n_byte_size];
    unsigned char p_e[e_byte_size] = {0x01, 0x00, 0x01, 0x00}; // Public exponent 0x10001
    unsigned char p_p[n_byte_size / 2];
    unsigned char p_q[n_byte_size / 2];
    unsigned char p_dmp1[n_byte_size / 2];
    unsigned char p_dmq1[n_byte_size / 2];
    unsigned char p_iqmp[n_byte_size / 2];

    sgx_status_t status = sgx_create_rsa_key_pair(
        n_byte_size,
        e_byte_size,
        p_n,
        p_d,
        p_e,
        p_p,
        p_q,
        p_dmp1,
        p_dmq1,
        p_iqmp
    );

    for(int i = 0; i < n_byte_size; i++){
        p_n1[i] = p_n[i];
    }
    // p_n1 = &p_n;

    if (status != SGX_SUCCESS) {
        // Handle the error accordingly
        return status;
    }

    // Print the generated key components
    // printf("Public Modulus (n):\n");
    // print_hex(p_n, n_byte_size);

    // printf("Public Modulus (n):\n");
    // print_hex(p_n1, n_byte_size);

    // printf("Private Exponent (d):\n");
    // print_hex(p_d, n_byte_size);

    // printf("Public Exponent (e):\n");
    // print_hex(p_e, e_byte_size);

    // printf("Prime 1 (p):\n");
    // print_hex(p_p, n_byte_size / 2);

    // printf("Prime 2 (q):\n");
    // print_hex(p_q, n_byte_size / 2);

    // printf("Exponent 1 (dmp1):\n");
    // print_hex(p_dmp1, n_byte_size / 2);

    // printf("Exponent 2 (dmq1):\n");
    // print_hex(p_dmq1, n_byte_size / 2);

    // printf("Coefficient (iqmp):\n");
    // print_hex(p_iqmp, n_byte_size / 2);

    // void* public_key1 = (void*)public_key;


    status = sgx_create_rsa_pub1_key(n_byte_size, e_byte_size, p_n, p_e, &public_key);

    status = sgx_create_rsa_priv1_key(n_byte_size, e_byte_size, n_byte_size, p_n, p_e, p_d, &private_key);
    
    return SGX_SUCCESS;
}


sgx_status_t receive_symmetricKey(int n_byte_size, unsigned char* cipher){

    unsigned char decrypted_data1[n_byte_size];
    size_t decrypted_data_size1 = n_byte_size;

    sgx_rsa_priv_decrypt_sha256(private_key, decrypted_data1, &decrypted_data_size1, cipher, n_byte_size);

    // Null terminate the decrypted data
    decrypted_data1[decrypted_data_size1] = '\0';

    // printf("Decrypted Data: %s\n", decrypted_data1);
    // printf("Size: %ld\n", decrypted_data_size1);

    // for(int i = 0; i < decrypted_data_size1; i++){
    //     printf("%c", decrypted_data1[i]);
    // }
    //     printf("\n");

    // for(int i = 0; i < SGX_AESGCM_MAC_SIZE; i++){
    //     printf("b'%02x' ", aeskey[i]);
    // }

    int j = 0;
    for(int i = 0; i < decrypted_data_size1; i = i+3){
        char* hex_str = (char*) malloc(sizeof(char) * 2);
        hex_str[0] = decrypted_data1[i]; 
        hex_str[1] = decrypted_data1[i+1]; 

        uint8_t value = (uint8_t)strtol(hex_str, NULL, 16);
        // sgx_aes_gcm_128bit_tag_t gmc = ;
        key[j] = value;
        aeskey[0][j++] = strtol(hex_str, NULL, 16);
    }


    // for (int i = 0; i < SGX_AESGCM_MAC_SIZE; i++) {
    //     for (size_t j = 0; j < sizeof(sgx_aes_gcm_128bit_tag_t); j++) {
    //     // printf("%x |  b'%02x,", aeskey[i][j], aeskey[i][j]);
    //     printf("b'%02x' ", aeskey[i][j]);
    //     }
    //     break;
    // }

    // for(int i = 0; i < 16; i++) printf("[%02X] ", key[i]);
}

sgx_status_t decrypt_wSymmetric(uint8_t* secret, uint32_t sz, uint8_t* outmac){
    
    // printf("\n["); 
    // for(int i = 0; i < sz; i++){
    //     printf("%c", secret[i]); 
    // }
    // printf("]\n"); 


    //  printf("\n["); 
    // for(int i = 0; i < SGX_AESGCM_MAC_SIZE; i++){
    //     printf("%c", outmac[i]); 
    // }
    // printf("]\n"); 

    sgx_status_t status;
    // uint32_t enc_size = (uint32_t)strlen((char*)secret);
    uint8_t* decrypted_data = (uint8_t*) malloc(sizeof(uint8_t) * sz);
    // uint8_t* decrypted_data = NULL;
    sgx_aes_gcm_128bit_tag_t* mac;

       for (int i = 0; i < SGX_AESGCM_MAC_SIZE; i++) {
        for (size_t j = 0; j < sizeof(sgx_aes_gcm_128bit_tag_t); j++) {
        mac[i][j] = outmac[j];
        // printf("%hx ", mac[i]);
        // printf("%x-", mac[i]);
        // outmac[j] = (uint8_t)mac[i][j];
        // printf("%x ", globalMac[i]);
        // printf("%c ", mac[i]);
        // printf("\n");
        }
        break;
    }



    status = sgx_rijndael128GCM_decrypt(aeskey, secret, sz, decrypted_data, iv, sizeof(iv), aad, sizeof(aad), mac);
    if (status != SGX_SUCCESS) {
        printf("AES-GCM decryption failed: 0x%x\n", status);
        return status;
    }

    char *equalsPos = strchr((char *)decrypted_data, '=') +1;
    // char *numberStr = equalsPos + 1;
    // printf("\nSubstr: %s", equalsPos);
        printf("\nDecrypted Data: ["); 
    for(int i = 0; i < sz; i++){
        printf("%c", decrypted_data[i]); 
    }
    printf("]\n\nStoring Content in Enclave!"); 
    
    secure_store_data(equalsPos);
    return SGX_SUCCESS;
}

