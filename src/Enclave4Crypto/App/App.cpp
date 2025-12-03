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


#include <stdio.h>
#include <string.h>
#include <assert.h>

# include <unistd.h>
# include <pwd.h>
# define MAX_PATH FILENAME_MAX
#define MAX_LINE_LENGTH 1024

#include "sgx_urts.h"
#include "App.h"
#include "Enclave_u.h"
#include "sgx_tcrypto.h"


uint8_t inputdata[][30] = {
        "Blood pressure=200",
        "Blood pressure=804",
        "Blood pressure=589",
        "Blood pressure=153",
        "Blood pressure=145"
    };
/* Global EID shared by multiple threads */
sgx_enclave_id_t global_eid = 0;

typedef struct _sgx_errlist_t {
    sgx_status_t err;
    const char *msg;
    const char *sug; /* Suggestion */
} sgx_errlist_t;

/* Error code returned by sgx_create_enclave */
static sgx_errlist_t sgx_errlist[] = {
    {
        SGX_ERROR_UNEXPECTED,
        "Unexpected error occurred.",
        NULL
    },
    {
        SGX_ERROR_INVALID_PARAMETER,
        "Invalid parameter.",
        NULL
    },
    {
        SGX_ERROR_OUT_OF_MEMORY,
        "Out of memory.",
        NULL
    },
    {
        SGX_ERROR_ENCLAVE_LOST,
        "Power transition occurred.",
        "Please refer to the sample \"PowerTransition\" for details."
    },
    {
        SGX_ERROR_INVALID_ENCLAVE,
        "Invalid enclave image.",
        NULL
    },
    {
        SGX_ERROR_INVALID_ENCLAVE_ID,
        "Invalid enclave identification.",
        NULL
    },
    {
        SGX_ERROR_INVALID_SIGNATURE,
        "Invalid enclave signature.",
        NULL
    },
    {
        SGX_ERROR_OUT_OF_EPC,
        "Out of EPC memory.",
        NULL
    },
    {
        SGX_ERROR_NO_DEVICE,
        "Invalid SGX device.",
        "Please make sure SGX module is enabled in the BIOS, and install SGX driver afterwards."
    },
    {
        SGX_ERROR_MEMORY_MAP_CONFLICT,
        "Memory map conflicted.",
        NULL
    },
    {
        SGX_ERROR_INVALID_METADATA,
        "Invalid enclave metadata.",
        NULL
    },
    {
        SGX_ERROR_DEVICE_BUSY,
        "SGX device was busy.",
        NULL
    },
    {
        SGX_ERROR_INVALID_VERSION,
        "Enclave version was invalid.",
        NULL
    },
    {
        SGX_ERROR_INVALID_ATTRIBUTE,
        "Enclave was not authorized.",
        NULL
    },
    {
        SGX_ERROR_ENCLAVE_FILE_ACCESS,
        "Can't open enclave file.",
        NULL
    },
    {
        SGX_ERROR_MEMORY_MAP_FAILURE,
        "Failed to reserve memory for the enclave.",
        NULL
    },
};

/* Check error conditions for loading enclave */
void print_error_message(sgx_status_t ret)
{
    size_t idx = 0;
    size_t ttl = sizeof sgx_errlist/sizeof sgx_errlist[0];

    for (idx = 0; idx < ttl; idx++) {
        if(ret == sgx_errlist[idx].err) {
            if(NULL != sgx_errlist[idx].sug)
                printf("Info: %s\n", sgx_errlist[idx].sug);
            printf("Error: %s\n", sgx_errlist[idx].msg);
            break;
        }
    }
    
    if (idx == ttl)
    	printf("Error code is 0x%X. Please refer to the \"Intel SGX SDK Developer Reference\" for more details.\n", ret);
}

/* Initialize the enclave:
 *   Call sgx_create_enclave to initialize an enclave instance
 */
int initialize_enclave(void)
{
    sgx_status_t ret = SGX_ERROR_UNEXPECTED;
    
    /* Call sgx_create_enclave to initialize an enclave instance */
    /* Debug Support: set 2nd parameter to 1 */
    ret = sgx_create_enclave(ENCLAVE_FILENAME, SGX_DEBUG_FLAG, NULL, NULL, &global_eid, NULL);
    if (ret != SGX_SUCCESS) {
        print_error_message(ret);
        return -1;
    }

    return 0;
}

/* OCall functions */
void ocall_print_string(const char *str)
{
    /* Proxy/Bridge will check the length and null-terminate 
     * the input string to prevent buffer overflow. 
     */
    printf("%s", str);
}

// void write_hex_to_file(FILE *file, unsigned char* symmetric, int n_byte_size) {
  
// }


/* Application entry */
int SGX_CDECL main(int argc, char *argv[]){
    (void)(argc);
    (void)(argv);

    //   FILE *teste = fopen("../Mac.bin", "r");
    // if (teste == NULL) {
    //     perror("Error opening file for writing");
    // }

    // int macsize = 0;
    // if (fscanf(teste, "%d", &macsize) != 1) {
    //     perror("Error reading macsize");
    //     fclose(teste);
    // }
    // printf("MACSIZE: %d", macsize);
    // fclose(teste);


    uint8_t* example = (uint8_t*)"Blood pressure = 110"; // Example of Plaintext Data
    uint32_t example_size = strlen((char*)example);  // Correct size of the string including null terminator

    uint8_t* cipher = NULL; // Ciphertext of "Blood pressure = 110" with the Symmetric Key
    uint8_t* outmac = NULL; // Mac of the ciphertext 
    uint32_t csz = 0;

    /* Initialize the enclave */
    if(initialize_enclave() < 0){
        printf("Enter a character before exit ...\n");
        getchar();
        return -1; 
    }
 
    /* Utilize edger8r attributes */
    edger8r_array_attributes();
    edger8r_pointer_attributes();
    edger8r_type_attributes();
    edger8r_function_attributes();
    
    /* Utilize trusted libraries */
    ecall_libc_functions();
    ecall_libcxx_functions();
    ecall_thread_functions();


    // int samplesize;
    // if (fscanf(input, "%d", &samplesize) != 1) {
    //     perror("Error reading n_byte_size");
    //     fclose(input);
    // }

    // uint8_t** inforaes = (uint8_t**) malloc(samplesize * sizeof(int *));

    // for (int i = 0; i < samplesize; i++) {
    //     inforaes[i] = (uint8_t*)malloc(MAX_LINE_LENGTH * sizeof(int));
    //     if (inforaes[i] == NULL) {
    //         perror("Failed to allocate memory for columns");
    //         // Free previously allocated memory before exiting
    //         for (int j = 0; j < i; j++) {
    //             free(inforaes[j]);
    //         }
    //         free(inforaes);
    //         return EXIT_FAILURE;
    //     }
    // }

    
    // int inputsize = 0;
    //  while (fgets(line, sizeof(line), input) != NULL) {
    //     // Print the line
    //     printf("%s", line);
    //     inputsize++;
    // }
    // printf("inputsize: %d\n", inputsize);


     const char *filepath3 = "../Secret.bin";
     FILE *fp = fopen(filepath3, "w");
    if (fp == NULL) {
        perror("Error opening file for writing");
    }

    // const char *filepath4 = "../Mac.bin";
    //  FILE *fp2 = fopen(filepath4, "w");
    // if (fp == NULL) {
    //     perror("Error opening file for writing");
    // }

    const char *filepath = "../EnclavePubKey.bin";
        FILE *file = fopen(filepath, "r");
    if (file == NULL) {
        perror("Error opening file");
    }

    int n_byte_size;
    if (fscanf(file, "%d", &n_byte_size) != 1) {
        perror("Error reading n_byte_size");
        fclose(file);
    }
    //printf("n_byte_size: %d\n", n_byte_size);

    
    int e_byte_size;
     if (fscanf(file, "%d", &e_byte_size) != 1) {
        perror("Error reading e_byte_size");
        fclose(file);
    }
    //printf("e_byte_size: %d\n", e_byte_size);

      unsigned char *pubkey = (unsigned char *)malloc(n_byte_size * sizeof(unsigned char));
        if (pubkey == NULL) {
        perror("Memory allocation failed");
        fclose(file);
    }

    // Reading Public Key of EnclaveMain
    printf("\nReading Public Key of EnclaveMain from EnclavePubKey.bin\nEnclaveMain Public Key:\n");
    for (int i = 0; i < n_byte_size; i++) {
        unsigned int byte;
        if (fscanf(file, "%02X", &byte) != 1) {
            perror("Error reading byte");
            free(pubkey);
            fclose(file);
        }
        pubkey[i] = (unsigned char)byte;
        printf("%02X ", pubkey[i]);
        if ((i + 1) % 16 == 0) {
            printf("\n");
        } else {
            printf(" ");
        }
    }
    printf("\n");
    fclose(file);

    const char *filepath2 = "../SymmetricKeyWrap.bin";
    FILE *file2 = fopen(filepath2, "w");
    if (file2 == NULL) {
        perror("Error opening file for writing");
    }

    unsigned char* symmetric;

    sgx_status_t status;
    printf("Forwarding public key to the trusted part, creating a symmetric key, and wrapping this key with Public Key of Enclave Main\n");
    sgx_status_t ret = create_symmetricKey(global_eid, &status, n_byte_size, e_byte_size, pubkey, symmetric);
    //printf("\nRET: %d\n", ret);
    if(!ret){
        printf("Generated Symmetric key Successfully!\n\nSymmetric Key Wrap: \n");
        for (int i = 0; i < n_byte_size; i++) {
            printf("%02X ", symmetric[i]);
            if ((i + 1) % 16 == 0) {
                printf("\n");
            } else {
                printf(" ");
            }
        }
        printf("\n\nWritting key wrap to file SymmetricKeyWrap.bin\n\n");
    }else{
        printf("Error creating symmetric key"); 
        return 1;
    }

    // printf("FROM APP AGAIN:\n");
    // for(int i = 0; i < 256; i++){
    //     printf("%02X ", symmetric[i]);
    // }

    // Writting the ciphertext of the Symmetric key (Key wrap) to : "../SymmetricKeyWrap.bin"; 
    fprintf(file2, "%d\n", n_byte_size);
    for (int i = 0; i < n_byte_size; i++) {
        fprintf(file, "%02X", symmetric[i]);
        if ((i + 1) % 16 == 0) {
            fprintf(file2, "\n");
        } else {
            fprintf(file2, " ");
        }
    }
    fclose(file2);

    fprintf(fp, "%d\n", 5);
    for(int i = 0; i < 5; i++){
    example_size = strlen((char*)inputdata[i]);
    // Cipher Blood Pressure Data with Symmetric Key created in Enclave.cpp (This Enclave - Enclave4Crypto)
    printf("Encrypting example plaintext '%s' with the symmetric key generated before\n", inputdata[i]);
    ret = cipher_wSymmetric(global_eid, &cipher , inputdata[i], example_size, csz);
      if(!ret){
        printf("Generated ciphertext of '%s' Successfully!\n", inputdata[i]);
        printf("Ciphertext of '%s': \n", inputdata[i]);
        for (int i = 0; i < example_size; i++) {
            printf("b'%hhx' ", cipher[i]);
            if ((i + 1) % 4 == 0) {
                printf("\n");
            } else {
                printf(" ");
            }
        }
        printf("\nWritting ciphertext of '%s' to file Secret.bin\n\n", inputdata[i]);
    }else{
        printf("Error creating symmetric key"); 
        return 1;
    }
  // Writting Ciphertext of example to :  "../Secret.bin";
    if(i != 0) fprintf(fp, "\n%d\n", example_size);
    else fprintf(fp, "%d\n", example_size);
     for (int i = 0; i < example_size; i++) {
        fprintf(fp, "%c", cipher[i]);
    }
    
  

    // Getting Message Auth Code of Ciphertext
    getMac(global_eid, &outmac);
    
    // printf("\nSize: %d\n", csz);
    // printf("\n outmac:\n");
    // for(int i = 0; i < SGX_AESGCM_MAC_SIZE; i++){
    //     printf("[%x]", outmac[i]);
    // }

    // Writting Mac Size and Mac content to : "../Mac.bin";
    printf("Mac content: \n");
    fprintf(fp, "\n%d\n", SGX_AESGCM_MAC_SIZE);
      for (int i = 0; i < SGX_AESGCM_MAC_SIZE; i++) {
        fprintf(fp, "%c", outmac[i]);
            printf("b'%hhx' ", outmac[i]);
            if ((i + 1) % 4 == 0) {
                printf("\n");
            } else {
                printf(" ");
        }
    }
    printf("Writting the Mac content to file Secret.bin\n");

    printf("\n");
    cipher = NULL;
    outmac = NULL;
    }
    fclose(fp);
    // fclose(fp2);



    /* Destroy the enclave */
    if(SGX_SUCCESS != sgx_destroy_enclave(global_eid)) return -1;
    
    printf("Info: SampleEnclave successfully returned.\n");

    printf("Enter a character before exit ...\n");
    getchar();
    return 0;
}

