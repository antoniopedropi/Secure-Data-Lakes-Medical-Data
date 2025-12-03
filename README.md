# Secure Data Lakes in Medical Data

![Status](https://img.shields.io/badge/Status-Proof_of_Concept-yellow)
![Platform](https://img.shields.io/badge/Platform-Intel_SGX-blue)
![License](https://img.shields.io/badge/License-MIT-green)

## About The Project

This repository contains a Proof-of-Concept (PoC) implementation of a **Secure Data Lake** designed for sensitive medical data. [cite_start]Developed as a semester project for the *Security and Trusted Hardware Applications* (CC4077) course at the Faculty of Sciences of the University of Porto (FCUP)[cite: 1, 2, 4], this project addresses the challenges of confidentiality and authenticity in collaborative medical environments.

The solution leverages **Intel Software Guard Extensions (SGX)** to create a Trusted Execution Environment (TEE). [cite_start]It allows hospitals to upload structured Electronic Health Records (EHRs) to a remote enclave where data is securely stored and processed (e.g., calculating aggregate blood pressure statistics) without revealing individual records to the infrastructure provider[cite: 68, 254].

### Key Features

* [cite_start]**Trusted Execution Environment:** Utilizes Intel SGX enclaves to isolate code and data from the untrusted OS[cite: 122].
* [cite_start]**Remote Attestation:** Implements a flow (verifying Identity, Integrity, and TCB) to prove to the "Hospital" client that the enclave is genuine before data exchange[cite: 298].
* [cite_start]**Secure Key Exchange:** A mechanism to generate and exchange encryption keys ($pk, sk$) between the client and the enclave[cite: 401, 413].
* [cite_start]**Data Confidentiality:** Uses AES-GCM (128-bit) encryption for data in transit and processing[cite: 433, 444].
* [cite_start]**Privacy-Preserving Computation:** Computes aggregate statistics (e.g., mean blood pressure) on encrypted data, ensuring no single patient's data is exposed[cite: 439].

---

## Architecture

[cite_start]The system follows a simplified Data Lake architecture[cite: 234]:

1.  **Data Source:** Structured EHR data (CSV format) from Hospitals.
2.  **Ingestion:** Secure extraction and loading into the Trusted Hardware.
3.  **Storage & Processing:** The SGX Enclave acts as a centralized repository for raw data and performs analytics.
4.  [cite_start]**Consumption:** The client application receives aggregated results (e.g., mean values)[cite: 249].


---

## Technical Implementation

### Components
* **Enclave:** Stores private code and data. [cite_start]It generates a Quote for attestation and performs the `secure_compute_mean` operations[cite: 437].
* [cite_start]**Service Provider (SP):** Interacts with the Intel Attestation Service (IAS) to verify the enclave's reputation[cite: 306].
* [cite_start]**Client Application (Hospital):** Encrypts the symmetric key $k$ with the enclave's public key $pk$ and uploads encrypted patient data[cite: 416].

### Cryptography & Attestation
The project implements **Remote Attestation** using the Intel SGX SDK and OpenSSL. [cite_start]It utilizes the **Enhanced Privacy ID (EPID)** scheme for attestation[cite: 316, 493].
1.  [cite_start]**Msg0 - Msg4 Flow:** A modified Sigma protocol is used for the Diffie-Hellman Key Exchange (DHKE) during attestation[cite: 322].
2.  [cite_start]**Key Wrapping:** The symmetric key is wrapped: $c \leftarrow E(pk, k)$[cite: 418].

---

## Getting Started

### Prerequisites
* **OS:** Linux (Ubuntu 22.04 recommended).
* **Hardware:** Intel Processor with SGX support (or Simulation Mode).
* **Drivers:** Intel SGX Driver (See troubleshooting below).
* **SDK:** Intel SGX SDK.

### Installation & Troubleshooting
**Note on Kernel 6.5+ Compatibility:**
During development, we encountered compatibility issues with the Intel SGX Driver on Linux Kernel versions 6.5+. [cite_start]The compiler may throw an error regarding `vm_flags` being read-only[cite: 480].

To fix this, patch `sgx_main.c` by replacing the flag assignment with:
```c
// Fix for read-only member 'vm_flags' error
vm_flags_set(vma, (VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP | VM_IO | VM_DONTCOPY));
