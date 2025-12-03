# Intruções para correr o protótipo

## Passo 1

***Instalação do Intel SGX SDK -*** https://github.com/intel/linux-sgx

## Passo 2

Em cada uma das pastas (/src/MainEnclave e /src/Enclave4Crypto) compilar os ficheiros com o comando: ***make SGX_MODE=SIM***

De seguida:
* Dentro da pasta **/src/MainEnclave** corremos o executável com ./app
* Quando deparados com a mensagem **"Waiting for Enclave4Crypto to generate Symmetric key!"**, é necessário correr o código ./app na pasta **/src/Encalve4Crypto**, e uma vez executado, é preciso passar o input: ***1*** ao código a correr em  **/src/MainEnclave** 

