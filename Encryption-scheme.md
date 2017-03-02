# Table of contents

* [Introduction](https://github.com/LamaCrypt/desktop-client/wiki/Encryption-scheme#introduction)
* [Scheme version](https://github.com/LamaCrypt/desktop-client/wiki/Encryption-scheme#scheme-version)
    * [v00](https://github.com/LamaCrypt/desktop-client/wiki/Encryption-scheme#v00)
    * [v01](https://github.com/LamaCrypt/desktop-client/wiki/Encryption-scheme#v01)

# Introduction

The client software is responsible for encrypting and decrypting files as they are sent and received. The encryption scheme is defined here.

# Scheme version

Each file carries a version byte allowing the client to properly handle legacy schemes (up to 127 different versions).

## v00

### Variables

* P - plaintext
* C - ciphertext
* V - version byte
* E - cipher engine
    * Parameters: plaintext, key, nonce
* KDF - key derivation function (scrypt)
    * Parameters: password, salt, CPU/memory cost factor
* Skx - KDF salt
* Snx - nonce salt
* Nx - GCM nonce
* T - Unix epoch (seconds)
* I - file counter
* R - random value
* Kx_KDF_N - scrypt CPU/memory factor ("N")
    * K1: 21
        * Can be set to 20 or 22
    * K2: 19

### Constants

* Cipher: AES
* Key size: 256 bits
* Mode of operation: GCM
* GCM nonce size: 12 bytes
* GCM tag length: 128 bits
* KDF static parameters: r=8, p=1, dkLen=32
* Skx length: 64 bytes
* Snx length: 6 bytes
* R length: 64 bytes

### Encryption

<u>Note:</u> the file counter is incremented by two every encryption process

1. V <- 0x00
2. Sk1 <- RNG(64)
3. K1 <- KDF(pw, Sk1, K1_KDF_N)
4. T <- current Unix epoch
5. I <- current file count
6. Sn1 <- RNG(6)
7. N1[0..3] <- T
8. N1[4..5] <- I
9. N1[6..11] <- Sn1
10. R <- RNG(64)
11. C <- V + Sk1 + N1 + K1_KDF_N + E(R, K1, N1)
12. Sk2 <- RNG(64) 
13. K2 <- KDF(R, Sk2, K2_KDF_N)
14. Sn2 <- RNG(6)
15. N2[0..3] <- T + 1
16. N2[4..5] <- I + 1
17. N2[6..11] <- Sn2
18. C <- Sk2 + N2 + K2_KDF_N + E(P, K2, N2)

### Decryption

<u>Note:</u> when downloading a shared file, only N2 is sent as K2 has already been made available to the person which downloads it.

1. V <- C[0]
2. Sk1 <- C[1..64]
3. N1 <- C[65..76]
4. K1_KDF_N <- C[77]
5. K1 <- KDF(pw, Sk1, K1_KDF_N)
6. R <- E(C[78..157], K1, N1)
7. Sk2 <- C[158..221]
8. N2 <- C[222..233]
9. K2_KDF_N <- C[234]
10. K2 <- KDF(R, Sk2, K2_KDF_N)
11. P <- E(C[235..x], K2, N2)

## v01

Scheme version 0x01 is exactly the same as 0x00, except that encryption keys are 128 bits long (AES-128). This is required from some platforms where the JRE does not allow the use of 256 bits keys without installing the JCE file.
