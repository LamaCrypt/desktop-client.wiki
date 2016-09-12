# Table of contents

* [Introduction](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#introduction)
* [Reminder on cryptosystems](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#reminder-on-cryptosystems)
* [Attack goal](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#attack-goal)
    * [Recovering the encryption password](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)
    * [Recovering K2](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)
    * [Exploiting key:nonce reuse](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)
        * [Recovering the encryption password](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)
        * [Recovering the encryption password](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)


# Introduction

The client and the files it encrypts may be attacked at different angles. We have defined attack scenarios directly related to the way the client handles the encryption process (i.e. attacks exploiting vectors such as side-channels are not included).

In order to fully understand this document, it may be wise to read the [encryption scheme](https://github.com/LamaCrypt/desktop-client/wiki/Encryption-scheme) first.

# Reminder on cryptosystems

In general, [cryptosystems](https://en.wikipedia.org/wiki/Cryptosystem) are secure by design. That is, they do not contain voluntary vulnerabilities (i.e. backdoors). However, their implementation (in either software or hardware) may leads to weaknesses that an attacker could exploit.

In the case of [GCM](https://en.wikipedia.org/wiki/Galois/Counter_Mode), as it uses [AES](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) as a stream cipher, there is an attack vector that cannot be prevented (no matter the implementation). The key:nonce pair may not be used to encrypt to distinct plaintexts, otherwise an attacker may recover portions of each plaintext.

The [original GCM paper](http://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) on page 18 also recommends that
>The  probability  that  the  authenticated  encryption  function  ever  will  be  invoked  with  the same IV and the same key on two (or more) distinct sets of input data shall be no greater than 2^-32.

As we shall see further in this document, the probability of ever having the same key:nonce pair is way below this threshold.

# Attack goal

For each goal, we assume the worst case scenario. As such, the environment is set up so as to provide the attacker with the most possible advantages.

## Recovering the encryption password

Let

`K1 = KDF(pw, Sk1, K1_KDF_N)`

which would allow proper decryption of `C[78..157] := E(R, K1, N1)`. In order to decrypt the file, the attacker has two choices:

1. iterate through the whole key space, i.e. 2^256
2. find the right password

In the first case, assuming the attacker finds the right key halfway through the lookup, the probability of success is 2^-255.

In the second case, the attacker will have to try many passwords before finding one that, once a secret key has been derived from it, will allow to recover R and eventually the plaintext.

Assuming the attacker has an annual budget equal to [that of the NSA](https://en.wikipedia.org/wiki/National_Security_Agency) and that 30% of it is dedicated to hardware purchases, 3 billion USD are left to play with (1 billion more than what the NSA spent on its [Utah datacenter](https://www.wired.com/2012/03/ff_nsadatacenter/all/1)).

[scrypt](https://en.wikipedia.org/wiki/Scrypt) is a memory-hard KDF, meaning it renders the use of ASICs and FPGAs pointless by requiring a considerable amount of RAM, which these devices typically do not have. The cost of adding more memory would make them less attractive compared to general purpose x86 CPUs. For this reason, we must choose the processor with the most cores.

The [Supermicro SuperServer 8028B-C0R4FT](http://www.supermicro.com/products/system/2U/8028/SYS-8028B-C0R4FT.cfm) supports the latest generation of Xeon E7 processors. Using the [Intel Xeon E7 8890 v4](http://ark.intel.com/products/93790/Intel-Xeon-Processor-E7-8890-v4-60M-Cache-2_20-GHz), [this build](http://www.thinkmate.com/system/superserver-8028b-c0r4ft/161020) can host up to 4 processors for a total of 192 threads. Reserving one core for the OS leaves 191 threads for scrypt computations. With the default values, scrypt calls for K1 use N=21. The amount of RAM needed is therefore `128*8*2^21=2` GiB. The minimum amount of memory the system needs is `191*2=382` GiB.

Each server costs about 42K USD, so it is possible to buy `3e9/42K=~71428` servers. With this installation, the attacker can compute `71428*191=13642748` keys at a time. Each computation takes 4 seconds on average. Provided the user's encryption password has an average entropy of 40 bits according to [this study](http://research.microsoft.com/pubs/74164/www2007.pdf), it would take `4*2^39/13642748=~161186` seconds or about 44 hours to find it.

The power draw is [about 1kW](http://outervision.com/b/kVaOjQ) per server, meaning the datacenter needs about `71428*1e3/1e6=~71` MW of available power. Using [publicly available data](https://www.eia.gov/electricity/monthly/current_year/august2016.pdf), we know that the cost of industrial power is of 7.03 cents in June 2016. We can then determine the cost of electricity, which is `71428*.0703=~5021` USD per hour. Put in another way, the attacker would need to spend `44*5021=~224810` USD per password to crack.

As such, if a user chooses an encryption password with a low entropy, there might be a risk that an attacker could decrypt some files. By simply choosing a strong password, say 60 bits of entropy, the difficulty of cracking it increases significantly.

With this much entropy, it would take the attacker `4*2^59/(13642748*60*60*24*365)=~5359` years to crack it and it would cost `(4*2^59/(13642748*60*60))*5021=~235` billion USD to run the servers.

## Recovering K2

Let

`K2 = KDF(R, Sk2, K2_KDF_N)`

which would allow proper decryption of C[235..x]. In order to decrypt the file, the attacker has two choices:

1. iterate through the whole key space, i.e. 2^256
2. find the right R

In the first case, assuming the attacker finds the right key halfway through the lookup, the probability of success is 2^-255.

In the second case, since R is a random value of 64 bytes, we may observe collisions after `√(2^512)=2^256` encryption jobs. Assuming the attacker finds the right value halfway through the lookup, the probability of finding R is 2^-255. The value must then be fed into scrypt, which uses `128*8*2^19=512` MiB of RAM per call.

As it is more computationally expensive to find the right R than to simply iterate through the total key space, the probability that an attacker will recover K2 is 2^-255.

## Exploiting key:nonce reuse

The general rule for stream cipher is to never reuse a key for two distinct encryption processes. Should it be reused nonetheless, an attacker may recover portions of each original plaintext by using special algorithms on the XOR of the two ciphertexts (see [this blog post](https://cryptosmith.com/2008/05/31/stream-reuse/)).

In the following cases, we assume all encryption processes happen at the same time (T=T') and that they all share the same file counter (I=I').

### K1:N1



### K2:N2