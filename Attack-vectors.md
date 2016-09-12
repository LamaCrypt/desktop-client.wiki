# Table of contents

* [Introduction](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#introduction)
* [Reminder on cryptosystems](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#reminder-on-cryptosystems)
* [Attack goal](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#attack-goal)
    * [Recovering the encryption password](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)
    * [Recovering K2](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)
    * [Exploiting key:nonce reuse](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)
        * [K1:N1](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)
        * [K2:N2](https://github.com/LamaCrypt/desktop-client/wiki/Attack-vectors#recovering-the-encryption-password)


# Introduction

The client and the files it encrypts may be attacked at different angles. We have defined attack scenarios directly related to the way the client handles the encryption process (i.e. attacks exploiting vectors such as side-channels are not included).

In order to fully understand this document, it may be wise to read the [encryption scheme](https://github.com/LamaCrypt/desktop-client/wiki/Encryption-scheme) first.

# Reminder on cryptosystems

In general, [cryptosystems](https://en.wikipedia.org/wiki/Cryptosystem) are secure by design. That is, they do not contain voluntary vulnerabilities (i.e. backdoors). However, their implementation (in either software or hardware) may leads to weaknesses that an attacker could exploit.

In the case of [GCM](https://en.wikipedia.org/wiki/Galois/Counter_Mode), as it uses [AES](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) as a stream cipher, there is an attack vector that cannot be prevented (no matter the implementation). The key:nonce pair may not be used to encrypt two distinct plaintexts, lest an attacker may recover portions of each plaintext.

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

Assuming the attacker has an annual budget equal to [that of the NSA](https://en.wikipedia.org/wiki/National_Security_Agency) and that 30% of it is dedicated to hardware purchases, 3 billion USD are left to play with (1 billion more than what is spent on the [NSA Utah Datacenter](https://www.wired.com/2012/03/ff_nsadatacenter/all/1), hereafter called the "NUD").

[scrypt](https://en.wikipedia.org/wiki/Scrypt) is a memory-hard KDF, meaning it renders the use of ASICs and FPGAs pointless by requiring a considerable amount of RAM, which these devices typically do not have. The cost of adding more memory would make them less attractive compared to general purpose x86 CPUs. For this reason, we must choose the processor with the most cores.

The [Supermicro SuperServer 8028B-C0R4FT](http://www.supermicro.com/products/system/2U/8028/SYS-8028B-C0R4FT.cfm) supports the latest generation of Xeon E7 processors. Using the [Intel Xeon E7 8890 v4](http://ark.intel.com/products/93790/Intel-Xeon-Processor-E7-8890-v4-60M-Cache-2_20-GHz), [this build](http://www.thinkmate.com/system/superserver-8028b-c0r4ft/161020) can host up to 4 processors for a total of 192 threads. Reserving one core for the OS leaves 191 threads for scrypt computations. With the default values, scrypt calls for K1 use N=21. The amount of RAM needed is therefore `128*8*2^21 = 2` GiB per scrypt instance. The minimum amount of memory the system needs is `191*2 = 382` GiB, which rounds to 512GiB as the nearest usable memory (power of two).

Each server costs about 42K USD, so it is possible to buy `3e9/42K = ~71'428` servers. With this installation, the attacker can compute `71'428*191 = 13'642'748` keys at a time. Each computation takes 4 seconds on average. Provided the user's encryption password has an average entropy of 40 bits according to [this study](http://research.microsoft.com/pubs/74164/www2007.pdf), it would take `4*2^39/13'642'748 = ~161'186` seconds or about 44 hours to find it.

The power draw is [about 1kW](http://outervision.com/b/kVaOjQ) per server, meaning the datacenter needs about `71'428*1e3/1e6 = 71,428` MW of available power (slightly more than the 65MW currently used at the NUD). Using [publicly available data](https://www.eia.gov/electricity/monthly/current_year/august2016.pdf), we know that the cost of industrial power is of 7.03 cents in June 2016. We can then determine the cost of electricity, which is `71'428*.0703 = ~5'021` USD per hour (NUD rate: `4e7/(24*365) = ~4566`). Put in another way, the attacker would need to spend `44*71'428*.0703 = ~220'941` USD per password to crack. The yearly cost is of `71'428*.0703*24*365 = 43'987'362` USD, which effectively corresponds to the estimated 40 million electricity bill of the NUD.

As such, if a user chooses an encryption password with a low entropy, there might be a risk that an attacker could decrypt some files.

By simply choosing a strong password, say 60 bits of entropy, the difficulty of cracking it increases significantly. With this much entropy, it would take the attacker `4*2^59/(13'642'748*60*60*24*365) = ~5359` years to crack it and it would cost `(4*2^59/(13'642'748*60*60))*71'428*.0703 = ~235` billion USD to run the servers.

If the user employs a randomly generated password containing (case sensitive) alphanumeric characters, 256 bit of entropy may be achieved starting from `256/log2(62) = ~42.99` or 43 characters. In this case, the cracking time would be `4*2^255/(13'642'748*60*60*24*365) = 8.3262852E68` trillion years and it would cost `(4*2^255/(13'642'748*60*60))*71'428*.0703 = ~2.36E70` USD.

This is, of course, without considering the probability that the user may be subject to [rubber-hose cryptanalysis](https://en.wikipedia.org/wiki/Rubber-hose_cryptanalysis). Future progress in IT hardware may also decrease the cost and the cracking time.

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

In the following cases, elements related to two distinct events that happen at the same time are differentiated from one another by using the ' sign. We assume all encryption processes happen at the same time (T=T') (except stated otherwise) and that they all share the same file counter (I=I') and the same encryption password (pw=pw').

### K1:N1

Let `p(K1=K1' ∩ N1=N1')` be the probability of two distinct instances of the client using the same key:nonce pair for K1 and N1.

Recall that `K1 = KDF(pw, Sk1, K1_KDF_N)` and that `N1 = T + I + Sn1` from low to high.

The probability of having nonce duplicates does not influence the probability of having key duplicates, and vice versa, as in both cases the client generates random values which are not related. Hence, `p(K1=K1' ∩ N1=N1') = p(K1=K1')*p(N1=N1')`.

We have that `p(K1=K1') = p(Sk1=Sk1')`. Since Sk1 is a random value of 64 bytes, we may observe key collisions after `√(2^512)=2^256` salts have been generated in total.

We also have that `p(N1=N1') = p(Sn1=Sn1')`. Since Sn1 is a random value of 6 bytes, we may observe nonce collisions after `√(2^48)=2^24` salts have been generated in one second (since the nonce is time-based). That is, if `2^48 = 16777216` files are uploaded in one second, at least two of them will have the same nonce.

Therefore, we can deduct that the probability of two client instances sharing the same key:nonce pair for K1 and N1 is `2^-256*2^-24 = 2^-280`.

If instead we try to calculate the number of files that must be uploaded before the probability that a key:nonce reuse occurs becomes significant enough, we have to use the formula from the [birthday problem](https://en.wikipedia.org/wiki/Birthday_problem):

`p(n;H) = 1-e^((-n^2)/(2H))` where H is the number of possible outcomes and n the number of tested outcomes.

When calculating probability for random binary values, the formula may be changed to `p(n;x) = 1-e^((-n^2)/(2^(x+1)))` where x is the length of the randomly generated value in bits.

We want to know how many files must be uploaded before there is a 50% chance for key:nonce reuse to happen between any two files, so we calculate `0.5 = 1-e^((-n^2)/(2^(280+1)))` which gives us that `n = 1641070056644612780494834467561731547725824`.

### K2:N2

Let `p(K2=K2' ∩ N2=N2')` be the probability of two distinct instances of the client using the same key:nonce pair for K2 and N2.

Recall that `K2 = KDF(R, Sk2, K2_KDF_N)` and that `N2 = (T+1) + (I+1) + Sn2` from low to high.

The probability of having nonce duplicates does not influence the probability of having key duplicates, and vice versa, as in both cases the client generates random values which are not related. Hence, `p(K2=K2' ∩ N2=N2') = p(K2=K2')*p(N2=N2')`.

We have that `p(K2=K2') = p(R=R')*p(Sk2=Sk2')`. Since both R and Sk2 are random values of 64 bytes, we may observe key collisions after `√(2^512*2^512)=2^512` keys have been generated in total.

We also have that `p(N2=N2') = p(Sn2=Sn2')`. Since Sn2 is a random value of 6 bytes, we may observe nonce collisions after `√(2^48)=2^24` salts have been generated in one second (since the nonce is time-based). That is, if `2^48 = 16777216` files are uploaded in one second, at least two of them will have the same nonce.

Therefore, we can deduct that the probability of two client instances sharing the same key:nonce pair for K2 and N2 is `2^-512*2^-24 = 2^-536`.

If instead we try to calculate the number of files that must be uploaded before the probability that a key:nonce reuse occurs becomes significant enough, we have to use the formula from the [birthday problem](https://en.wikipedia.org/wiki/Birthday_problem):

`p(n;H) = 1-e^((-n^2)/(2H))` where H is the number of possible outcomes and n the number of tested outcomes.

When calculating probability for random binary values, the formula may be changed to `p(n;x) = 1-e^((-n^2)/(2^(x+1)))` where x is the length of the randomly generated value in bits.

We want to know how many files must be uploaded before there is a 50% chance for key:nonce reuse to happen between any two files, so we calculate `0.5 = 1-e^((-n^2)/(2^(536+1)))` which gives us that `n = 558427203158107394502663747965052565173121974989220904841378319383157732743839744`.
