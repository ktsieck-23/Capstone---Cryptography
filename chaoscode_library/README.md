# Capstone---Cryptography
Chaos theory and coding theory introduced to a high-level encryption.

10/12 This has very quickly begun kicking my butt.

10/18 Why did I do this to myself

10/20 Bro.

10/29 GOD FORBID A BOY WANT TO BE UNIQUE

11/3 TEN HOUR SIN ONE DAY FOR WHATTTT JUST TO PROVE MYSELF WRONG AND MY SCOPE IS COOKED TO REDO ALL OF IT???? FAHHHHHHHHH

11/10 my will to live left years ago now im just left with broken ciphers, modern ones mogging me and a crap ton of work

11/12 hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh

12/3 I give up I've done all I can I can't handle this anymore it is what it is 
I genuinely stopped updating this all because I couldn't stand looking at how much more there was to do
there's like 14+ sources i've forgotten that should be here but whatever, gg this is what I've got for you
I've included some roles of files that are important and less intuitive, attached at... somewhere in here.

Collection of some of my sources:

https://www.sciencedirect.com/science/article/pii/S1319157818305937 

One is this book: Vector Calculus, Linear Algebra and Differential Forms, a Unified Approach. http://matrixeditions.com/UnifiedApproach3rd.html

The other is this posting: http://www.math.niu.edu/~rusin/known-math/99/lie_algebras make sure to read the second and third responses.

https://cosicdatabase.esat.kuleuven.be/backend/publications/files/conferencepaper/267 

https://www.researchgate.net/publication/397928576_Chaos-Based_Image_Encryption_Techniques_A_Comprehensive_Survey 

https://thesai.org/Downloads/Volume12No1/Paper_45-A_Survey_on_Image_Encryption.pdf 

https://www.researchgate.net/publication/310735484_Chaotic_Map_Based_Image_Encryption_in_Spatial_Domain_A_Brief_Survey 

also, this:http://www.math.niu.edu/~rusin/known-math/99/lie_intro

https://sites.ualberta.ca/~vbouchar/MAPH464/section-Lie-groups.html

https://www.reddit.com/r/math/comments/bqike/what_is_lie_algebra/ 

https://arxiv.org/pdf/2009.08645 

https://tda.jpl.nasa.gov/progress_report/42-44/44N.PDF 

https://www.geeksforgeeks.org/python/hamming-code-implementation-in-python/

https://pypi.org/project/hamming-codec/ 

https://www.sciencedirect.com/science/article/abs/pii/S2214212619306544 

https://onlinelibrary.wiley.com/doi/10.1155/2017/8692046 

Notes:
NIST SP 800-22: A collection of statistical tests for random and pseudorandom bit sequences
TestU01: A research-oriented suite for testing random number generator
PractRand: Useful for testing large volumes of generated data
AES-GCM 


follows standard patterns, but it hasn’t been formally analyzed. 
Production systems use audited protocols such as Noise or TLS 1.3. 

File notes:

gf2.py | Linear algebra over GF(2): row reduction, inverse, null space, solve
mceliece.py | Key generation, encryption, decryption along with Hamming and LDPC secret codes 
mceliece_attacks.py | Three attacks and the attack cost model, pretty straightfoward
mceliece_experiment.py | Scaling and density measurements...
codecrypto_demo.py | Narrated six scene demo (`--quick`, `--pause`, `--scene N`)  THIS IS NOT LIVE. More for simple guidance not needed by me.
test_mceliece.py | 26 tests ._. you get it bro
key_exchange.py | Utilizes X25519 + Ed25519 + HKDF for authentication, 
secure_channel.py | Utilizes ChaCha20-Poly1305 (my fav) for encryption and authentication
signed_channel.py | Ed25519 used for message signatures, unique each (who's the author essentially)
chaos_core.py, chaos_layer.py | chaos layer, not technically good for security but keyed hash and fixed point map
any LDPC or soft decoding | LDPC and soft decoding. it's in the name
Any test files | for tests. duh.
key/pub files: keys. to the surprise of nobody. for authentication. generated.
demo/ui: self explanatory.
logistic map | what i first built as a hypothetical 
sanity.py | NIST SP 800-22 library tests, 

Libraries: cryptography>=41 numpy>=1.24 matplotlib

General process of usage: message -> sign -> chaos layer -> AEAD -> LDPC -> coded bits -> channel
Then: LLRs (Log-Likelihood Ratio, used for LDPC) -> LDPC soft decode -> AEAD -> chaos layer -> verify signature -> message
Note for me bc I mess up acronym: Authenticated Encryption with Associated Data

More notes:
Weakness of iterations, starting at number one with fixes past that:
Output bits were the generator's state | keyed BLAKE2b hash of the state, so the state should never leave layer
One long keystream  | unique counter and message seed
XOR is malleable| Layer sits inside the AEAD, still doesn't serve too much of a purpose
Floats differ across machines  | 256 bit integer fixed point map, known answer tests
Both parties can forge each other | unique signature per message bound to session, role, etc.
Hamming: one error per message | LDPC + interleaving to fix far more than that 


IMPORTANT NOTE:
YES, this includes EVERYTHING FROM MY VERY FIRST ITERATION AND HAMMING ENCODER/DECODER.
This includes the key files and such used during those times, but does not include checks and CSV's created throughout my time debugging 
and checking for issues regarding the outputs and security. So yes, it's ~60 files and all over the place, but it is the culmination of the entire semester essentially.




