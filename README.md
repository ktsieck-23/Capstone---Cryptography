# Capstone---Cryptography
Chaos theory and coding theory introduced to a high-level encryption.

DEMO NOTES AND CLI COMMANDS:

python codecrypto_demo.py --pause (Basic demonstration for single window first iteration)
--scene (1-6) can also be used for specific parts of the demo

python chat.py keygen kreider
python chat.py keygen lapke
python chat.py sharedkey ours

python compare_suites.py --pause
(Testing for parameters in regards to logistic map)

FINAL Demonstration, Three Terminal Windows Required:

In a DIFFERENT WINDOW EACH TIME, IN ORDER:
python chat.py listen --id lapke.key --peer kreider.pub --port 9000 --name Lapke --peer-name Kreider
python almalag.py --listen 9001 --target 9000
python chat.py connect --id kreider.key --peer lapke.pub --port 9001 --name Kreider --peer-name Lapke

Live attacks that can be used for three terminal demo:
passive, flip (x) where x is a random number you choose, forge, replay, drop, swap (x) (y) (z) (swap text at position x stating y with your choice of text, z)
noise (x) where x is decimal version of a percentage for flipping bits in probability, burst (x) where x is a random number of your choosing, quit
Also: python network_demo.py --pause
ALSO: Add "--mitm" to Almalag's command at the end to engage in man in the middle instead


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


follows standard patterns, but it hasn’t been formally analyzed. Production systems use audited protocols such as Noise or TLS 1.3. 



