import unittest
from logistic_map import LogisticMap
from error_correction import encode,decode,flip_bit
from analysis import repetition,bit_stats
class Tests(unittest.TestCase):
 def test_repeat(self): self.assertEqual(LogisticMap().values(50),LogisticMap().values(50))
 def test_range(self): self.assertTrue(all(0<=x<=1 for x in LogisticMap().values(500)))
 def test_hamming(self):
  for msg in ["0","1","1011","1011001","0000000","1111111"]:
   cw=encode(msg); self.assertEqual(decode(cw)[0],msg)
   for p in range(1,len(cw)+1):
    damaged=flip_bit(cw,p); got,fixed,pos=decode(damaged)
    self.assertEqual(got,msg); self.assertEqual(fixed,cw); self.assertEqual(pos,p)
 def test_stats(self):
  self.assertEqual(repetition([1.,2.,1.])["duplicate_occurrences"],1)
  self.assertEqual(bit_stats("00111")["longest_run"],3)
if __name__=="__main__": unittest.main()
