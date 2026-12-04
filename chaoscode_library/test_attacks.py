import unittest
from attack_demos import attack1, attack2, attack3

class AttackTests(unittest.TestCase):
    def test_r_recovered_for_many_parameters(self):
        for r in (3.57, 3.7, 3.9, 3.99, 4.0):
            for x0 in (0.1, 0.3141592653589793, 0.77):
                res = attack1(x0=x0, r=r)
                self.assertLess(res["r_error"], 1e-12)
                self.assertLess(res["max_prediction_error_next_18"], 1e-9)

    def test_r4_bitstream_fully_predicted(self):
        for x0 in (0.1234567, 0.3141592653589793, 0.42, 0.7071):
            for burn in (0, 100, 1000):
                res = attack2(x0=x0, burn_in=burn)
                self.assertTrue(res["recovered"] and res["all_predictions_correct"])

    def test_hamming_forgery_accepted_but_aead_rejects(self):
        res = attack3()
        self.assertTrue(res["hamming"]["forgery_accepted"])
        self.assertFalse(res["hamming"]["receiver_saw_error"])
        self.assertEqual(res["aead_same_edit"], "rejected")

if __name__ == "__main__":
    unittest.main()
