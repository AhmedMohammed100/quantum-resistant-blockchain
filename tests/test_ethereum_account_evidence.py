from copy import deepcopy
import unittest
from scripts.verify_ethereum_account_evidence import verify_evidence
def fixture():
 p={"address":"0x"+"ab"*20,"balance":"0xde0b6b3a7640000","nonce":"0x1","codeHash":"0x"+"11"*32,"storageHash":"0x"+"22"*32,"accountProof":["0xc0"],"storageProof":[]}
 def op(n): return {"operator_id":n,"finality_tag":"finalized","finalized_block":{"number":"0x100","hash":"0x"+"33"*32,"stateRoot":"0x"+"44"*32},"proof_block_hash":"0x"+"33"*32,"eth_getProof":deepcopy(p)}
 return {"schema_version":1,"source_network":"ethereum-mainnet","chain_id":1,"account_address":"0x"+"ab"*20,"operators":[op("a"),op("b")]}
class EvidenceTests(unittest.TestCase):
 def test_valid_native_balance(self):
  r=verify_evidence(fixture()); self.assertTrue(r["valid"]); self.assertEqual(r["balance_wei"],10**18)
 def test_order_independent_digest(self):
  a=fixture(); b=fixture(); b["operators"].reverse(); self.assertEqual(verify_evidence(a)["evidence_hash"],verify_evidence(b)["evidence_hash"])
 def test_rejects_nonfinalized(self):
  p=fixture(); p["operators"][0]["finality_tag"]="latest"
  with self.assertRaisesRegex(ValueError,"finalized"): verify_evidence(p)
 def test_rejects_wrong_chain(self):
  p=fixture(); p["chain_id"]=5
  with self.assertRaisesRegex(ValueError,"chain_id"): verify_evidence(p)
 def test_rejects_balance_disagreement(self):
  p=fixture(); p["operators"][1]["eth_getProof"]["balance"]="0x2"
  with self.assertRaisesRegex(ValueError,"disagree"): verify_evidence(p)
 def test_rejects_wrong_anchor(self):
  p=fixture(); p["operators"][0]["proof_block_hash"]="0x"+"55"*32
  with self.assertRaisesRegex(ValueError,"anchor"): verify_evidence(p)
 def test_excludes_storage_and_rejects_bad_quantity(self):
  p=fixture(); p["operators"][0]["eth_getProof"]["storageProof"]=[{}]
  with self.assertRaisesRegex(ValueError,"storageProof"): verify_evidence(p)
  p=fixture(); p["operators"][0]["eth_getProof"]["balance"]="0x01"
  with self.assertRaisesRegex(ValueError,"canonical"): verify_evidence(p)
if __name__=="__main__": unittest.main()
