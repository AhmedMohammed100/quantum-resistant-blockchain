#!/usr/bin/env python3
"""Compare saved Ethereum finalized-account RPC observations; does not verify proofs."""
import argparse, hashlib, json, re, sys
from pathlib import Path
_HEX=re.compile(r"^0x[0-9a-f]{64}$"); _ADDR=re.compile(r"^0x[0-9a-fA-F]{40}$")
_Q=re.compile(r"^0x(?:0|[1-9a-f][0-9a-f]*)$"); _DATA=re.compile(r"^0x(?:[0-9a-fA-F]{2})+$")
def need_obj(v,n):
 if not isinstance(v,dict): raise ValueError(f"{n} must be an object")
 return v
def quantity(v,n):
 if not isinstance(v,str) or not _Q.fullmatch(v): raise ValueError(f"{n} must be a canonical Ethereum QUANTITY")
 return int(v,16)
def hash32(v,n):
 if not isinstance(v,str) or not _HEX.fullmatch(v): raise ValueError(f"{n} must be lowercase 32-byte hex")
 return v
def address(v,n):
 if not isinstance(v,str) or not _ADDR.fullmatch(v): raise ValueError(f"{n} must be a 20-byte hex address")
 return v.lower()
def verify_evidence(p):
 if p.get("schema_version")!=1 or p.get("source_network")!="ethereum-mainnet": raise ValueError("unsupported schema or source network")
 if type(p.get("chain_id")) is not int or p["chain_id"]!=1: raise ValueError("chain_id must be integer 1")
 account=address(p.get("account_address"),"account_address"); operators=p.get("operators")
 if not isinstance(operators,list) or len(operators)<2: raise ValueError("at least two operator observations required")
 ids=set(); baseline=None
 for i,raw in enumerate(operators):
  op=need_obj(raw,f"operators[{i}]"); ident=op.get("operator_id")
  if not isinstance(ident,str) or not ident.strip() or ident in ids: raise ValueError("operator_id values must be non-empty and unique")
  ids.add(ident)
  if op.get("finality_tag")!="finalized": raise ValueError(f"{ident}: finality_tag must be finalized")
  block=need_obj(op.get("finalized_block"),"finalized_block")
  number=quantity(block.get("number"),"block.number"); bh=hash32(block.get("hash"),"block.hash"); root=hash32(block.get("stateRoot"),"block.stateRoot")
  if hash32(op.get("proof_block_hash"),"proof_block_hash")!=bh: raise ValueError(f"{ident}: proof anchor differs from finalized block")
  proof=need_obj(op.get("eth_getProof"),"eth_getProof")
  if address(proof.get("address"),"proof.address")!=account: raise ValueError("proof account differs from requested account")
  balance=quantity(proof.get("balance"),"proof.balance"); nonce=quantity(proof.get("nonce"),"proof.nonce")
  code=hash32(proof.get("codeHash"),"proof.codeHash"); storage=hash32(proof.get("storageHash"),"proof.storageHash")
  nodes=proof.get("accountProof")
  if not isinstance(nodes,list) or not nodes or any(not isinstance(n,str) or not _DATA.fullmatch(n) for n in nodes): raise ValueError("accountProof must contain non-empty hex nodes")
  if proof.get("storageProof")!=[]: raise ValueError("storageProof must be empty for native ETH balance evidence")
  row=(number,bh,root,balance,nonce,code,storage,nodes)
  if baseline is not None and row!=baseline: raise ValueError("operators disagree on finalized block or account proof data")
  baseline=row
 number,bh,root,balance,nonce,code,storage,nodes=baseline
 payload={"schema_version":1,"source_network":"ethereum-mainnet","chain_id":1,"account_address":account,"block_number":number,"block_hash":bh,"state_root":root,"balance_wei":balance,"nonce":nonce,"code_hash":code,"storage_hash":storage,"account_proof":nodes,"operator_ids":sorted(ids)}
 digest=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode()).hexdigest()
 return {"valid":True,"evidence_hash":digest,"chain_id":1,"account_address":account,"finalized_block_number":number,"finalized_block_hash":bh,"balance_wei":balance,"operator_count":len(ids),"scope":"paired RPC consistency only; proof validity, header authenticity, finality, and operator independence are not verified"}
def main(argv=None):
 parser=argparse.ArgumentParser(description=__doc__); parser.add_argument("--input",required=True,type=Path); args=parser.parse_args(argv)
 try:
  with args.input.open(encoding="utf-8") as f: p=json.load(f)
  if not isinstance(p,dict): raise ValueError("artifact must be object")
  result=verify_evidence(p)
 except (OSError,UnicodeError,json.JSONDecodeError,ValueError,TypeError) as e:
  print(json.dumps({"valid":False,"error":str(e)},sort_keys=True,indent=2)); return 1
 print(json.dumps(result,sort_keys=True,indent=2)); return 0
if __name__=="__main__": sys.exit(main())
