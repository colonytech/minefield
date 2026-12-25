#!/usr/bin/env python3
"""Offline checks of exact JOB18 block and share receipt."""
import hashlib,json
from pathlib import Path

here=Path(__file__).resolve().parent
r=json.loads((here/"JOB-18.receipt.json").read_text())
file_bytes=(here/r["block_hex_file"]).read_bytes()
assert hashlib.sha256(file_bytes).hexdigest()==r["block_hex_file_sha256"]
block=bytes.fromhex(file_bytes.decode("ascii").strip())
assert len(block)==r["block_bytes"]==179
header=block[:80]
sha256d=lambda data:hashlib.sha256(hashlib.sha256(data).digest()).digest()
block_hash=sha256d(header)[::-1].hex()
parent=header[4:36][::-1].hex()
merkle=header[36:68][::-1].hex()
assert block_hash==r["candidate_hash"]
assert parent==r["parent_hash"]
bits=int.from_bytes(header[72:76],"little")
exponent,mantissa=bits>>24,bits&0x007fffff
assert bits&0x00800000==0 and mantissa>0 and 3<=exponent<=32
target=mantissa<<(8*(exponent-3))
pow_limit=0x00ffff<<(8*(0x1d-3))
assert target<=pow_limit and int(block_hash,16)<=target

def varint(data,offset):
    prefix=data[offset]
    if prefix<0xfd:return prefix,offset+1
    width={0xfd:2,0xfe:4,0xff:8}[prefix]
    return int.from_bytes(data[offset+1:offset+1+width],"little"),offset+1+width

count,at=varint(block,80)
assert count==1
tx_start=at
assert int.from_bytes(block[at:at+4],"little")==2
at+=4
vin,at=varint(block,at)
assert vin==1
assert block[at:at+32]==bytes(32)
at+=32
assert int.from_bytes(block[at:at+4],"little")==0xffffffff
at+=4
sig_len,at=varint(block,at)
script_sig=block[at:at+sig_len]
at+=sig_len
assert int.from_bytes(script_sig[1:1+script_sig[0]],"little")==r["height"]
at+=4
vout,at=varint(block,at)
assert vout==1
assert int.from_bytes(block[at:at+8],"little")==5_000_000_000
at+=8
out_len,at=varint(block,at)
at+=out_len
assert block[at:at+4]==bytes(4)
at+=4
assert at==len(block)
txid=sha256d(block[tx_start:at])[::-1].hex()
assert merkle==txid

core=r["stock_core"]
assert core["active_hash_before"]==parent
assert core["active_hash_after"]==block_hash
assert core["active_height_after"]==r["height"]
assert core["block_nTx_after"]==1 and core["block_confirmations_after"]==1
assert core["submitblock"]["returncode"]==0
assert core["submitblock"]["stdout_literal"]==""
assert core["submitblock"]["stderr_literal"]==""
assert core["active_snapshot_validated_at_submit"] is False
assert core["historical_validated_height_at_submit"]<core["assumeutxo_base_height"]
assert r["p2p_send"]["send_epoch_utc"]<core["submitblock"]["started_epoch_utc"]
print("PASS: exact 179-byte block, header hash, parent, PoW, coinbase height, merkle root, and receipt consistency")
print("hash:",block_hash)
print("txid:",txid)
print("scope: offline checks do not authenticate RPC observations or prove public propagation")

p=json.load(open(here/'JOB-18-P2P-READBACK.json'))
assert p['candidate_hash']==block_hash and p['parent_hash']==parent and p['height']==r['height']
assert p['m1_full_block_socket_sends']['peer_count']==6
assert len(p['m6_peer_readback'])==14
assert all(x['linked_pow_valid'] and not x['contains_candidate'] for x in p['m6_peer_readback'])
assert sorted(p['competing_tip_counts'].values())==[2,12]
assert len(p['explorer_readback'])==2 and all('404' in x['candidate_lookup_error'] for x in p['explorer_readback'])
print('P2P recorded: six socket sends; 14 independent peers and two explorers did not report the candidate at the observation time')

paired=json.load(open(here/'JOB-18-PAIRED-GETDATA.json'))
assert paired['schema']=='minefield.testnet4.job18.paired_getdata_control.v1'
known,candidate=paired['results']
assert known['ip']==candidate['ip'] and candidate['requested']==block_hash
assert known['requested'] in p['competing_tip_counts']
received=[e for e in known['events'] if e['command']=='block']
assert len(received)==1 and received[0]['bytes']==218
assert received[0]['block_hash']==known['requested']
assert received[0]['epoch']-known['send_epoch']<1
assert candidate['end_epoch']-candidate['send_epoch']>=5
assert not any(e['command'] in ('block','notfound') for e in candidate['events'])
print('GETDATA control: same peer returned known 218-byte competitor; candidate yielded no BLOCK or NOTFOUND during five seconds')
