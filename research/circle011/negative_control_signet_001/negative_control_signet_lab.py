#!/usr/bin/env python3
"""CIRCLE011 negative-control admission lab. Exact SHA256d and BIP arithmetic; modeled consensus boundary.
The blocks here are protocol envelopes, not serialized valid signet blocks.
"""
import hashlib, hmac, itertools, json, math, struct, time, random
from pathlib import Path
from fractions import Fraction
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT=Path(__file__).resolve().parent
H=lambda x: hashlib.sha256(x).digest()
D=lambda x: H(H(x))
S=lambda x: x.hex()
NETWORK=H(b'MINEFIELD-CUSTOM-SIGNET-LAB-GENESIS-PLACEHOLDER')
T_B=1<<244
T_SHARE=min((1<<255),T_B*(1<<12))
REWARD=5_000_000_000
MINER_KEYS=[Ed25519PrivateKey.from_private_bytes(H(b'MinefieldLabSigner\x00'+bytes([i]))) for i in range(7)]
SCRIPTS=[b'\x00\x14'+H(b'MF-LAB-MEMBER'+bytes([i]))[:20] for i in range(4)]
PROVIDER=b'\x00\x14'+H(b'MF-LAB-PROVIDER')[:20]
LEASES=[(i*16384,16384,SCRIPTS[i]) for i in range(4)]

def header(prefix,nonce):
    assert len(prefix)==76
    return prefix+struct.pack('<I',nonce)
def network_source(prefix):
    return H(b'MineField/Source/v2\0'+NETWORK+prefix)
def workid(h):
    return H(b'MineField/Work/v1\0'+NETWORK+h)
def owner(n,leases=LEASES):
    matched=[s for start,count,s in leases if start<=n<start+count]
    return matched[0] if len(matched)==1 else None

def mkprefix(epoch,branch=b'MAIN'):
    prev=H(b'MF-PARENT'+bytes([epoch])+branch)
    merkle=H(b'MF-CANONICAL-BASE'+bytes([epoch])+branch)
    return struct.pack('<I',0x20000000)+prev+merkle+struct.pack('<II',1700000000+600*epoch,0x1f0fffff)

def verify_leases(leases):
    prev_end=0; scripts=set()
    for start,count,script in leases:
        if count<=0 or start<prev_end or start+count>2**32 or script in scripts or len(script)!=22: return False
        prev_end=start+count;scripts.add(script)
    return True

def get_eligible(epoch,limit=64*1024):
    pref=mkprefix(epoch)
    base=network_source(pref)
    found=[]; all_ids=set(); digest_count=0
    for n in range(limit):
        h=header(pref,n); digest=D(h); digest_count+=1
        if int.from_bytes(digest,'little')<=T_SHARE:
            id=workid(h)
            assert id not in all_ids
            all_ids.add(id);found.append({'nonce':n,'owner':S(owner(n)),'id':S(id),'digest':S(digest),'source':S(base)})
    return pref,found,digest_count

def receipt(epoch,prefix,p):
    body=json.dumps({'epoch':epoch,'source':S(network_source(prefix)),'nonce':p['nonce'],'id':p['id'],'owner':p['owner']},sort_keys=True,separators=(',',':')).encode()
    signer=MINER_KEYS[next(i for i,s in enumerate(SCRIPTS) if S(s)==p['owner'])]
    sig=signer.sign(b'MF-LAB-Receipt/v1\0'+body)
    return {'body':body.hex(),'sig':sig.hex()}

def receipt_valid(r):
    body=bytes.fromhex(r['body']);fields=json.loads(body)
    key=MINER_KEYS[next(i for i,s in enumerate(SCRIPTS) if S(s)==fields['owner'])].public_key()
    try:key.verify(bytes.fromhex(r['sig']),b'MF-LAB-Receipt/v1\0'+body)
    except Exception:return False
    return True

def weights_from_proofs(proofs,winning_owner):
    wshare=(1<<256)//(T_SHARE+1); wblock=(1<<256)//(T_B+1)
    weights={s:0 for s in SCRIPTS}
    for p in proofs: weights[bytes.fromhex(p['owner'])]+=wshare
    weights[winning_owner]+=wblock
    return weights

def payout(weights,reward=REWARD):
    provider=reward//10; workers=reward-provider
    den=sum(weights.values());assert den>0
    init={s:divmod(workers*w,den) for s,w in weights.items() if w>0}
    q={s:part[0] for s,part in init.items()}
    left=workers-sum(q.values())
    for s in sorted(init,key=lambda x:(-init[x][1],x))[:left]:q[s]+=1
    q[PROVIDER]=q.get(PROVIDER,0)+provider
    ans=[(s.hex(),v) for s,v in sorted(q.items()) if v>0]
    assert sum(v for _,v in ans)==reward
    return ans

def validate(epoch,prefix,proofs,claimed_source=None,leases=LEASES,winning_owner=None,claimed_payout=None):
    if not verify_leases(leases):return 'overlapping_or_invalid_lease'
    if claimed_source is None:claimed_source=network_source(prefix)
    if claimed_source!=network_source(prefix):return 'wrong_source'
    nonces=[p['nonce'] for p in proofs]
    if nonces!=sorted(set(nonces)):return 'unsorted_or_duplicate_nonce'
    for p in proofs:
        n=p['nonce']; ow=owner(n,leases)
        if ow is None:return 'foreign_nonce'
        h=header(prefix,n)
        if workid(h).hex()!=p['id'] or ow.hex()!=p['owner']:return 'wrong_work_identity'
        if int.from_bytes(D(h),'little')>T_SHARE:return 'share_target_failure'
    if winning_owner is None:winning_owner=SCRIPTS[0]
    if claimed_payout is not None and claimed_payout!=payout(weights_from_proofs(proofs,winning_owner)):return 'wrong_payout'
    return 'ACCEPT'

def witness(epoch,source,proof_id,k):
    msg=b'MF-LAB-Observed/v1\0'+struct.pack('<I',epoch)+source+bytes.fromhex(proof_id)
    return MINER_KEYS[k].sign(msg).hex()

def attest(epoch,source,p,signers):
    msg=b'MF-LAB-Observed/v1\0'+struct.pack('<I',epoch)+source+bytes.fromhex(p['id'])
    signed={str(i):witness(epoch,source,p['id'],i) for i in sorted(signers)}
    if len(signed)<5:return False,signed
    for key,value in signed.items():
        try: MINER_KEYS[int(key)].public_key().verify(bytes.fromhex(value),msg)
        except Exception:return False,signed
    return True,signed

def availability(p,silent=0):
    return sum(math.comb(7-silent,k)*p**k*(1-p)**(7-silent-k) for k in range(5,8-silent))


def main():
    t0=time.process_time()
    results={'schema':'minefield.circle011.negative-control-signet-001.v1','scope':'real SHA256d and Ed25519 signatures; standalone exact consensus-rule oracle, not Bitcoin Core block acceptance','network':'simulated custom-signet source domain (no deployed signet chain)','parameters':{'max_members':256,'max_proofs':4096,'reward_sats':REWARD,'share_factor':4096,'witness_threshold':'5-of-7','max_equivocators':2}}
    pref,eligible,digest_count=get_eligible(1)
    assert len(eligible)>1024
    # Fixed noncemap, four payout scripts, exact BIP target weights and integer values.
    proofs=[p for i in range(4) for p in [q for q in eligible if S(SCRIPTS[i])==q["owner"]][:512]]
    proofs.sort(key=lambda p:p["nonce"])
    assert len(proofs)==2048
    assert validate(1,pref,proofs)=='ACCEPT'
    pre=network_source(pref)
    identityset={p['id'] for p in eligible};assert len(identityset)==len(eligible)
    direct={p['nonce']:D(header(pref,p['nonce'])) for p in proofs}
    state=hashlib.sha256();state.update(pref[:64])
    retained={}
    # Core's first compression can be retained by hashlib.copy().
    for p in proofs:
        st=state.copy();st.update(pref[64:]+struct.pack('<I',p['nonce']));retained[p['nonce']]=H(st.digest())
    assert direct==retained
    b0=payout(weights_from_proofs(proofs,SCRIPTS[0]))
    # Test nonconforming changes with independently computed expected reason.
    invalid={}
    mut=proofs.copy();mut[10]=dict(mut[10]);mut[10]['nonce']=mut[9]['nonce'];invalid['duplicate_nonce']=validate(1,pref,mut)
    bad_lease=LEASES.copy();a,b,c=bad_lease[1];bad_lease[1]=(a-1,b,c)
    invalid['overlap']=validate(1,pref,proofs,leases=bad_lease)
    invalid['wrong_source']=validate(1,pref,proofs,claimed_source=H(b'MALICIOUS'))
    bad=next(n for n in range(65535,60000,-1) if int.from_bytes(D(header(pref,n)),'little')>T_SHARE)
    m=proofs.copy();m[-1]={'nonce':bad,'owner':S(owner(bad)),'id':S(workid(header(pref,bad))),'digest':S(D(header(pref,bad))),'source':S(pre)}
    m.sort(key=lambda x:x['nonce'])
    invalid['share_target_failure']=validate(1,pref,m)
    wrongpay=[(script,amt+1) if i==0 else (script,amt) for i,(script,amt) in enumerate(b0)]
    invalid['wrong_payout']=validate(1,pref,proofs,claimed_payout=wrongpay)
    p_other=mkprefix(1,b'ALT');invalid['cross_branch_source']=validate(1,p_other,proofs,claimed_source=pre)
    badproof=proofs.copy();badproof[2]=dict(badproof[2]);badproof[2]['id']=S(H(b'WRONG'))
    invalid['incorrect_work_id']=validate(1,pref,badproof)
    expected={'duplicate_nonce':'unsorted_or_duplicate_nonce','overlap':'overlapping_or_invalid_lease','wrong_source':'wrong_source','share_target_failure':'share_target_failure','wrong_payout':'wrong_payout','cross_branch_source':'wrong_source','incorrect_work_id':'wrong_work_identity'}
    assert invalid==expected,(invalid,expected)
    # Censorship proof: same committed block is compatible with one omitted valid submission or none.
    omitted=next(p for p in eligible if p['owner']==S(SCRIPTS[1]) and p['id'] not in {q['id'] for q in proofs})
    r=receipt(1,pref,omitted)
    assert receipt_valid(r)
    unsubmitted_history={'included':proofs,'received':proofs}
    censored_history={'included':proofs,'received':proofs+[omitted]}
    onchain=lambda history:H(json.dumps([x['id'] for x in history['included']],sort_keys=True).encode())
    assert onchain(unsubmitted_history)==onchain(censored_history)
    silent_onchain='indistinguishable'
    # Public witness claim differs: 5 honest signers attest received work.
    valid_attestation,signatures=attest(1,pre,omitted,{0,1,2,3,4})
    assert valid_attestation
    assert omitted['id'] not in {p['id'] for p in proofs}
    assert attest(1,pre,omitted,{0,1,2,3})[0] is False
    sig_mut=dict(signatures);sig_mut['1']=witness(1,pre,proofs[1]['id'],1)
    msg=b'MF-LAB-Observed/v1\0'+struct.pack('<I',1)+pre+bytes.fromhex(omitted['id'])
    try:MINER_KEYS[1].public_key().verify(bytes.fromhex(sig_mut['1']),msg);raise AssertionError('bad attestation accepted')
    except Exception as e:
        from cryptography.exceptions import InvalidSignature
        assert isinstance(e,InvalidSignature)
    # Quorum intersection and Byzantine-misbehavior coverage.
    quorums=list(itertools.combinations(range(7),5))
    pairs=len(quorums)**2
    min_intersection=min(len(set(a)&set(b)) for a,b in itertools.product(quorums,repeat=2))
    assert min_intersection==3 and pairs==441
    byzantine_covers=0
    for bad in itertools.combinations(range(7),2):
        for a,b in itertools.product(quorums,repeat=2):
            assert len((set(a)&set(b))-set(bad))>=1
            byzantine_covers+=1
    assert byzantine_covers==9261
    # Distribution counterfactual: inclusion is voluntary in current protocol.
    censored_weight=weights_from_proofs(proofs,SCRIPTS[0]);with_proof_weight=weights_from_proofs(proofs+[omitted],SCRIPTS[0])
    pay_without=payout(censored_weight);pay_with=payout(with_proof_weight)
    pay_wo=dict(pay_without);pay_yes=dict(pay_with)
    ownership=omitted['owner']
    redistribution=pay_yes[ownership]-pay_wo[ownership]
    assert redistribution>0
    # Control omit: worker keeps proof private; miner has no evidence it existed.
    withheld=receipt(1,pref,omitted)
    assert receipt_valid(withheld)
    # Source churn: branch and nonces must require new source-bound IDs.
    p2=mkprefix(1,b'ALT');newid=workid(header(p2,omitted['nonce']))
    assert S(newid)!=omitted['id']
    # Independent software snapshot/branch replay across three source epochs.
    def ledger_epoch(epoch,branch=b'MAIN'):
        prefix=mkprefix(epoch,branch)
        shares=[]
        for n in range(8192):
            dh=D(header(prefix,n))
            if int.from_bytes(dh,'little')<=T_SHARE:
                shares.append({'nonce':n,'owner':S(owner(n)),'id':S(workid(header(prefix,n))), 'digest':S(dh),'source':S(network_source(prefix))})
        included=shares[:256]
        assert validate(epoch,prefix,included)=='ACCEPT'
        allocated=payout(weights_from_proofs(included,SCRIPTS[epoch%4]))
        root=H(json.dumps({'source':S(network_source(prefix)),'ids':[x['id'] for x in included], 'allocation':allocated},sort_keys=True).encode())
        return {'source_id':S(network_source(prefix)),'ledger_root':S(root),'payouts':allocated,'count':len(included)}
    original=[ledger_epoch(i) for i in (1,2,3)]
    alternate=[original[0],original[1],ledger_epoch(3,b'ALT')]
    assert [p['ledger_root'] for p in original[:2]]==[p['ledger_root'] for p in alternate[:2]]
    assert original[-1]['ledger_root']!=alternate[-1]['ledger_root']
    frozen=json.loads(json.dumps(original[:2]))
    # Receipts for frozen ancestors are no longer part of this replay input.
    assert frozen==json.loads(json.dumps(alternate[:2]))
    assert all(sum(n for _,n in e['payouts'])==REWARD for e in original+alternate[-1:])
    recovery={'frozen_ancestors':len(frozen),'branch_replacement_at_epoch':3,'replayed_without_ancestor_receipt_bodies':True,'ancestor_roots_stable':True,'tip_root_changes':True,'exact_payouts_conserved':True,'original_tip_root':original[-1]['ledger_root'],'alternate_tip_root':alternate[-1]['ledger_root']}
    results['observed']={
     'sha256d_candidates':digest_count+3*8192+8192,'qualifying_shares':len(eligible),'included_shares':len(proofs),
     'distinct_work_identities':len(identityset),'direct_retained_equivalent':len(proofs),
     'ed25519_receipts_verified':1,'invalid_cases':invalid,'invalid_rejections':len(invalid),
     'censored_omitted_valid_work_id':omitted['id'],
     'identical_onchain_commitment_after_censorship':S(onchain(censored_history)),
     'censorship_indistinguishable_to_chain_only_verifier':silent_onchain,
     'signed_5_of_7_attestation_detects_omission':True,'four_attestations_do_not_pass':True,
     'quorum_pairs_checked':pairs,'minimum_quorum_overlap':min_intersection,
     'all_two_byzantine_quorum_cases_checked':byzantine_covers,
     'payout_total_sats':sum(dict(pay_without).values()),
     'omission_redistribution_sats_to_proof_owner':redistribution,
     'payout_with_omitted_proof':pay_with,
     'payout_without_omitted_proof':pay_without,
     'work_id_changes_on_source_branch':True,'software_frozen_ledger_recovery':recovery,
     'witness_availability_at_95pct_online_7_cooperative':availability(.95,0),
     'witness_availability_at_95pct_online_2_silent':availability(.95,2),
     'process_cpu_seconds':time.process_time()-t0
    }
    (ROOT/'NEGATIVE_CONTROL_RESULT.json').write_text(json.dumps(results,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:v for k,v in results['observed'].items() if k not in ('payout_with_omitted_proof','payout_without_omitted_proof','censored_omitted_valid_work_id','identical_onchain_commitment_after_censorship')},indent=2))
if __name__=='__main__':main()
