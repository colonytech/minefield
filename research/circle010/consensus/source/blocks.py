"""Exact private-regtest block construction, independent of Core's decoder."""
from dataclasses import replace
import struct
from field_codec import *

BITS=0x207fffff
START_TIME=1793560001

def vi(n):
    if n<253:return bytes([n])
    if n<=65535:return b'\xfd'+struct.pack('<H',n)
    if n<=0xffffffff:return b'\xfe'+struct.pack('<I',n)
    return b'\xff'+struct.pack('<Q',n)

def script_number(n):
    if 1<=n<=16:return bytes([0x50+n])
    data=n.to_bytes((n.bit_length()+7)//8 or 1,'little')
    if data[-1]&128:data+=b'\0'
    return push(data)

def coinbase(height,outputs,tag):
    sig=script_number(height)+push(tag)
    assert 2<=len(sig)<=100
    inputs=b'\x01'+bytes(32)+b'\xff'*4+vi(len(sig))+sig+b'\xff'*4
    outs=vi(len(outputs))+b''.join(struct.pack('<Q',value)+vi(len(script))+script for value,script in outputs)
    return struct.pack('<I',2)+inputs+outs+bytes(4)

def merkle(leaves):
    leaves=list(leaves)
    while len(leaves)>1:
        if len(leaves)%2:leaves.append(leaves[-1])
        leaves=[dh(a+b) for a,b in zip(leaves[0::2],leaves[1::2])]
    return leaves[0]

def subsidy(height):return 5_000_000_000>>(height//150)

def build(height,previous,timestamp,outputs,tag,nonces=range(100000),transactions=(),packet=None,bits=BITS):
    cb=coinbase(height,outputs,tag)
    txs=[cb,*transactions]
    prefix=struct.pack('<I',0x20000000)+bytes.fromhex(previous)[::-1]+merkle(dh(tx) for tx in txs)+struct.pack('<II',timestamp,bits)
    body=vi(len(txs))+b''.join(txs)
    for nonce in nonces:
        header=prefix+struct.pack('<I',nonce)
        if int.from_bytes(dh(header),'little')<=target(bits):
            return {'height':height,'hash':dh(header)[::-1].hex(),'header':header.hex(),'prefix':prefix.hex(),'body':body.hex(),'block':(header+body).hex(),'coinbase':cb.hex(),'coinbase_txid':dh(cb)[::-1].hex(),'outputs':[[v,s.hex()] for v,s in outputs],'packet':packet_json(packet) if packet is not None else None,'time':timestamp,'nonce':nonce,'bits':bits}
    raise ValueError('nonce set contains no regtest block')

def next_block(parent,plan,nonces,tag=b'CIRCLE010',fees=0,transactions=(),packet_override=None,output_transform=None,solve_nonces=None):
    height=parent['height']+1
    if height==2:
        p=Packet(height,REGTEST_NETWORK,bytes(32),plan,())
        outputs=[(subsidy(height)+fees,plan.members[0].script)]
    else:
        old=packet_from_json(parent['packet']);header=bytes.fromhex(parent['header'])
        p=Packet(height,REGTEST_NETWORK,bytes(32),plan,())
        weights=frozen_weights(header,old)
        outputs=[(v,s) for s,v in allocate(old.plan,weights,subsidy(height)+fees)]
    if solve_nonces is None:
        # Keep the bootstrap owner's output independent of the solved nonce.
        m=plan.members[0];solve_nonces=range(m.first,m.first+m.count)
    if nonces:
        base=build(height,parent['hash'],parent['time']+1,[(0,opreturn(p)),*outputs],tag,solve_nonces,transactions,p)
        p=replace(p,source=source_id(REGTEST_NETWORK,bytes.fromhex(base['header'])),nonces=tuple(nonces))
    payload=p if packet_override is None else packet_override
    outputs=[(0,opreturn(payload)),*outputs]
    if output_transform:outputs=output_transform(outputs)
    return build(height,parent['hash'],parent['time']+1,outputs,tag,solve_nonces,transactions,payload)

def qualified(parent,maximum=None):
    header=bytes.fromhex(parent['header']);p=packet_from_json(parent['packet']);limit=share_target(header)
    found=[]
    if maximum is None:
        for m in p.plan.members:
            for nonce in range(m.first,m.first+m.count):
                if int.from_bytes(dh(header[:76]+struct.pack('<I',nonce)),'little')<=limit:found.append(nonce)
    else:
        # Spread source work over all admitted participants.
        found=[]
        offset=0
        while len(found)<maximum:
            for m in p.plan.members:
                nonce=m.first+offset
                if offset<m.count and int.from_bytes(dh(header[:76]+struct.pack('<I',nonce)),'little')<=limit:
                    found.append(nonce)
                    if len(found)==maximum:break
            offset+=1
            if offset>100000:raise RuntimeError('bounded regtest share construction')
    return tuple(sorted(found))

def record_from_rpc(node,blockhash):
    data=node.call('getblock',blockhash,2)
    header=bytes.fromhex(node.call('getblockheader',blockhash,False))
    cb=data['tx'][0];outputs=[[round(x['value']*100000000),x['scriptPubKey']['hex']] for x in cb['vout']]
    p=read_opreturn(bytes.fromhex(outputs[0][1])) if data['height']>=2 else None
    return {'height':data['height'],'hash':blockhash,'header':header.hex(),'prefix':header[:76].hex(),'block':node.call('getblock',blockhash,0),'coinbase_txid':cb['txid'],'outputs':outputs,'packet':packet_json(p) if p else None,'time':data['time'],'nonce':data['nonce'],'bits':int(data['bits'],16)}

def fixture(program):
    block1=build(1,REGTEST_NETWORK.hex(),START_TIME,[(subsidy(1),b'\x51')],b'CIRCLE010-PREACTIVATION')
    plan=plan16(program)
    for extra in range(100):
        try:block2=next_block(block1,plan,(),b'CIRCLE010-FIELD'+struct.pack('<I',extra));break
        except ValueError:pass
    else:raise RuntimeError('fixture construction')
    base=next_block(block2,plan,(),b'CIRCLE010-CANONICAL-BASE')
    work=[]
    for lane,m in enumerate(plan.members):
        for nonce in range(m.first,m.first+m.count):
            header=bytes.fromhex(base['prefix'])+struct.pack('<I',nonce);digest=dh(header)
            work.append({'lane':lane,'nonce':nonce,'digest':digest.hex(),'work_id':work_id(REGTEST_NETWORK,header).hex(),'qualified':int.from_bytes(digest,'little')<=share_target(header)})
    shares=tuple(x['nonce'] for x in work if x['qualified'])
    count_shares(bytes.fromhex(base['header']),plan,shares)
    closed=next_block(block2,plan,shares,b'CIRCLE010-CANONICAL-BASE')
    settled=next_block(closed,plan,(),b'CIRCLE010-FROZEN-SETTLEMENT')
    weights=frozen_weights(bytes.fromhex(closed['header']),packet_from_json(closed['packet']))
    return {'schema':'minefield.circle010.work-fixture.v2','program_sha256':program.hex(),'blocks':[block1,block2,closed,settled],'base_candidate':base,'work':work,'qualified_nonces':list(shares),'source_id':source_id(REGTEST_NETWORK,bytes.fromhex(base['header'])).hex(),'payouts':[[s.hex(),v] for s,v in allocate(plan,weights,subsidy(4))],'scope':'Exact canonical base-candidate header work, final winning work, and committed control-program identity. Electrical observations retain their original calibrated trace.'}
