"""Independent Python codec and exact settlement for the private MFCL v1 rule.

All byte strings are raw bytes. Network is the displayed genesis identifier
decoded to 32 bytes. Header fields use Bitcoin's ordinary wire encoding.
"""
from __future__ import annotations
from dataclasses import dataclass, field
import hashlib
import struct

MAGIC=b'MFCL'
MAX_PAYLOAD=65535
MAX_MEMBERS=256
MAX_SHARES=4096
SHARE_SHIFT=12
REGTEST_NETWORK=bytes.fromhex('0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206')
REGTEST_LIMIT=(1<<255)-1

def h(data):return hashlib.sha256(data).digest()
def dh(data):return h(h(data))
def source_id(network,header):return h(b'MineField/Source/v2\0'+network+header[:76])
def work_id(network,header):return h(b'MineField/Work/v1\0'+network+header)
def target(bits):
    exponent=bits>>24; value=bits&0x7fffff
    return value>>(8*(3-exponent)) if exponent<=3 else value<<(8*(exponent-3))
def share_target(header):return min(REGTEST_LIMIT,target(struct.unpack_from('<I',header,72)[0])<<SHARE_SHIFT)
def payout_script(label):
    # Public fixture scripts. Each witness program is SHA256 of a distinct
    # always-true witness script. They carry no private spending key.
    witness=bytes([len(label)])+label.encode()+b'\x75\x51'
    return b'\x00\x20'+h(witness)

@dataclass(frozen=True)
class Member:
    first:int
    count:int
    script:bytes

@dataclass(frozen=True)
class Plan:
    program:bytes
    provider:bytes
    members:tuple[Member,...]

@dataclass(frozen=True)
class Packet:
    height:int
    network:bytes
    source:bytes
    plan:Plan
    nonces:tuple[int,...]=()

def encode(packet):
    p=packet.plan
    out=MAGIC+b'\x01'+struct.pack('<I',packet.height)+packet.network+packet.source+p.program
    out+=bytes([len(p.provider)])+p.provider+struct.pack('<H',len(p.members))
    for m in p.members:out+=struct.pack('<IQB',m.first,m.count,len(m.script))+m.script
    out+=struct.pack('<H',len(packet.nonces))+b''.join(struct.pack('<I',n) for n in packet.nonces)
    return out

def decode(raw):
    if len(raw)>MAX_PAYLOAD:raise ValueError('payload limit')
    pos=0
    def take(n):
        nonlocal pos
        if n>len(raw)-pos:raise ValueError('short field')
        data=raw[pos:pos+n];pos+=n;return data
    def number(fmt):return struct.unpack(fmt,take(struct.calcsize(fmt)))[0]
    def script():
        n=number('<B')
        if not 1<=n<=64:raise ValueError('script length')
        b=take(n)
        if b[0]==0x6a:raise ValueError('unspendable script')
        # Count legacy sigops with actual push lengths. This deliberately
        # duplicates the codec logic instead of calling the C++ receiver.
        cursor=0;sigops=0
        while cursor<len(b):
            op=b[cursor];cursor+=1
            if op<=75:cursor+=op
            elif op==76:
                if cursor>=len(b):break
                n=b[cursor];cursor+=1+n
            elif op==77:
                if cursor+2>len(b):break
                n=int.from_bytes(b[cursor:cursor+2],'little');cursor+=2+n
            elif op==78:
                if cursor+4>len(b):break
                n=int.from_bytes(b[cursor:cursor+4],'little');cursor+=4+n
            elif op in (0xac,0xad):sigops+=1
            elif op in (0xae,0xaf):sigops+=20
            if sigops>1:raise ValueError('script sigops')
        return b
    if take(4)!=MAGIC or take(1)!=b'\x01':raise ValueError('version')
    height=number('<I');network=take(32);source=take(32);program=take(32);provider=script()
    n=number('<H')
    if not 1<=n<=MAX_MEMBERS:raise ValueError('member count')
    members=[];scripts=set();end=0
    for i in range(n):
        first=number('<I');count=number('<Q');s=script()
        if not 1<=count<=1<<32 or first+count>1<<32 or (i and first<end):raise ValueError('lease')
        if s in scripts:raise ValueError('owner duplicate')
        scripts.add(s);members.append(Member(first,count,s));end=first+count
    n=number('<H')
    if n>MAX_SHARES:raise ValueError('share count')
    nonces=tuple(number('<I') for _ in range(n))
    if any(a>=b for a,b in zip(nonces,nonces[1:])):raise ValueError('nonce order')
    if pos!=len(raw):raise ValueError('trailing data')
    return Packet(height,network,source,Plan(program,provider,tuple(members)),nonces)

def owner(plan,nonce):
    for index,m in enumerate(plan.members):
        if m.first<=nonce<m.first+m.count:return index
    raise ValueError('nonce outside lease')

def count_shares(parent_header,plan,nonces):
    limit=share_target(parent_header);counts=[0]*len(plan.members)
    for nonce in nonces:
        index=owner(plan,nonce)
        header=parent_header[:76]+struct.pack('<I',nonce)
        if int.from_bytes(dh(header),'little')>limit:raise ValueError('share target')
        counts[index]+=1
    return counts

def work_weight(target_value):return (1<<256)//(target_value+1)

def frozen_weights(header,packet):
    """The accepted block freezes its base proofs plus its actual winning work."""
    weights=[0]*len(packet.plan.members)
    share=work_weight(share_target(header))
    for nonce in packet.nonces:weights[owner(packet.plan,nonce)]+=share
    winner=int.from_bytes(header[76:80],'little')
    weights[owner(packet.plan,winner)]+=work_weight(target(int.from_bytes(header[72:76],'little')))
    return weights

def allocate(plan,counts,budget):
    provider=budget//10;workers=budget-provider;total=sum(counts)
    if total<=0:raise ValueError('empty work')
    values=[workers*c//total for c in counts]
    order=sorted((i for i,c in enumerate(counts) if c),key=lambda i:(-(workers*counts[i]%total),plan.members[i].script))
    remainder=workers-sum(values)
    assert 0<=remainder<len(order)
    for i in order[:remainder]:values[i]+=1
    out={}
    if provider:out[plan.provider]=provider
    for m,v in zip(plan.members,values):
        if v:out[m.script]=out.get(m.script,0)+v
    assert sum(out.values())==budget
    return sorted((script,value) for script,value in out.items())

def push(data):
    n=len(data)
    if n<=75:return bytes([n])+data
    if n<=255:return b'\x4c'+bytes([n])+data
    if n<=65535:return b'\x4d'+struct.pack('<H',n)+data
    return b'\x4e'+struct.pack('<I',n)+data

def opreturn(packet):return b'\x6a'+push(encode(packet))

def read_opreturn(script):
    if not script or script[0]!=0x6a:raise ValueError('opreturn')
    op=script[1];pos=2
    if op<=75:n=op
    elif op in (76,77,78):
        width={76:1,77:2,78:4}[op];n=int.from_bytes(script[pos:pos+width],'little');pos+=width
    else:raise ValueError('push opcode')
    raw=script[pos:pos+n]
    if pos+n!=len(script) or script!=b'\x6a'+push(raw):raise ValueError('canonical push')
    return decode(raw)

def plan16(program, count=17):
    return Plan(program,payout_script('source-provider'),tuple(Member(i*100000,count,payout_script(f'worker{i:02d}')) for i in range(16)))

def packet_json(p):
    return {'height':p.height,'network':p.network.hex(),'source':p.source.hex(),'program':p.plan.program.hex(),'provider_script':p.plan.provider.hex(),'members':[{'first':m.first,'count':m.count,'script':m.script.hex()} for m in p.plan.members],'nonces':list(p.nonces)}

def packet_from_json(p):
    plan=Plan(bytes.fromhex(p['program']),bytes.fromhex(p['provider_script']),tuple(Member(m['first'],m['count'],bytes.fromhex(m['script'])) for m in p['members']))
    return Packet(p['height'],bytes.fromhex(p['network']),bytes.fromhex(p['source']),plan,tuple(p['nonces']))
