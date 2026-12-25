// Copyright (c) 2026 lmtlssss
// Distributed under the MIT software license.
// Private CIRCLE011 reference. Activation is confined to regtest and a custom signet challenge.
#ifndef BITCOIN_MINEFIELD_CONSENSUS_H
#define BITCOIN_MINEFIELD_CONSENSUS_H

#include <arith_uint256.h>
#include <chainparams.h>
#include <chain.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <boost/multiprecision/cpp_int.hpp>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <streams.h>
#include <util/chaintype.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <time.h>
#include <utility>
#include <vector>

namespace minefield {
using Bytes = std::vector<unsigned char>;
using Digest = std::array<unsigned char, 32>;
static constexpr size_t MAX_PAYLOAD = 65535;
static constexpr size_t MAX_MEMBERS = 256;
static constexpr size_t MAX_SHARES = 4096;
static constexpr int REGTEST_ACTIVATION_HEIGHT = 2;
static constexpr unsigned SHARE_SHIFT = 12;
static constexpr std::array<unsigned char, 4> MAGIC{{'M','F','C','L'}};
static constexpr std::array<unsigned char, 4> MF01_MAGIC{{'M','F','0','1'}};
static constexpr std::array<unsigned char, 4> MFN1_MAGIC{{'M','F','N','1'}};
static constexpr int MIXED_HEIGHT = 5;

inline int ActivationHeight(const CChainParams& params)
{
    // This laboratory rule is active on regtest and on one private signer-
    // authenticated signet challenge. It is never active on public signet.
    static const Bytes SIGNET_CHALLENGE{
        0x21,0x02,0xfe,0x8d,0x1e,0xb1,0xbc,0xb3,0x43,0x2b,0x1d,0xb5,
        0x83,0x3f,0xf5,0xf2,0x22,0x6d,0x9c,0xb5,0xe6,0x5c,0xee,0x43,
        0x05,0x58,0xc1,0x8e,0xd3,0xa3,0xc8,0x6c,0xe1,0xaf,0xac};
    if (params.GetChainType() == ChainType::REGTEST) return REGTEST_ACTIVATION_HEIGHT;
    if (params.GetChainType() == ChainType::SIGNET &&
        params.GetConsensus().signet_challenge == SIGNET_CHALLENGE) return 2;
    return std::numeric_limits<int>::max();
}
inline bool Active(const CChainParams& params, int height) { return height >= ActivationHeight(params); }

struct Member { uint32_t first{0}; uint64_t count{0}; CScript script; };
struct Plan { Digest program{}; CScript provider; std::vector<Member> members; };
struct Packet { uint32_t height{0}; Digest network{}; Digest source{}; Plan plan; std::vector<uint32_t> nonces; };
struct NodeReceipt { Digest id{}; CScript script; uint64_t pj{0}; Digest transcript{}; };
struct NodeCarrier { uint8_t version{1}; Digest vault_lock{}; std::vector<NodeReceipt> receipts; };
struct Stats { size_t payload_bytes{0}; size_t shares{0}; size_t members{0}; size_t sha_compressions{0}; };
using Payouts = std::map<CScript, CAmount>;
using Wide = boost::multiprecision::uint512_t;

inline uint64_t ThreadCpuNs()
{
#ifdef CLOCK_THREAD_CPUTIME_ID
    timespec ts{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0) return uint64_t(ts.tv_sec) * 1000000000ULL + uint64_t(ts.tv_nsec);
#endif
    return 0;
}
inline Digest Network(const CChainParams& params)
{
    Digest out{};
    std::reverse_copy(params.GetConsensus().hashGenesisBlock.begin(), params.GetConsensus().hashGenesisBlock.end(), out.begin());
    return out;
}
inline std::array<unsigned char, 76> Prefix(const CBlockHeader& header)
{
    std::array<unsigned char, 76> out{};
    WriteLE32(out.data(), uint32_t(header.nVersion));
    std::memcpy(out.data()+4, header.hashPrevBlock.begin(), 32);
    std::memcpy(out.data()+36, header.hashMerkleRoot.begin(), 32);
    WriteLE32(out.data()+68, header.nTime);
    WriteLE32(out.data()+72, header.nBits);
    return out;
}
inline Digest Source(const Digest& network, const CBlockHeader& header)
{
    static constexpr unsigned char domain[] = "MineField/Source/v2";
    auto prefix = Prefix(header);
    Digest out{};
    CSHA256().Write(domain, sizeof(domain)).Write(network.data(), network.size()).Write(prefix.data(), prefix.size()).Finalize(out.data());
    return out;
}
inline Digest WorkId(const Digest& network, const CBlockHeader& header, uint32_t nonce)
{
    static constexpr unsigned char domain[] = "MineField/Work/v1";
    auto prefix = Prefix(header);
    unsigned char le[4]; WriteLE32(le, nonce);
    Digest out{};
    CSHA256().Write(domain, sizeof(domain)).Write(network.data(), network.size()).Write(prefix.data(), prefix.size()).Write(le, sizeof(le)).Finalize(out.data());
    return out;
}

class Reader {
    const Bytes& b;
public:
    size_t pos{0};
    explicit Reader(const Bytes& bytes) : b(bytes) {}
    bool take(size_t n, unsigned char* out) { if (n > b.size()-pos) return false; std::memcpy(out, b.data()+pos, n); pos += n; return true; }
    bool u8(uint8_t& n) { return take(1, &n); }
    bool u16(uint16_t& n) { unsigned char a[2]; if (!take(2,a)) return false; n=ReadLE16(a); return true; }
    bool u32(uint32_t& n) { unsigned char a[4]; if (!take(4,a)) return false; n=ReadLE32(a); return true; }
    bool u64(uint64_t& n) { unsigned char a[8]; if (!take(8,a)) return false; n=ReadLE64(a); return true; }
    bool script(CScript& out) {
        uint8_t n; if (!u8(n) || n == 0 || n > 64 || n > b.size()-pos) return false;
        out = CScript(b.begin()+pos, b.begin()+pos+n); pos += n;
        return !out.IsUnspendable() && out.GetSigOpCount(false) <= 1;
    }
};
inline bool Parse(const Bytes& bytes, Packet& out, std::string& reason)
{
    if (bytes.size() > MAX_PAYLOAD) { reason="bad-mf-size"; return false; }
    Reader r(bytes); std::array<unsigned char,4> magic{}; uint8_t version;
    if (!r.take(4,magic.data()) || magic != MAGIC || !r.u8(version) || version != 1) { reason="bad-mf-version"; return false; }
    if (!r.u32(out.height) || !r.take(32,out.network.data()) || !r.take(32,out.source.data()) || !r.take(32,out.plan.program.data()) || !r.script(out.plan.provider)) { reason="bad-mf-format"; return false; }
    uint16_t n;
    if (!r.u16(n) || n == 0 || n > MAX_MEMBERS) { reason="bad-mf-members"; return false; }
    out.plan.members.clear(); out.plan.members.reserve(n);
    std::set<CScript> scripts;
    uint64_t previous_end=0;
    for (uint16_t i=0; i<n; ++i) {
        Member m;
        if (!r.u32(m.first) || !r.u64(m.count) || !r.script(m.script)) { reason="bad-mf-format"; return false; }
        if (m.count == 0 || m.count > (1ULL<<32) || uint64_t(m.first)+m.count > (1ULL<<32) || (i && uint64_t(m.first)<previous_end)) { reason="bad-mf-leases"; return false; }
        if (!scripts.insert(m.script).second) { reason="bad-mf-owner-duplicate"; return false; }
        previous_end=uint64_t(m.first)+m.count;
        out.plan.members.push_back(std::move(m));
    }
    if (!r.u16(n) || n > MAX_SHARES) { reason="bad-mf-share-count"; return false; }
    out.nonces.clear(); out.nonces.reserve(n);
    for (uint16_t i=0;i<n;++i) {
        uint32_t nonce;
        if (!r.u32(nonce)) { reason="bad-mf-format"; return false; }
        if (i && nonce <= out.nonces.back()) { reason="bad-mf-share-order"; return false; }
        out.nonces.push_back(nonce);
    }
    if (r.pos != bytes.size()) { reason="bad-mf-trailing"; return false; }
    return true;
}
inline void Put16(Bytes& out, uint16_t n) { unsigned char b[2]; WriteLE16(b,n); out.insert(out.end(),b,b+2); }
inline void Put32(Bytes& out, uint32_t n) { unsigned char b[4]; WriteLE32(b,n); out.insert(out.end(),b,b+4); }
inline void Put64(Bytes& out, uint64_t n) { unsigned char b[8]; WriteLE64(b,n); out.insert(out.end(),b,b+8); }
inline void PutScript(Bytes& out, const CScript& s) { out.push_back(s.size()); out.insert(out.end(),s.begin(),s.end()); }
inline Digest DoubleSHA(const Bytes& data)
{
    Digest first{}, second{};
    CSHA256().Write(data.data(), data.size()).Finalize(first.data());
    CSHA256().Write(first.data(), first.size()).Finalize(second.data());
    return second;
}
inline CScript MF01Script(const Digest& root)
{
    Bytes data(MF01_MAGIC.begin(), MF01_MAGIC.end());
    data.insert(data.end(), root.begin(), root.end());
    return CScript() << OP_RETURN << data;
}
inline bool ParseMF01(const CTxOut& out, Digest& root, std::string& reason)
{
    const CScript& script = out.scriptPubKey;
    if (out.nValue != 0 || script.size() != 38 || script[0] != OP_RETURN ||
        script[1] != 36 || !std::equal(MF01_MAGIC.begin(), MF01_MAGIC.end(), script.begin()+2)) {
        reason="bad-mf01-format"; return false;
    }
    std::copy(script.begin()+6, script.end(), root.begin());
    return true;
}
inline Bytes SerializeNodeCarrier(const NodeCarrier& carrier, bool clear_ids=false)
{
    Bytes out(MFN1_MAGIC.begin(),MFN1_MAGIC.end()); out.push_back(carrier.version);
    out.insert(out.end(),carrier.vault_lock.begin(),carrier.vault_lock.end());
    Put16(out,carrier.receipts.size());
    for (const auto& receipt:carrier.receipts) {
        const Digest id=clear_ids ? Digest{} : receipt.id;
        out.insert(out.end(),id.begin(),id.end());
        PutScript(out,receipt.script); Put64(out,receipt.pj);
        out.insert(out.end(),receipt.transcript.begin(),receipt.transcript.end());
    }
    return out;
}
inline CScript NodeCarrierScript(const NodeCarrier& carrier, bool clear_ids=false)
{
    return CScript()<<OP_RETURN<<SerializeNodeCarrier(carrier,clear_ids);
}
inline bool ParseNodeCarrier(const CTxOut& output,NodeCarrier& carrier,std::string& reason)
{
    if (output.nValue!=0) { reason="bad-mf01-node-format"; return false; }
    const auto& script=output.scriptPubKey;
    auto cursor=script.begin(); opcodetype op; Bytes bytes;
    if (!script.GetOp(cursor,op) || op!=OP_RETURN || !script.GetOp(cursor,op,bytes) ||
        cursor!=script.end() || bytes.size()>MAX_PAYLOAD || script!=(CScript()<<OP_RETURN<<bytes)) {
        reason="bad-mf01-node-format"; return false;
    }
    Reader r(bytes); std::array<unsigned char,4> magic{}; uint8_t version; uint16_t count;
    if (!r.take(4,magic.data()) || magic!=MFN1_MAGIC || !r.u8(version) ||
        (version!=1 && version!=2) ||
        !r.take(32,carrier.vault_lock.data()) || !r.u16(count) || count>MAX_MEMBERS) {
        reason="bad-mf01-node-format"; return false;
    }
    carrier.version=version;
    carrier.receipts.clear(); carrier.receipts.reserve(count);
    std::set<Digest> ids;
    for (uint16_t i=0;i<count;++i) {
        NodeReceipt receipt;
        if (!r.take(32,receipt.id.data()) || !r.script(receipt.script) || !r.u64(receipt.pj) ||
            !r.take(32,receipt.transcript.data()) || receipt.pj==0) {
            reason="bad-mf01-node-format"; return false;
        }
        if ((i && !(carrier.receipts.back().script<receipt.script)) || !ids.insert(receipt.id).second) {
            reason="bad-mf01-node-duplicate"; return false;
        }
        carrier.receipts.push_back(std::move(receipt));
    }
    if (r.pos!=bytes.size()) { reason="bad-mf01-node-format"; return false; }
    return true;
}
inline Digest NodeId(const Digest& network,const Digest& source,const NodeReceipt& receipt)
{
    static constexpr unsigned char domain[]="MineField/Node/v1";
    Bytes bytes(domain,domain+sizeof(domain));
    bytes.insert(bytes.end(),network.begin(),network.end());
    bytes.insert(bytes.end(),source.begin(),source.end());
    PutScript(bytes,receipt.script); Put64(bytes,receipt.pj);
    bytes.insert(bytes.end(),receipt.transcript.begin(),receipt.transcript.end());
    Digest out{}; CSHA256().Write(bytes.data(),bytes.size()).Finalize(out.data()); return out;
}
inline int Owner(const Plan& plan, uint32_t nonce);
inline Digest MF01Root(const Digest& network, const CBlockHeader& base, const Packet& packet,
                      const NodeCarrier* carrier=nullptr)
{
    // Version-one laboratory bridge: share leaves only. Node receipt leaves
    // and carry are future MF01 rules, not silently inferred from this packet.
    std::vector<std::pair<Digest,Digest>> sorted;
    sorted.reserve(packet.nonces.size());
    arith_uint256 net_target; net_target.SetCompact(base.nBits);
    for (uint32_t nonce : packet.nonces) {
        const int owner=Owner(packet.plan, nonce);
        CBlockHeader header=base; header.nNonce=nonce;
        const uint256 digest=header.GetHash();
        arith_uint256 achieved=UintToArith256(digest);
        const arith_uint256 effective=achieved>net_target ? achieved : net_target;
        const uint256 effective_bytes=ArithToUint256(effective);
        Wide denominator=0;
        for (int i=31;i>=0;--i) { denominator <<= 8; denominator += effective_bytes.begin()[i]; }
        Wide weight=(Wide(1)<<256)/(denominator+1);
        const Digest id=WorkId(network, base, nonce);
        Bytes leaf{1};
        leaf.insert(leaf.end(),id.begin(),id.end());
        PutScript(leaf,packet.plan.members[size_t(owner)].script);
        leaf.insert(leaf.end(),digest.begin(),digest.end());
        for (int i=0;i<32;++i) {
            leaf.push_back((weight & 0xff).convert_to<unsigned char>());
            weight >>= 8;
        }
        Bytes framed{0}; framed.insert(framed.end(),leaf.begin(),leaf.end());
        sorted.emplace_back(id,DoubleSHA(framed));
    }
    std::sort(sorted.begin(),sorted.end(),[](const auto& a,const auto& b){return a.first<b.first;});
    std::vector<Digest> level;
    level.reserve(sorted.size()+(carrier ? carrier->receipts.size() : 0));
    for (const auto& [id, hash]:sorted) level.push_back(hash);
    std::vector<std::pair<Digest,Digest>> node_leaves;
    if (carrier) for (const auto& receipt:carrier->receipts) {
        Bytes leaf{2}; leaf.insert(leaf.end(),receipt.id.begin(),receipt.id.end());
        PutScript(leaf,receipt.script); Put64(leaf,receipt.pj);
        leaf.insert(leaf.end(),receipt.transcript.begin(),receipt.transcript.end());
        Bytes framed{0}; framed.insert(framed.end(),leaf.begin(),leaf.end());
        node_leaves.emplace_back(receipt.id,DoubleSHA(framed));
    }
    std::sort(node_leaves.begin(),node_leaves.end(),[](const auto& a,const auto& b){return a.first<b.first;});
    for (const auto& [id,hash]:node_leaves) level.push_back(hash);
    if (level.empty()) return Digest{};
    while (level.size()>1) {
        if (level.size() & 1) level.push_back(level.back());
        std::vector<Digest> next;
        next.reserve(level.size()/2);
        for(size_t i=0;i<level.size();i+=2) {
            Bytes framed{1}; framed.insert(framed.end(),level[i].begin(),level[i].end());
            framed.insert(framed.end(),level[i+1].begin(),level[i+1].end());
            next.push_back(DoubleSHA(framed));
        }
        level=std::move(next);
    }
    return level.front();
}
inline Bytes Serialize(const Packet& p)
{
    Bytes out(MAGIC.begin(),MAGIC.end()); out.push_back(1); Put32(out,p.height);
    out.insert(out.end(),p.network.begin(),p.network.end()); out.insert(out.end(),p.source.begin(),p.source.end()); out.insert(out.end(),p.plan.program.begin(),p.plan.program.end());
    PutScript(out,p.plan.provider); Put16(out,p.plan.members.size());
    for (const auto& m:p.plan.members) { Put32(out,m.first); Put64(out,m.count); PutScript(out,m.script); }
    Put16(out,p.nonces.size()); for (uint32_t n:p.nonces) Put32(out,n);
    return out;
}
inline bool FromCoinbase(const CTransaction& coinbase, Packet& p, Stats& stats, std::string& reason)
{
    if (coinbase.vout.empty() || coinbase.vout[0].nValue != 0) { reason="bad-mf-missing"; return false; }
    const auto& script=coinbase.vout[0].scriptPubKey;
    if (script.size() > MAX_PAYLOAD+4) { reason="bad-mf-size"; return false; }
    auto pc=script.begin(); opcodetype op; Bytes bytes;
    if (!script.GetOp(pc,op) || op != OP_RETURN || !script.GetOp(pc,op,bytes) || pc != script.end()) { reason="bad-mf-missing"; return false; }
    if (script != (CScript() << OP_RETURN << bytes)) { reason="bad-mf-push"; return false; }
    stats.payload_bytes=bytes.size();
    if (!Parse(bytes,p,reason)) return false;
    stats.shares=p.nonces.size(); stats.members=p.plan.members.size();
    return true;
}
inline int Owner(const Plan& plan, uint32_t nonce)
{
    auto it=std::upper_bound(plan.members.begin(),plan.members.end(),nonce,[](uint32_t n,const Member& m){return n<m.first;});
    if (it == plan.members.begin()) return -1;
    --it;
    return uint64_t(nonce) < uint64_t(it->first)+it->count ? int(it-plan.members.begin()) : -1;
}
inline arith_uint256 ShareTarget(const CBlockHeader& parent, const Consensus::Params& consensus)
{
    arith_uint256 target; target.SetCompact(parent.nBits);
    const arith_uint256 limit=UintToArith256(consensus.powLimit);
    if (target > (limit >> SHARE_SHIFT)) return limit;
    target <<= SHARE_SHIFT;
    return target;
}
inline bool CountShares(const CBlockHeader& parent, const Plan& plan, const std::vector<uint32_t>& nonces,
                        const Consensus::Params& consensus, bool direct, std::vector<uint32_t>& counts,
                        Stats& stats, std::string& reason)
{
    counts.assign(plan.members.size(),0);
    auto prefix=Prefix(parent); CSHA256 retained;
    if (!direct && !nonces.empty()) retained.Write(prefix.data(),64);
    unsigned char tail[16]; std::memcpy(tail,prefix.data()+64,12);
    const auto target=ShareTarget(parent,consensus);
    stats.sha_compressions=direct || nonces.empty() ? 0 : 1;
    for (uint32_t nonce:nonces) {
        int owner=Owner(plan,nonce);
        if (owner<0) { reason="bad-mf-work-lease"; return false; }
        uint256 digest;
        if (direct) {
            CBlockHeader header=parent; header.nNonce=nonce; digest=header.GetHash(); stats.sha_compressions+=3;
        } else {
            WriteLE32(tail+12,nonce); unsigned char first[32];
            CSHA256(retained).Write(tail,sizeof(tail)).Finalize(first);
            CSHA256().Write(first,sizeof(first)).Finalize(digest.begin()); stats.sha_compressions+=2;
        }
        if (UintToArith256(digest)>target) { reason="bad-mf-share-pow"; return false; }
        ++counts[size_t(owner)];
    }
    return true;
}
inline Wide WorkForTarget(const arith_uint256& target)
{
    const auto bytes=ArithToUint256(target);
    Wide value=0;
    for(int i=31;i>=0;--i) { value <<= 8; value += bytes.begin()[i]; }
    return (Wide(1)<<256)/(value+1);
}
inline bool FrozenWeights(const CBlockHeader& header,const Packet& packet,const Consensus::Params& consensus,
                          std::vector<Wide>& weights,std::string& reason)
{
    weights.assign(packet.plan.members.size(),0);
    const Wide share_work=WorkForTarget(ShareTarget(header,consensus));
    for(uint32_t nonce:packet.nonces) {
        int owner=Owner(packet.plan,nonce);
        if(owner<0) { reason="bad-mf-parent-lease"; return false; }
        weights[size_t(owner)]+=share_work;
    }
    int winner=Owner(packet.plan,header.nNonce);
    if(winner<0) { reason="bad-mf-parent-winner"; return false; }
    arith_uint256 block_target; block_target.SetCompact(header.nBits);
    weights[size_t(winner)]+=WorkForTarget(block_target);
    return true;
}
inline Payouts Allocate(const Plan& plan,const std::vector<Wide>& weights,CAmount budget)
{
    Payouts out;
    const CAmount provider=budget/10, workers=budget-provider;
    Wide total=0; for(const auto& weight:weights) total+=weight;
    if(total==0) return out;
    struct Fraction { Wide remainder; size_t member; };
    std::vector<Fraction> order; std::vector<CAmount> values(weights.size(),0);
    CAmount assigned=0;
    for(size_t i=0;i<weights.size();++i) {
        const Wide product=Wide(uint64_t(workers))*weights[i];
        values[i]=(product/total).convert_to<uint64_t>(); assigned+=values[i];
        if(weights[i]!=0) order.push_back({product%total,i});
    }
    std::sort(order.begin(),order.end(),[&](const Fraction& a,const Fraction& b){return a.remainder!=b.remainder ? a.remainder>b.remainder : plan.members[a.member].script<plan.members[b.member].script;});
    for(CAmount i=0;i<workers-assigned;++i) ++values[order[size_t(i)].member];
    if(provider) out[plan.provider]+=provider;
    for(size_t i=0;i<values.size();++i) if(values[i]) out[plan.members[i].script]+=values[i];
    return out;
}
inline CBlock BaseCandidate(const CBlock& block,const Packet& packet,bool signet,size_t mf01_index,
                            size_t node_index=std::numeric_limits<size_t>::max(),
                            const NodeCarrier* carrier=nullptr)
{
    CBlock base=block;
    Packet empty=packet; empty.source={}; empty.nonces.clear();
    CMutableTransaction cb(*block.vtx[0]); cb.vout[0].scriptPubKey=CScript()<<OP_RETURN<<Serialize(empty);
    // Both variable commitments are normalized before deriving the share source.
    // The final MF01 root is filled only after source-bound shares are known.
    cb.vout[mf01_index].scriptPubKey=MF01Script(Digest{});
    if (carrier) cb.vout[node_index].scriptPubKey=NodeCarrierScript(*carrier,true);
    // The BIP325 signature authenticates the final block. Remove its single
    // appended push when deriving the independent work-source commitment.
    // This breaks the otherwise circular source -> signature -> source link.
    if (signet) cb.vout.back().scriptPubKey.resize(38);
    base.vtx[0]=MakeTransactionRef(std::move(cb));
    base.hashMerkleRoot=BlockMerkleRoot(base);
    return base;
}
inline bool IsP2MR(const CScript& script)
{
    return script.size()==34 && script[0]==OP_2 && script[1]==32;
}
inline Wide AchievedWork(const uint256& digest,const arith_uint256& net_target)
{
    const arith_uint256 achieved=UintToArith256(digest);
    const arith_uint256 effective=achieved>net_target ? achieved : net_target;
    return WorkForTarget(effective);
}
inline std::map<CScript,Wide> StateWeights(const CBlock& parent,const Packet& packet,
                                           const NodeCarrier& carrier,bool signet)
{
    const CBlock base=BaseCandidate(parent,packet,signet,parent.vtx[0]->vout.size()-2,
                                     parent.vtx[0]->vout.size()-3,&carrier);
    arith_uint256 net_target; net_target.SetCompact(base.nBits);
    std::map<CScript,Wide> weights;
    for (uint32_t nonce:packet.nonces) {
        const int owner=Owner(packet.plan,nonce);
        CBlockHeader trial=base; trial.nNonce=nonce;
        weights[packet.plan.members[size_t(owner)].script]+=AchievedWork(trial.GetHash(),net_target);
    }
    const int winner=Owner(packet.plan,parent.nNonce);
    weights[packet.plan.members[size_t(winner)].script]+=AchievedWork(parent.GetHash(),net_target);
    return weights;
}
inline void AllocateSubunits(const std::map<CScript,Wide>& weights,const Wide& budget,
                             std::map<CScript,Wide>& totals)
{
    Wide sum=0; for (const auto& [script,weight]:weights) sum+=weight;
    if (sum==0 || budget==0) return;
    struct Fraction { Wide remainder; CScript script; };
    std::vector<Fraction> order; Wide used=0;
    for (const auto& [script,weight]:weights) {
        const Wide product=budget*weight;
        const Wide quotient=product/sum;
        totals[script]+=quotient; used+=quotient;
        order.push_back({product%sum,script});
    }
    std::sort(order.begin(),order.end(),[](const Fraction& a,const Fraction& b){
        return a.remainder!=b.remainder ? a.remainder>b.remainder : a.script<b.script;
    });
    const Wide leftover=budget-used;
    for (size_t i=0;i<leftover.convert_to<size_t>();++i) ++totals[order[i].script];
}
inline Digest CarryRoot(const std::map<CScript,Wide>& carry)
{
    std::vector<Digest> level;
    for (const auto& [script,subunits]:carry) {
        Bytes leaf{3}; PutScript(leaf,script); Wide v=subunits;
        for (unsigned i=0;i<16;++i) { leaf.push_back((v&0xff).convert_to<unsigned char>()); v>>=8; }
        if (v!=0) return Digest{};
        Bytes framed{0}; framed.insert(framed.end(),leaf.begin(),leaf.end());
        level.push_back(DoubleSHA(framed));
    }
    if (level.empty()) return Digest{};
    while (level.size()>1) {
        if (level.size()&1) level.push_back(level.back());
        std::vector<Digest> next;
        for (size_t i=0;i<level.size();i+=2) {
            Bytes framed{1}; framed.insert(framed.end(),level[i].begin(),level[i].end());
            framed.insert(framed.end(),level[i+1].begin(),level[i+1].end());
            next.push_back(DoubleSHA(framed));
        }
        level=std::move(next);
    }
    return level.front();
}
inline Digest TapLeafRoot(const CScript& script)
{
    static constexpr unsigned char tag[]="TapLeaf";
    Digest tag_hash{},out{};
    CSHA256().Write(tag,sizeof(tag)-1).Finalize(tag_hash.data());
    // The laboratory script is below 253 bytes, so its CompactSize is one byte.
    unsigned char leaf_version=0xc0, length=script.size();
    CSHA256().Write(tag_hash.data(),32).Write(tag_hash.data(),32)
        .Write(&leaf_version,1).Write(&length,1).Write(script.data(),script.size()).Finalize(out.data());
    return out;
}
inline CScript VaultScript(const Digest& carry_root,const Digest& lock_hash)
{
    const CScript leaf=CScript()<<OP_SHA256<<Bytes(lock_hash.begin(),lock_hash.end())
        <<OP_EQUALVERIFY<<Bytes(carry_root.begin(),carry_root.end())<<OP_DROP<<OP_TRUE;
    const Digest root=TapLeafRoot(leaf);
    return CScript()<<OP_2<<Bytes(root.begin(),root.end());
}
inline CScript VaultWitnessScript(const Digest& carry_root,const Digest& lock_hash)
{
    return CScript()<<OP_SHA256<<Bytes(lock_hash.begin(),lock_hash.end())
        <<OP_EQUALVERIFY<<OP_DROP<<OP_DROP<<OP_DROP
        <<Bytes(carry_root.begin(),carry_root.end())<<OP_DROP<<OP_TRUE;
}
inline CScript VaultWSHScript(const Digest& carry_root,const Digest& lock_hash)
{
    const CScript witness=VaultWitnessScript(carry_root,lock_hash);
    Digest hash{}; CSHA256().Write(witness.data(),witness.size()).Finalize(hash.data());
    return CScript()<<OP_0<<Bytes(hash.begin(),hash.end());
}
struct Q64Settlement {
    Payouts direct; CAmount vault{0}; Digest carry_root{}; CScript vault_script;
    Wide node_pool{0}; Wide state_pool{0}; Wide carry_subunits{0};
};
inline Q64Settlement AllocateQ64(const CBlock& parent,const Packet& packet,
                                  const NodeCarrier& carrier,CAmount budget,bool signet)
{
    const Wide q=Wide(1)<<64;
    const Wide all=Wide(uint64_t(budget))*q;
    Q64Settlement out;
    out.node_pool=carrier.receipts.empty() ? Wide(0) : all/20;
    out.state_pool=all-out.node_pool;
    std::map<CScript,Wide> totals,node_weights;
    for (const auto& receipt:carrier.receipts) node_weights[receipt.script]+=receipt.pj;
    AllocateSubunits(node_weights,out.node_pool,totals);
    AllocateSubunits(StateWeights(parent,packet,carrier,signet),out.state_pool,totals);
    struct Eligible { CAmount whole; CScript script; };
    std::vector<Eligible> eligible;
    for (const auto& [script,amount]:totals) {
        const CAmount whole=(amount/q).convert_to<CAmount>();
        if (whole>=2000) eligible.push_back({whole,script});
    }
    std::sort(eligible.begin(),eligible.end(),[](const Eligible& a,const Eligible& b){
        return a.whole!=b.whole ? a.whole>b.whole : a.script<b.script;
    });
    if (eligible.size()>2048) eligible.resize(2048);
    std::set<CScript> selected;
    CAmount direct_sum=0;
    for (const auto& entry:eligible) {
        selected.insert(entry.script); out.direct[entry.script]=entry.whole; direct_sum+=entry.whole;
    }
    std::map<CScript,Wide> carry;
    for (const auto& [script,amount]:totals) {
        const Wide rem=amount-(selected.count(script) ? Wide(uint64_t(out.direct[script]))*q : Wide(0));
        if (rem!=0) { carry[script]=rem; out.carry_subunits+=rem; }
    }
    out.vault=budget-direct_sum;
    out.carry_root=CarryRoot(carry);
    if (out.vault>0) out.vault_script=carrier.version==2 ?
        VaultWSHScript(out.carry_root,carrier.vault_lock) : VaultScript(out.carry_root,carrier.vault_lock);
    return out;
}
inline bool IsLabVaultWSH(const CTxOut& coin)
{
    return coin.nValue>0 && coin.scriptPubKey.size()==34 &&
        coin.scriptPubKey[0]==OP_0 && coin.scriptPubKey[1]==32;
}
inline bool ParseVaultLedger(const Bytes& bytes,std::map<CScript,Wide>& claims)
{
    Reader reader(bytes); std::array<unsigned char,4> magic{}; uint8_t version; uint16_t count;
    static constexpr std::array<unsigned char,4> expected{{'M','F','V','C'}};
    if (!reader.take(4,magic.data()) || magic!=expected || !reader.u8(version) || version!=1 ||
        !reader.u16(count) || count==0 || count>MAX_MEMBERS) return false;
    claims.clear();
    for (uint16_t i=0;i<count;++i) {
        CScript script; unsigned char le[16];
        if (!reader.script(script) || !IsP2MR(script) || !reader.take(16,le)) return false;
        Wide value=0;
        for (int j=15;j>=0;--j) { value<<=8; value+=le[j]; }
        if (value==0 || (i && !(claims.rbegin()->first<script))) return false;
        claims[script]=value;
    }
    return reader.pos==bytes.size();
}
inline bool CheckVaultRedemption(const CTransaction& tx,const CCoinsViewCache& view,
                                 const CBlockIndex& pindex,CAmount fee,std::string& reason)
{
    bool has_vault=false;
    for (const auto& input:tx.vin) {
        const Coin& coin=view.AccessCoin(input.prevout);
        if (coin.IsCoinBase() && coin.nHeight>=MIXED_HEIGHT+1 && IsLabVaultWSH(coin.out)) has_vault=true;
    }
    if (!has_vault) return true;
    if (tx.vin.size()!=2 || fee!=0 || tx.vout.empty()) { reason="bad-mf01-vault-shape"; return false; }
    std::map<CScript,Wide> combined;
    CAmount input_sats=0;
    for (const auto& input:tx.vin) {
        const Coin& coin=view.AccessCoin(input.prevout);
        if (!coin.IsCoinBase() || coin.nHeight<MIXED_HEIGHT+1 || !IsLabVaultWSH(coin.out) ||
            pindex.nHeight-coin.nHeight<100) { reason="bad-mf01-vault-origin"; return false; }
        const CBlockIndex* origin=pindex.pprev->GetAncestor(coin.nHeight);
        if (!origin || origin->nTx!=1) { reason="bad-mf01-vault-origin"; return false; }
        const auto& stack=input.scriptWitness.stack;
        if (stack.size()!=5 || stack[0].empty() || stack[0].size()>520 ||
            stack[1].empty() || stack[1].size()>520 || stack[2].size()>520 ||
            stack[3].size()!=32 || stack[4].size()!=73) {
            reason="bad-mf01-vault-witness"; return false;
        }
        Bytes raw(stack[0]); raw.insert(raw.end(),stack[1].begin(),stack[1].end());
        if (raw.size()>1040) { reason="bad-mf01-vault-origin"; return false; }
        CMutableTransaction mutable_coinbase;
        try {
            SpanReader reader{Span<const unsigned char>{raw}};
            mutable_coinbase=CMutableTransaction(deserialize,TX_NO_WITNESS,reader);
            if (!reader.empty()) { reason="bad-mf01-vault-origin"; return false; }
        } catch (const std::exception&) { reason="bad-mf01-vault-origin"; return false; }
        const CTransaction coinbase(mutable_coinbase);
        if (!coinbase.IsCoinBase() || coinbase.GetHash()!=input.prevout.hash ||
            coinbase.GetHash()!=origin->hashMerkleRoot || coinbase.vout.size()<5 ||
            input.prevout.n!=coinbase.vout.size()-4 ||
            coinbase.vout[input.prevout.n]!=coin.out) {
            reason="bad-mf01-vault-origin"; return false;
        }
        NodeCarrier origin_carrier; Digest committed{}; std::string unused;
        if (!ParseNodeCarrier(coinbase.vout[coinbase.vout.size()-3],origin_carrier,unused) ||
            !ParseMF01(coinbase.vout[coinbase.vout.size()-2],committed,unused)) {
            reason="bad-mf01-vault-origin"; return false;
        }
        std::map<CScript,Wide> claims;
        if (!ParseVaultLedger(stack[2],claims)) { reason="bad-mf01-vault-ledger"; return false; }
        const Digest carry_root=CarryRoot(claims);
        const CScript witness(stack[4].begin(),stack[4].end());
        Digest lock_hash{}; std::copy(witness.begin()+2,witness.begin()+34,lock_hash.begin());
        if (witness!=VaultWitnessScript(carry_root,lock_hash) ||
            VaultWSHScript(carry_root,lock_hash)!=coin.out.scriptPubKey) {
            reason="bad-mf01-vault-root"; return false;
        }
        Digest actual_lock{};
        CSHA256().Write(stack[3].data(),stack[3].size()).Finalize(actual_lock.data());
        if (actual_lock!=lock_hash) { reason="bad-mf01-vault-lock"; return false; }
        Wide opened=0;
        for (const auto& [script,value]:claims) { opened+=value; combined[script]+=value; }
        if (opened!=Wide(uint64_t(coin.out.nValue))*(Wide(1)<<64)) {
            reason="bad-mf01-vault-backing"; return false;
        }
        input_sats+=coin.out.nValue;
    }
    const Wide q=Wide(1)<<64;
    Payouts payout; CAmount paid=0;
    for (const auto& [script,amount]:combined) {
        if (amount%q!=0 || amount/q<2000) { reason="bad-mf01-vault-residual"; return false; }
        payout[script]=(amount/q).convert_to<CAmount>(); paid+=payout[script];
    }
    if (paid!=input_sats || tx.vout.size()!=payout.size()) {
        reason="bad-mf01-vault-payout"; return false;
    }
    size_t index=0;
    for (const auto& [script,amount]:payout) {
        if (tx.vout[index].scriptPubKey!=script || tx.vout[index].nValue!=amount) {
            reason="bad-mf01-vault-payout"; return false;
        }
        ++index;
    }
    return true;
}
inline bool IsWitnessCommitment(const CTxOut& out,bool signet)
{
    static const unsigned char tag[6]={0x6a,0x24,0xaa,0x21,0xa9,0xed};
    if (out.nValue!=0 || out.scriptPubKey.size()<38 ||
        !std::equal(tag,tag+6,out.scriptPubKey.begin())) return false;
    // Core validates an unsigned template before the signer adds its solution.
    if (out.scriptPubKey.size()==38) return true;
    if (!signet) return false;
    CScript::const_iterator cursor=out.scriptPubKey.begin()+38;
    opcodetype opcode; Bytes solution;
    if (!out.scriptPubKey.GetOp(cursor,opcode,solution) || cursor!=out.scriptPubKey.end() || solution.size()<5) return false;
    static const unsigned char marker[4]={0xec,0xc7,0xda,0xa2};
    return std::equal(marker,marker+4,solution.begin());
}
inline bool MatchPayouts(const CTransaction& coinbase,const Payouts& expected,bool signet,bool mixed,
                         const Q64Settlement* settlement,NodeCarrier* carrier,
                         Digest& mf01_root,std::string& reason)
{
    size_t want=2+expected.size()+(mixed ? 1 : 0)+(settlement && settlement->vault ? 1 : 0);
    bool has_witness=coinbase.vout.size()==want+1 && IsWitnessCommitment(coinbase.vout.back(),signet);
    if(coinbase.vout.size()!=want && !has_witness) { reason="bad-mf-payout-count"; return false; }
    size_t index=1;
    for(const auto& [script,amount]:expected) {
        if(coinbase.vout[index].scriptPubKey!=script) { reason="bad-mf-payout-script"; return false; }
        if(coinbase.vout[index].nValue!=amount) { reason="bad-mf-payout-amount"; return false; }
        ++index;
    }
    if (settlement && settlement->vault) {
        if (coinbase.vout[index].nValue!=settlement->vault ||
            coinbase.vout[index].scriptPubKey!=settlement->vault_script) {
            reason="bad-mf01-carry"; return false;
        }
        ++index;
    }
    if (mixed && !ParseNodeCarrier(coinbase.vout[index++],*carrier,reason)) return false;
    return ParseMF01(coinbase.vout[index],mf01_root,reason);
}
inline bool Verify(const CBlock& block,const CBlock* parent,int height,const CChainParams& params,
                   CAmount budget,bool direct,Stats& stats,std::string& reason)
{
    Packet current;
    if(!FromCoinbase(*block.vtx[0],current,stats,reason)) return false;
    if(current.height!=uint32_t(height)) { reason="bad-mf-height"; return false; }
    const auto network=Network(params);
    if(current.network!=network) { reason="bad-mf-network"; return false; }
    const int current_owner=Owner(current.plan,block.nNonce);
    if(current_owner<0) { reason="bad-mf-current-lease"; return false; }
    const bool mixed=height>=MIXED_HEIGHT;
    if (mixed) {
        if (!IsP2MR(current.plan.provider)) { reason="bad-mf01-owner-script"; return false; }
        for (const auto& member:current.plan.members) if (!IsP2MR(member.script)) {
            reason="bad-mf01-owner-script"; return false;
        }
    }
    Payouts expected;
    Q64Settlement settlement;
    const Q64Settlement* settled=nullptr;
    if(height==ActivationHeight(params)) {
        if(current.source!=Digest{} || !current.nonces.empty()) { reason="bad-mf-bootstrap"; return false; }
        if(budget) expected[current.plan.members[size_t(current_owner)].script]=budget;
    } else {
        if(parent==nullptr) { reason="bad-mf-parent-unavailable"; return false; }
        Packet previous; Stats parent_stats;
        if(!FromCoinbase(*parent->vtx[0],previous,parent_stats,reason)) { reason="bad-mf-parent-plan"; return false; }
        if (height>MIXED_HEIGHT) {
            NodeCarrier parent_carrier;
            const auto& parent_coinbase=*parent->vtx[0];
            if (parent_coinbase.vout.size()<3 ||
                !ParseNodeCarrier(parent_coinbase.vout[parent_coinbase.vout.size()-3],parent_carrier,reason)) return false;
            settlement=AllocateQ64(*parent,previous,parent_carrier,budget,
                                   params.GetChainType()==ChainType::SIGNET);
            if (settlement.carry_subunits>Wide(uint64_t(settlement.vault))*(Wide(1)<<64)) {
                reason="bad-mf01-unbacked-carry"; return false;
            }
            expected=settlement.direct; settled=&settlement;
        } else {
            std::vector<Wide> weights;
            if(!FrozenWeights(*parent,previous,params.GetConsensus(),weights,reason)) return false;
            expected=Allocate(previous.plan,weights,budget);
        }
    }
    const bool signet=params.GetChainType()==ChainType::SIGNET;
    Digest committed_root{};
    NodeCarrier carrier;
    if(!MatchPayouts(*block.vtx[0],expected,signet,mixed,settled,&carrier,committed_root,reason)) return false;
    if (mixed) for (const auto& receipt:carrier.receipts) if (!IsP2MR(receipt.script)) {
        reason="bad-mf01-node-script"; return false;
    }
    Digest expected_root{};
    if(current.nonces.empty()) {
        if(current.source!=Digest{}) { reason="bad-mf-empty-source"; return false; }
    } else {
        const size_t node_index=1+expected.size()+(settled && settled->vault ? 1 : 0);
        const CBlock base=BaseCandidate(block,current,signet,node_index+(mixed ? 1 : 0),
                                         node_index,mixed ? &carrier : nullptr);
        if(current.source!=Source(network,base)) { reason="bad-mf-source"; return false; }
        std::vector<uint32_t> counts;
        if(!CountShares(base,current.plan,current.nonces,params.GetConsensus(),direct,counts,stats,reason)) return false;
        std::set<Digest> ids;
        for (uint32_t nonce:current.nonces) {
            if(!ids.insert(WorkId(network,base,nonce)).second) { reason="bad-mf01-duplicate"; return false; }
        }
        expected_root=MF01Root(network,base,current,mixed ? &carrier : nullptr);
    }
    if (mixed) {
        const size_t node_index=1+expected.size()+(settled && settled->vault ? 1 : 0);
        const CBlock base=BaseCandidate(block,current,signet,node_index+1,node_index,&carrier);
        const Digest source=Source(network,base);
        for (const auto& receipt:carrier.receipts) if (receipt.id!=NodeId(network,source,receipt)) {
            reason="bad-mf01-node-id"; return false;
        }
        if (current.nonces.empty()) expected_root=MF01Root(network,base,current,&carrier);
    }
    if(committed_root!=expected_root) { reason="bad-mf01-root"; return false; }
    return true;
}
inline bool TemplateCoinbase(CMutableTransaction& coinbase,const CBlock* parent,int height,
                             const CChainParams& params,CAmount budget,const CScript& recipient,
                             std::string& reason)
{
    const CScript owner=height>=MIXED_HEIGHT ?
        (CScript()<<OP_2<<Bytes(32,0)) : recipient;
    Packet p; p.height=height; p.network=Network(params); p.plan.provider=owner;
    p.plan.members.push_back({0,1ULL<<32,owner});
    Payouts payouts;
    Q64Settlement settlement;
    if(height==ActivationHeight(params)) {
        if(budget) payouts[recipient]=budget;
    } else {
        if(parent==nullptr) { reason="parent unavailable"; return false; }
        Packet previous; Stats stats;
        if(!FromCoinbase(*parent->vtx[0],previous,stats,reason)) return false;
        if (height>MIXED_HEIGHT) {
            const auto& parent_coinbase=*parent->vtx[0]; NodeCarrier carrier;
            if (parent_coinbase.vout.size()<3 ||
                !ParseNodeCarrier(parent_coinbase.vout[parent_coinbase.vout.size()-3],carrier,reason)) return false;
            settlement=AllocateQ64(*parent,previous,carrier,budget,
                                   params.GetChainType()==ChainType::SIGNET);
            payouts=settlement.direct;
        } else {
            std::vector<Wide> weights;
            if(!FrozenWeights(*parent,previous,params.GetConsensus(),weights,reason)) return false;
            payouts=Allocate(previous.plan,weights,budget);
        }
    }
    coinbase.vout.clear(); coinbase.vout.emplace_back(0,CScript()<<OP_RETURN<<Serialize(p));
    for(const auto& [script,value]:payouts) coinbase.vout.emplace_back(value,script);
    if (height>MIXED_HEIGHT && settlement.vault) coinbase.vout.emplace_back(settlement.vault,settlement.vault_script);
    if (height>=MIXED_HEIGHT) coinbase.vout.emplace_back(0,NodeCarrierScript(NodeCarrier{}));
    coinbase.vout.emplace_back(0,MF01Script(Digest{}));
    return true;
}
} // namespace minefield
#endif
