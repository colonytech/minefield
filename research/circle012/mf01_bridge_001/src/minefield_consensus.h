// Copyright (c) 2026 lmtlssss
// Distributed under the MIT software license.
// Private CIRCLE011 reference. Activation is confined to regtest and a custom signet challenge.
#ifndef BITCOIN_MINEFIELD_CONSENSUS_H
#define BITCOIN_MINEFIELD_CONSENSUS_H

#include <arith_uint256.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <boost/multiprecision/cpp_int.hpp>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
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
inline int Owner(const Plan& plan, uint32_t nonce);
inline Digest MF01Root(const Digest& network, const CBlockHeader& base, const Packet& packet)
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
    if (sorted.empty()) return Digest{};
    std::sort(sorted.begin(),sorted.end(),[](const auto& a,const auto& b){return a.first<b.first;});
    std::vector<Digest> level;
    level.reserve(sorted.size());
    for (const auto& [id, hash]:sorted) level.push_back(hash);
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
inline CBlock BaseCandidate(const CBlock& block,const Packet& packet,bool signet,size_t mf01_index)
{
    CBlock base=block;
    Packet empty=packet; empty.source={}; empty.nonces.clear();
    CMutableTransaction cb(*block.vtx[0]); cb.vout[0].scriptPubKey=CScript()<<OP_RETURN<<Serialize(empty);
    // Both variable commitments are normalized before deriving the share source.
    // The final MF01 root is filled only after source-bound shares are known.
    cb.vout[mf01_index].scriptPubKey=MF01Script(Digest{});
    // The BIP325 signature authenticates the final block. Remove its single
    // appended push when deriving the independent work-source commitment.
    // This breaks the otherwise circular source -> signature -> source link.
    if (signet) cb.vout.back().scriptPubKey.resize(38);
    base.vtx[0]=MakeTransactionRef(std::move(cb));
    base.hashMerkleRoot=BlockMerkleRoot(base);
    return base;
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
inline bool MatchPayouts(const CTransaction& coinbase,const Payouts& expected,bool signet,
                         Digest& mf01_root,std::string& reason)
{
    size_t want=2+expected.size();
    bool has_witness=coinbase.vout.size()==want+1 && IsWitnessCommitment(coinbase.vout.back(),signet);
    if(coinbase.vout.size()!=want && !has_witness) { reason="bad-mf-payout-count"; return false; }
    size_t index=1;
    for(const auto& [script,amount]:expected) {
        if(coinbase.vout[index].scriptPubKey!=script) { reason="bad-mf-payout-script"; return false; }
        if(coinbase.vout[index].nValue!=amount) { reason="bad-mf-payout-amount"; return false; }
        ++index;
    }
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
    Payouts expected;
    if(height==ActivationHeight(params)) {
        if(current.source!=Digest{} || !current.nonces.empty()) { reason="bad-mf-bootstrap"; return false; }
        if(budget) expected[current.plan.members[size_t(current_owner)].script]=budget;
    } else {
        if(parent==nullptr) { reason="bad-mf-parent-unavailable"; return false; }
        Packet previous; Stats parent_stats;
        if(!FromCoinbase(*parent->vtx[0],previous,parent_stats,reason)) { reason="bad-mf-parent-plan"; return false; }
        std::vector<Wide> weights;
        if(!FrozenWeights(*parent,previous,params.GetConsensus(),weights,reason)) return false;
        expected=Allocate(previous.plan,weights,budget);
    }
    const bool signet=params.GetChainType()==ChainType::SIGNET;
    Digest committed_root{};
    if(!MatchPayouts(*block.vtx[0],expected,signet,committed_root,reason)) return false;
    Digest expected_root{};
    if(current.nonces.empty()) {
        if(current.source!=Digest{}) { reason="bad-mf-empty-source"; return false; }
    } else {
        const CBlock base=BaseCandidate(block,current,signet,1+expected.size());
        if(current.source!=Source(network,base)) { reason="bad-mf-source"; return false; }
        std::vector<uint32_t> counts;
        if(!CountShares(base,current.plan,current.nonces,params.GetConsensus(),direct,counts,stats,reason)) return false;
        std::set<Digest> ids;
        for (uint32_t nonce:current.nonces) {
            if(!ids.insert(WorkId(network,base,nonce)).second) { reason="bad-mf01-duplicate"; return false; }
        }
        expected_root=MF01Root(network,base,current);
    }
    if(committed_root!=expected_root) { reason="bad-mf01-root"; return false; }
    return true;
}
inline bool TemplateCoinbase(CMutableTransaction& coinbase,const CBlock* parent,int height,
                             const CChainParams& params,CAmount budget,const CScript& recipient,
                             std::string& reason)
{
    Packet p; p.height=height; p.network=Network(params); p.plan.provider=recipient;
    p.plan.members.push_back({0,1ULL<<32,recipient});
    Payouts payouts;
    if(height==ActivationHeight(params)) {
        if(budget) payouts[recipient]=budget;
    } else {
        if(parent==nullptr) { reason="parent unavailable"; return false; }
        Packet previous; Stats stats;
        if(!FromCoinbase(*parent->vtx[0],previous,stats,reason)) return false;
        std::vector<Wide> weights;
        if(!FrozenWeights(*parent,previous,params.GetConsensus(),weights,reason)) return false;
        payouts=Allocate(previous.plan,weights,budget);
    }
    coinbase.vout.clear(); coinbase.vout.emplace_back(0,CScript()<<OP_RETURN<<Serialize(p));
    for(const auto& [script,value]:payouts) coinbase.vout.emplace_back(value,script);
    coinbase.vout.emplace_back(0,MF01Script(Digest{}));
    return true;
}
} // namespace minefield
#endif
