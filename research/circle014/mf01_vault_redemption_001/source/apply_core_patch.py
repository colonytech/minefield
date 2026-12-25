"""Install the private consensus reference in an unmodified Core 28.1 tree."""
from pathlib import Path
import argparse,shutil
root = Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser()
parser.add_argument('--core',type=Path,default=root/'dependencies/bitcoin-28.1')
core=parser.parse_args().core

def replace(path, before, after):
    path = core/path
    text = path.read_text()
    if after in text:
        return
    assert text.count(before) == 1, (str(path), text.count(before))
    path.write_text(text.replace(before, after))

(core/'src/minefield').mkdir(exist_ok=True)
shutil.copy2(root/'source/minefield_consensus.h',core/'src/minefield/consensus.h')
replace(Path('src/validation.cpp'), '#include <validation.h>', '#include <validation.h>\n#include <minefield/consensus.h>\n#include <common/args.h>\n#include <common/system.h>')
replace(Path('src/validation.cpp'), '            nFees += txfee;\n', '''            if (minefield::Active(params, pindex->nHeight)) {
                std::string vault_reason;
                if (!minefield::CheckVaultRedemption(tx, view, *pindex, txfee, vault_reason)) {
                    LogPrint(BCLog::BENCH, "MineFieldVaultSpend tx=%s height=%d reason=%s\\n", tx.GetHash().ToString(), pindex->nHeight, vault_reason);
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, vault_reason);
                }
            }
            nFees += txfee;
''')
before = '    if (!control.Wait()) {\n'
after = '''    // CIRCLE010: exact cooperative-work eligibility and deterministic settlement.
    if (minefield::Active(params, pindex->nHeight)) {
        const auto mf_begin = minefield::ThreadCpuNs();
        CBlock mf_parent;
        const CBlock* mf_parent_ptr = nullptr;
        if (pindex->nHeight > minefield::ActivationHeight(params)) {
            if (!m_blockman.ReadBlockFromDisk(mf_parent, *pindex->pprev)) {
                return state.Error("MineField parent block data unavailable");
            }
            mf_parent_ptr = &mf_parent;
        }
        minefield::Stats mf_stats;
        std::string mf_reason;
        const bool mf_direct = gArgs.GetBoolArg("-minefielddirectverify", false);
        const bool mf_ok = minefield::Verify(block, mf_parent_ptr, pindex->nHeight, params, blockReward, mf_direct, mf_stats, mf_reason);
        const auto mf_cpu = minefield::ThreadCpuNs() - mf_begin;
        LogPrint(BCLog::BENCH, "MineFieldVerify hash=%s height=%d mode=%s ok=%d reason=%s shares=%u bytes=%u compressions=%u cpu_ns=%u justcheck=%d\\n", block_hash.ToString(), pindex->nHeight, mf_direct ? "direct" : "retained", mf_ok, mf_reason.empty() ? "valid" : mf_reason, mf_stats.shares, mf_stats.payload_bytes, mf_stats.sha_compressions, mf_cpu, fJustCheck);
        if (!mf_ok) return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, mf_reason);
    }

    if (!control.Wait()) {
'''
replace(Path('src/validation.cpp'), before, after)
replace(Path('src/init.cpp'), '    argsman.AddArg("-checkblockindex",', '    argsman.AddArg("-minefielddirectverify", "Use complete-header SHA256d for the private MineField regtest verifier (same consensus rule)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);\n    argsman.AddArg("-checkblockindex",')
replace(Path('src/node/miner.cpp'), '#include <node/miner.h>', '#include <node/miner.h>\n#include <node/blockstorage.h>\n#include <minefield/consensus.h>')
replace(Path('src/node/miner.cpp'), '    nHeight = pindexPrev->nHeight + 1;\n', '''    nHeight = pindexPrev->nHeight + 1;
    if (minefield::Active(chainparams, nHeight)) {
        // Bound space for the full retained-work certificate and every payout.
        nBlockWeight = std::max<size_t>(nBlockWeight, (minefield::MAX_PAYLOAD + 257*80 + 512)*WITNESS_SCALE_FACTOR);
        nBlockSigOpsCost += (minefield::MAX_MEMBERS+1)*WITNESS_SCALE_FACTOR;
    }
''')
replace(Path('src/node/miner.cpp'), '    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << OP_0;\n', '''    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << OP_0;
    if (minefield::Active(chainparams, nHeight)) {
        CBlock parent;
        const CBlock* parent_ptr = nullptr;
        if (nHeight > minefield::ActivationHeight(chainparams)) {
            if (!m_chainstate.m_blockman.ReadBlockFromDisk(parent, *pindexPrev)) throw std::runtime_error("MineField template parent unavailable");
            parent_ptr = &parent;
        }
        std::string reason;
        if (!minefield::TemplateCoinbase(coinbaseTx, parent_ptr, nHeight, chainparams, nFees + GetBlockSubsidy(nHeight, chainparams.GetConsensus()), scriptPubKeyIn, reason)) throw std::runtime_error("MineField template: " + reason);
    }
''')
replace(Path('src/rpc/mining.cpp'), '#include <rpc/mining.h>', '#include <rpc/mining.h>\n#include <minefield/consensus.h>')
replace(Path('src/rpc/mining.cpp'), '    if (!fPreSegWit) aRules.push_back("!segwit");', '''    if (!fPreSegWit) aRules.push_back("!segwit");
    if (minefield::Active(chainman.GetParams(), pindexPrev->nHeight+1)) {
        if (setClientRules.find("minefield") == setClientRules.end()) throw JSONRPCError(RPC_INVALID_PARAMETER, "Support for the minefield rule requires explicit client support");
        aRules.push_back("!minefield");
    }''')
replace(Path('src/rpc/mining.cpp'), '    result.pushKV("coinbasevalue", (int64_t)pblock->vtx[0]->vout[0].nValue);', '''    result.pushKV("coinbasevalue", (int64_t)pblock->vtx[0]->GetValueOut());
    if (minefield::Active(chainman.GetParams(), pindexPrev->nHeight+1)) {
        UniValue mf(UniValue::VOBJ);
        mf.pushKV("version", 1);
        mf.pushKV("activation_height", minefield::ActivationHeight(chainman.GetParams()));
        mf.pushKV("coinbase", EncodeHexTx(*pblock->vtx[0]));
        mf.pushKV("max_shares", (int64_t)minefield::MAX_SHARES);
        mf.pushKV("max_members", (int64_t)minefield::MAX_MEMBERS);
        result.pushKV("minefield", std::move(mf));
    }''')
replace(Path('src/rpc/mining.cpp'), '                {RPCResult::Type::STR, "longpollid",', '''                {RPCResult::Type::OBJ, "minefield", /*optional=*/true, "Private regtest cooperative-work template",
                {
                    {RPCResult::Type::NUM, "version", "Envelope version"},
                    {RPCResult::Type::NUM, "activation_height", "Regtest activation height"},
                    {RPCResult::Type::STR_HEX, "coinbase", "Complete valid default coinbase transaction"},
                    {RPCResult::Type::NUM, "max_shares", "Maximum nonce proofs"},
                    {RPCResult::Type::NUM, "max_members", "Maximum nonce leases"},
                }},
                {RPCResult::Type::STR, "longpollid",''')
print('CIRCLE010 Core patch installed:',core)
