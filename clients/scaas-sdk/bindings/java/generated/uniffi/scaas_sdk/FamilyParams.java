package uniffi.scaas_sdk;

/**
 * A family's own chain profile data (spec §8.7 rule 2; decisions CLI-SDK-0015's Changes of 2026-11-21).
 */
public sealed interface FamilyParams {
  
    /**
     * Cosmos: the chain id the endpoints' `node_info` must name, the REST gateways with their policy (the chain profile's `rpc`
     * are the CometBFT endpoints), the native denom, the bech32 prefix of the chain's addresses, and the chain's identity: the
     * hash of its first block (`genesis`, 64 hex digits as CometBFT writes it, either case, no `0x`) at `initial_height` (1 or
     * more; not 1 on a chain restarted from an exported genesis), from which `chain_uid` is derived (NET-ALL-0022, checked at
     * `Sdk::open`) and which both lists' endpoints must serve at that height where they serve it
     */
  record Cosmos(
    java.lang.String chainId, 
    java.util.List<uniffi.scaas_sdk.EndpointConfig> rest, 
    uniffi.scaas_sdk.Policy restPolicy, 
    java.lang.String denom, 
    java.lang.String prefix, 
    java.lang.String genesis, 
    java.lang.Long initialHeight) implements FamilyParams {
    
    
    

  }
  
    /**
     * Aptos: the chain id ledger info must name (`aptos_framework::chain_id`, 1 to 255; the identity an Aptos node answers,
     * its one byte the identity `chain_uid` is derived from, NET-ALL-0022, checked at `Sdk::open`) and the `scaas` package's
     * address, whose view `meta::account_of(owner)` gives the Account an owner's tokens are in (NET-APT-0005), as `0x` + 64
     * lowercase hex (AIP-40's long form)
     */
  record Aptos(
    java.lang.Byte chainId, 
    java.lang.String _package) implements FamilyParams {
    
    
    

  }
  
    /**
     * Solana: the `scaas` program's id (base58 of 32 bytes), under which an owner's SCaaS Account is the `["acct", owner]`
     * program address (`ua-rs` `families::solana`), and the cluster's identity, its genesis hash (`getGenesisHash`, base58 of
     * 32 bytes), from which `chain_uid` is derived (NET-ALL-0022, checked at `Sdk::open`)
     */
  record Solana(
    java.lang.String program, 
    java.lang.String genesis) implements FamilyParams {
    
    
    

  }
  
    /**
     * Soroban: the network passphrase its RPC endpoints name (`getNetwork`; its SHA-256, the network id, is the identity
     * `chain_uid` is derived from, NET-ALL-0022, checked at `Sdk::open`) and the XLM SAC contract (`C…`), pinned, whose balance
     * entry is a `C…` holder's native XLM (never derived here)
     */
  record Soroban(
    java.lang.String passphrase, 
    java.lang.String xlmSac) implements FamilyParams {
    
    
    

  }
  
    /**
     * NEAR: the network's genesis hash (`status` → `genesis_hash`, base58 of 32 bytes), the identity its endpoints name and
     * `chain_uid` is derived from (NET-ALL-0022, checked at `Sdk::open`)
     */
  record Near(
    java.lang.String genesis) implements FamilyParams {
    
    
    

  }
  
    /**
     * Algorand: the network's genesis hash (`/v2/transactions/params` → `genesis-hash`, base64 of 32 bytes), the identity its
     * endpoints name and `chain_uid` is derived from (NET-ALL-0022, checked at `Sdk::open`)
     */
  record Algorand(
    java.lang.String genesis) implements FamilyParams {
    
    
    

  }
  
    /**
     * Sui: the GraphQL endpoints the reads go to, with their policy (public fullnodes refuse JSON-RPC, docs/networks/sui.md
     * §14; the chain profile's `rpc` are the JSON-RPC endpoints), and the network's identity, its genesis checkpoint's digest
     * (`genesis_checkpoint`, base58 of 32 bytes), which each endpoint's `chainIdentifier` must answer and from which
     * `chain_uid` is derived (NET-ALL-0022, checked at `Sdk::open`)
     */
  record Sui(
    java.util.List<uniffi.scaas_sdk.EndpointConfig> graphql, 
    uniffi.scaas_sdk.Policy graphqlPolicy, 
    java.lang.String genesisCheckpoint) implements FamilyParams {
    
    
    

  }
  
    /**
     * GRAM (TON): the network's identity, its masterchain zero state's root hash and file hash (`zero_state_root`,
     * `zero_state_file`, base64 of 32 bytes each, as GRAM's configuration and TON Center v2 `getMasterchainInfo` → `init`
     * write them), from which `chain_uid` is derived (NET-ALL-0022, checked at `Sdk::open`) and which an endpoint serving that
     * read must answer
     */
  record Ton(
    java.lang.String zeroStateRoot, 
    java.lang.String zeroStateFile) implements FamilyParams {
    
    
    

  }
  
    /**
     * Polkadot Hub's Substrate side on its EVM chain profile (decisions CLI-SDK-0032's Change of 2026-11-22, plan T32's read part): the
     * Substrate JSON-RPC endpoints with their policy, each named by `genesis` (`0x` + 64 hex, `chain_getBlockHash(0)`), and the
     * SS58 prefix of the chain's addresses (0 to 16,383, not 46 or 47); `balances` of an SS58 id reads its `System.Account`
     * there. The same params serve the relay chain's Substrate side
     */
  record Substrate(
    java.util.List<uniffi.scaas_sdk.EndpointConfig> rpc, 
    uniffi.scaas_sdk.Policy rpcPolicy, 
    java.lang.String genesis, 
    java.lang.Short ss58Prefix) implements FamilyParams {
    
    
    

  }
  

  
}

