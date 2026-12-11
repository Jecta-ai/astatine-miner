# Network profiles

Astatine Miner includes network profiles for Injective EVM. The Testnet profile identifies the chain, public RPC endpoints, AST token, and nine mining-node contracts with runtime-code hashes. These addresses, chain IDs, and hashes are public deployment references, not credentials.

The Mainnet profile pins the audited chain-1776 deployment: the AST token, the nine miner contracts in Node 1 through Node 9 order, the Genesis Coordinator, constructor parameters, the exact 0.003 INJ fee, and reviewed source provenance. See `docs/MAINNET_DEPLOYMENT_AUDIT.md` for the on-chain evidence, the Testnet-to-Mainnet parameter comparison, and the one role-address discrepancy recorded for owner acknowledgement. Mainnet signing remains blocked while Genesis is inactive and requires explicit real-INJ authorization after activation.
