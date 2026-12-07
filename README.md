# SolGuard MCP (`solguard-mcp`)

**Zero-dependency Solana Transaction & Program Security Guard (CLI + MCP Server)** built for autonomous Solana AI agents, wallets, and security researchers.

Before an AI agent or user signs a Solana transaction, `solguard-mcp` decodes the raw wire bytes (both **Legacy** and **Versioned v0** messages), detects common wallet-drainer patterns, simulates execution on Mainnet/Devnet RPC without broadcasting, verifies BPF Upgradeable Loader program immutability, and inspects SPL / Token-2022 mint extensions (`PermanentDelegate`, `TransferHook`, `TransferFeeConfig`, `DefaultAccountState`).

## Features

- **Wire-Level Solana Transaction Decoder (`legacy` + `v0`):** Pure TypeScript Base58/compact-u16 parser with zero native dependencies.
- **Deterministic Wallet Drainer Detection (`SAFE` / `CAUTION` / `BLOCK`):**
  - `System::Assign` wallet ownership hijack (`CRITICAL`)
  - `SPL Token / Token-2022 SetAuthority` permanent ownership/closeAuthority takeover (`CRITICAL`)
  - Unlimited (`u64::MAX`) or large SPL `Approve` / `ApproveChecked` delegates (`CRITICAL`/`HIGH`)
  - `System::AdvanceNonceAccount` never-expiring durable-nonce phishing (`HIGH`)
  - `Stake::Authorize` stake withdrawal/staker takeover (`CRITICAL`)
  - `BPF Upgradeable Loader` program upgrade / authority mutation (`CRITICAL`)
  - `CloseAccount` rent sweep to external wallet (`HIGH`)
  - Excessive `ComputeBudget` priority fees & unresolved `v0` writable Address Lookup Tables (`MEDIUM`)
- **Live Mainnet / Devnet RPC Inspector:**
  - `inspect-program`: Resolves `BPFLoaderUpgradeab1e` `ProgramData` to check if a program is immutable or controlled by an active upgrade authority.
  - `inspect-mint`: Parses SPL & Token-2022 TLV extensions (`PermanentDelegate`, `TransferHook`, `FreezeAuthority`, `MintAuthority`).
  - `simulate-tx`: Combines static wire audit with live `simulateTransaction` RPC logs and compute usage.
- **Model Context Protocol (MCP) Server (`stdio` JSON-RPC 2.0):** Plug directly into Claude, Cursor, Antigravity, or Solana autonomous agent frameworks.

## Quick Start

```bash
npm install
npm test
```

### CLI Examples

```bash
# Inspect live Mainnet Token-2022 mint (e.g. PYUSD — detects PermanentDelegate & TransferHook!)
node dist/cli.js inspect-mint 2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo --cluster mainnet-beta

# Inspect live Mainnet USDC mint (checks MintAuthority / FreezeAuthority)
node dist/cli.js inspect-mint EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v --cluster mainnet-beta

# Inspect live Mainnet BPF Upgradeable program (checks upgrade authority vs immutable)
node dist/cli.js inspect-program Gmso1uvJnLbawvw7yezdfCDcPydwW2s2iqG3w6MDucLo --cluster mainnet-beta

# Audit a Base64/Base58 serialized Solana transaction before signing
node dist/cli.js audit-tx "<base64-tx>"
```

### MCP Client Configuration

```json
{
  "mcpServers": {
    "solguard": {
      "command": "node",
      "args": ["/path/to/solguard-mcp/dist/mcp-server.js"]
    }
  }
}
```
