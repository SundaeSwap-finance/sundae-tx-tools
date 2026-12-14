// Per-network settings for the revenue commands, so they can be run with
// --config instead of long flag lists. A config supplies defaults for the
// commands' flags; flags given on the command line win. Paths in a config are
// relative to the config file.
import * as fs from "node:fs";
import * as path from "node:path";

import {
  type RunStore
} from "./index.ts";

// One deployment of the protocol's scripts. The v3 blueprint also holds the
// settings, which the stable pools share, and the pool stake script.
interface SundaeProtocolConfig {
  // One address, or a list when the pools are spread across stake credentials
  poolAddress?: string | string[],
  references?: string,
  blueprint?: string,
  // Idents of pools the withdrawals leave alone
  skipPools?: string[],
}

export interface NetworkConfig {
  network: "mainnet" | "preview",
  walletAddress?: string,
  // Receives what's withheld from the treasury
  withheldAddress?: string,
  // Treasury admin key hashes, comma separated
  signers?: string,
  sundaeAssetId?: string,
  v3?: SundaeProtocolConfig,
  stable?: SundaeProtocolConfig,
  genericStakeAddress?: string,
  poolStakeAddress?: string,
  preferredPoolsFile?: string,
  scooperAddressesFile?: string,
  delegatedScoopersFile?: string,
  tokenHoldersDestination?: string,
  yieldFarmingDestination?: string,
  txLogDir?: string,
  // Signing keys and the Blockfrost key, read with the store's readSecret: file
  // paths for the CLI, secret names in the lambda, so never resolved
  skeyFile?: string,
  adminSkeyFile?: string,
  blockfrostKeyFile?: string,
  // Run the pipeline even though the treasury allowance isn't 1/1 (for test runs)
  allowPartialAllowance?: boolean,
  // Skip the pool stake withdrawal, counting its rewards as zero
  skipPoolStakeWithdrawal?: boolean,
  // The signing key for the "generic" stake address. If configured, the
  // pipeline will sign and submit the generic stake withdrawal rather
  // than leaving it for the co-signer.
  stakeKeyFile?: string,
}

const KEYS = [
  "network", "walletAddress", "withheldAddress", "signers", "sundaeAssetId", "v3", "stable",
  "genericStakeAddress", "poolStakeAddress", "preferredPoolsFile", "scooperAddressesFile",
  "delegatedScoopersFile", "tokenHoldersDestination", "yieldFarmingDestination", "txLogDir", "skeyFile", "adminSkeyFile", "blockfrostKeyFile", "allowPartialAllowance",
  "skipPoolStakeWithdrawal", "stakeKeyFile",
];
const PROTOCOL_KEYS = ["poolAddress", "references", "blueprint", "skipPools"];

export async function readConfig(store: RunStore, file: string): Promise<NetworkConfig> {
  let config = await store.readJSON(file);
  if (config === undefined) {
    throw new Error(`${file}: config not found`);
  }
  if (typeof config != "object" || config === null || Array.isArray(config)) {
    throw new Error(`${file}: config must be a JSON object`);
  }
  checkKeys(config, KEYS, file);
  for (let protocol of ["v3", "stable"]) {
    if (config[protocol]) {
      checkKeys(config[protocol], PROTOCOL_KEYS, `${file} ${protocol}`);
    }
  }
  if (config.network != "mainnet" && config.network != "preview") {
    throw new Error(`${file}: network must be "mainnet" or "preview", not ${JSON.stringify(config.network)}`);
  }
  // Resolve paths against the config file's directory
  let dir = path.dirname(file);
  // Joined rather than resolved, so that relative paths stay relative: in the
  // lambda they're keys in the bucket, not paths on its disk
  let resolve = (p: string | undefined) => p === undefined || path.isAbsolute(p) ? p : path.join(dir, p);
  let resolveProtocol = (protocol: SundaeProtocolConfig | undefined) =>
    protocol && { ...protocol, references: resolve(protocol.references), blueprint: resolve(protocol.blueprint) };
  return {
    ...config,
    v3: resolveProtocol(config.v3),
    stable: resolveProtocol(config.stable),
    preferredPoolsFile: resolve(config.preferredPoolsFile),
    scooperAddressesFile: resolve(config.scooperAddressesFile),
    delegatedScoopersFile: resolve(config.delegatedScoopersFile),
    txLogDir: resolve(config.txLogDir),
  };
}

// Catches misspelled keys, which would otherwise be silently ignored
function checkKeys(obj: object, known: string[], where: string) {
  for (let key of Object.keys(obj)) {
    if (!known.includes(key)) {
      throw new Error(`${where}: unknown key ${key}`);
    }
  }
}

// The command line flags with the config's defaults filled in
export function applyConfig(argv: Record<string, any>, config: NetworkConfig): Record<string, any> {
  if (argv.mainnet && config.network != "mainnet") {
    throw new Error(`--mainnet was given with a ${config.network} config`);
  }
  let protocol = argv.stable ? config.stable : config.v3;
  let defaults: Record<string, any> = {
    mainnet: config.network == "mainnet",
    walletAddress: config.walletAddress,
    withheldAddress: config.withheldAddress,
    signers: config.signers,
    sundaeAssetId: config.sundaeAssetId,
    blueprint: config.v3?.blueprint,
    stableBlueprint: config.stable?.blueprint,
    preferredPoolsFile: config.preferredPoolsFile,
    // The report and the payout read the same file under different flags
    scooperAddresses: config.scooperAddressesFile,
    addressesFile: config.scooperAddressesFile,
    delegatedScoopersFile: config.delegatedScoopersFile,
    tokenHoldersDestination: config.tokenHoldersDestination,
    yieldFarmingDestination: config.yieldFarmingDestination,
    txLogDir: config.txLogDir,
    skeyFile: config.skeyFile,
    adminSkeyFile: config.adminSkeyFile,
    blockfrostKeyFile: config.blockfrostKeyFile,
    allowPartialAllowance: config.allowPartialAllowance,
    skipPoolStakeWithdrawal: config.skipPoolStakeWithdrawal,
    stakeKeyFile: config.stakeKeyFile,
  };
  // Flags whose meaning depends on the command
  if (argv.autoWithdrawRewards) {
    defaults.poolAddress = protocol?.poolAddress;
    defaults.references = protocol?.references;
    defaults.skipPools = protocol?.skipPools;
  }
  if (argv.withdrawGenericStake) {
    defaults.stakeAddress = config.genericStakeAddress;
  }
  if (argv.withdrawPoolStakeRewards) {
    defaults.stakeAddress = config.poolStakeAddress;
  }
  let applied = { ...argv };
  for (let [key, value] of Object.entries(defaults)) {
    if (value !== undefined && applied[key] === undefined) {
      applied[key] = value;
    }
  }
  return applied;
}
