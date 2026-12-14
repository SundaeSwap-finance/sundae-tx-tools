// This script runs the v3 revenue withdrawals and payments.
//
// The pipeline consists of two stages:
//   stage 1:
//     - make enough change utxos for all subsequent steps
//     - withdraw stable pool fees
//     - convert stable pool fees to ada
//     - withdraw pool stake rewards
//     - build and save a withdrawal for the multisig pool stake address
//   stage 2:
//     - confirm that the multisig withdrawal has been submitted
//     - build revenue report
//     - withdraw v3 protocol fees
//     - buy SUNDAE for yield farming
//     - pay out
//
// Between stage 1 and stage 2, the multisig pool stake withdrawal must be
// manually signed and submitted. On preview, the multisig pool stake
// withdrawal is skipped, so stage 2 can be run immediately after stage 1
// finishes.
//
// A "run record" is updated with the status of each operation to prevent
// double-spending and support continuing a pipeline run that terminated
// prematurely. Most steps are required to spend a pre-determined change
// utxo on each attempt, to ensure that the same step cannot run more
// than once. In particular, this prevents accidentally withdrawing
// multiple times from one pool.
//
import * as fs from "node:fs";
import minimist from "minimist";
import { Core } from "@blaze-cardano/sdk";
import type { Blaze, Provider, Wallet } from "@blaze-cardano/sdk";
import { QueryProviderSundaeSwap } from "@sundaeswap/core";
import {
  autoWithdrawRewards,
  blockfrostRewardBalance,
  buyWithAda,
  checkPayoutTotals,
  cliApprover,
  collectChangeMa,
  computePayments,
  convertAssetsToAda,
  decodeAddressesFromJson,
  decodeBlueprint,
  decodeReportFromJson,
  defaultConvertAssetsTiming,
  defaultRetryOptions,
  displayPreviousMonth,
  fileRunStore,
  makeChangeUtxos,
  buildPayout,
  journaledAnchor,
  submitAndAwaitWithRetry,
  payoutChangeNeeded,
  readReferences,
  readStakeKey,
  readSettingsDatum,
  setupBlaze,
  setupBlazeWithStore,
  stableWithdrawalTokens,
  withdrawGenericStake,
  withdrawPoolStakeRewards,
  type Blueprint,
  type Journal,
  type JournalEntry,
  type RetryOptions,
  type RewardBalance,
  type RunStore,
  type SwapQueryProvider,
} from "./index.ts";
import { buildReport, parseScooperCsv, reportToJson } from "./report.ts";
import { applyConfig, readConfig, type NetworkConfig } from "./config.ts";

// Amounts are strings, so the record is plain JSON
export interface RunRecord {
  // The month being paid out, as YYYY-MM
  month: string,
  // So that a run on one network never picks up another network's record
  network: NetworkConfig["network"],
  // Stage 1
  makeChange?: { txId: string },
  stableWithdrawal?: { withheld: Record<string, string> },
  conversion?: { ada: string },
  // No txId when the withdrawal was skipped
  poolStakeWithdrawal?: { txId?: string, withdrawn: string, withheld: string },
  // submitted when the pipeline signed it with the stake key and submitted it,
  // rather than leaving it for the co-signer
  genericStakeWithdrawal?: { txId: string, tx: string, withdrawn: string, submitted?: boolean },
  // Stage 2
  genericStakeConfirmed?: { txId: string },
  report?: string,
  v3Withdrawal?: { withheld: Record<string, string> },
  sundaePurchase?: { sundae: string },
  payout?: { txId: string },
  // The transactions the steps have submitted, by step and then by key
  journal?: Record<string, JournalEntry>,
}

// The run record, if there is one, after checking it's this network's
async function readRecord(ctx: PipelineContext): Promise<RunRecord | undefined> {
  let record = await ctx.store.readJSON(ctx.runFilePath);
  if (record && record.network != ctx.network) {
    throw new Error(`The run record is for ${record.network ?? "an unknown network"}, not ${ctx.network}`);
  }
  return record;
}

function stage1Steps(ctx: PipelineContext): (keyof RunRecord)[] {
  let steps: (keyof RunRecord)[] = ["makeChange", "stableWithdrawal", "conversion", "poolStakeWithdrawal"];
  return ctx.genericStakeAddress ? [...steps, "genericStakeWithdrawal"] : steps;
}

interface ProtocolContext {
  poolAddresses: string[],
  references: Core.TransactionInput[],
  blueprint: Blueprint,
  skipPools: string[],
}

export interface PipelineContext {
  network: NetworkConfig["network"],
  blaze: Blaze<Provider, Wallet>,
  provider: Provider,
  queryProvider: SwapQueryProvider,
  // Withdrawals pay what they withhold here too, since the later steps spend it
  walletAddress: Core.Address,
  signers: string,
  sundaeAssetId: string,
  v3: ProtocolContext,
  stable: ProtocolContext,
  genericStakeAddress: Core.RewardAccount | undefined,
  // With the generic stake address's key, the pipeline signs and submits the
  // generic stake withdrawal itself; without it, the co-signer does
  stakeKey: Core.Ed25519PrivateKey | undefined,
  poolStakeAddress: Core.RewardAccount,
  preferredPools: Record<string, { pool: string }>,
  // As in scooper-addresses.json and delegated-scoopers.json
  scooperAddressesJson: string,
  delegatedScoopers: { extraScoopers: string[], delegatedScoopers: string[] },
  tokenHoldersDestination: Core.Address,
  yieldFarmingDestination: Core.Address,
  // The change utxos stage 1 starts by making
  change: { count: bigint, amount: bigint },
  rewardBalance: RewardBalance,
  retry: RetryOptions,
  orders: { confirmationTimeoutMs: number, pollIntervalMs: number, maxPolls: number, sleep: (ms: number) => Promise<void> },
  store: RunStore,
  txLogDir: string,
  // Run even though the treasury allowance isn't 1/1 (for test runs)
  allowPartialAllowance: boolean,
  // Leave the pool stake rewards where they are and count them as zero, e.g.
  // when the stake credential has none because its delegation lapsed
  skipPoolStakeWithdrawal: boolean,
  // Where the run record is kept in the store
  runFilePath: string,
}

// Makes the function that approves each transaction before it's submitted
export type Approver = (forceSubmit: boolean) => Promise<(tx: Core.Transaction) => Promise<boolean>>;

// Runs a step unless the record already has its result, and saves the result
// as soon as it's done
async function checkFullAllowance(ctx: PipelineContext) {
  let { numerator, denominator } = (await readSettingsDatum(ctx.provider, ctx.v3.blueprint)).treasuryAllowance;
  if (numerator != denominator) {
    let problem = `The treasury allowance is ${numerator}/${denominator}; the pipeline only supports 1/1, where what's withdrawn reaches the wallet to be paid out`;
    if (!ctx.allowPartialAllowance) {
      throw new Error(problem);
    }
    console.warn(`Warning: ${problem}. Carrying on, as --allowPartialAllowance was given: the report will count only what reaches the wallet, and the wallet will make up most of the v3 protocol fees.`);
  }
}

async function step<K extends keyof RunRecord>(ctx: PipelineContext, record: RunRecord, name: K, run: () => Promise<NonNullable<RunRecord[K]>>): Promise<NonNullable<RunRecord[K]>> {
  let done = record[name];
  if (done !== undefined) {
    console.log(`${name}: already done`);
    return done!;
  }
  console.log(`${name}...`);
  let result = await run();
  record[name] = result;
  await ctx.store.writeJSON(ctx.runFilePath, record);
  return result;
}

function json(value: { toJSON(): string }): Record<string, string> {
  return JSON.parse(value.toJSON());
}

// A step's part of the journal in the run record, written to the store with
// every entry
function stepJournal(ctx: PipelineContext, record: RunRecord, name: keyof RunRecord): Journal {
  return {
    get: (key) => record.journal?.[`${name}/${key}`],
    put: async (key, entry) => {
      record.journal = { ...record.journal, [`${name}/${key}`]: entry };
      await ctx.store.writeJSON(ctx.runFilePath, record);
    },
  };
}

// Stage 1. Returns the generic stake withdrawal for the co-signer to sign and
// submit, if there is one.
export async function runStage1(ctx: PipelineContext, month: string): Promise<Core.Transaction | undefined> {
  let record = await readRecord(ctx) ?? { month, network: ctx.network };
  if (record.month != month) {
    throw new Error(`The run record is for ${record.month}, not ${month}`);
  }
  await checkFullAllowance(ctx);
  let withdrawalOptions = {
    blaze: ctx.blaze,
    provider: ctx.provider,
    walletAddress: ctx.walletAddress,
    withheldAddress: ctx.walletAddress,
    signers: ctx.signers,
    retry: ctx.retry,
    txLogDir: ctx.txLogDir,
    todo: undefined,
  };
  let orderOptions = {
    blaze: ctx.blaze,
    provider: ctx.provider,
    queryProvider: ctx.queryProvider,
    walletAddress: ctx.walletAddress,
    preferredPools: ctx.preferredPools,
    approve: ctx.retry.approve,
    ...ctx.orders,
  };

  await step(ctx, record, "makeChange", async () => {
    let made = await makeChangeUtxos({
      blaze: ctx.blaze,
      provider: ctx.provider,
      walletAddress: ctx.walletAddress,
      count: ctx.change.count,
      amount: ctx.change.amount,
      retry: ctx.retry,
      txLogDir: ctx.txLogDir,
    });
    return { txId: made[0].input().transactionId() };
  });

  let stable = await step(ctx, record, "stableWithdrawal", async () => {
    // The conversion needs a pool for every token, and it's too late to find
    // that out once they're withdrawn
    let unconvertible = (await stableWithdrawalTokens(ctx.provider, ctx.stable.poolAddresses, ctx.stable.skipPools)).filter((token) => !ctx.preferredPools[token]);
    if (unconvertible.length > 0) {
      throw new Error(`No preferred pool to convert ${unconvertible.join(", ")} to ada; add one before withdrawing the stable pool fees`);
    }
    let { withheld } = await autoWithdrawRewards({
      ...withdrawalOptions,
      journal: stepJournal(ctx, record, "stableWithdrawal"),
      poolAddresses: ctx.stable.poolAddresses,
      needed: 0n,
      blueprint: ctx.v3.blueprint,
      stableBlueprint: ctx.stable.blueprint,
      references: ctx.stable.references,
      skipPools: ctx.stable.skipPools,
      stable: true,
    });
    return { withheld: json(withheld) };
  });

  await step(ctx, record, "conversion", async () => {
    let ada = await convertAssetsToAda({ ...orderOptions, journal: stepJournal(ctx, record, "conversion"), assets: stable.withheld, minSwapReturn: 1n });
    return { ada: ada.toString() };
  });

  await step(ctx, record, "poolStakeWithdrawal", async () => {
    if (ctx.skipPoolStakeWithdrawal) {
      // An earlier run may have submitted one, which may have landed
      if (record.journal?.["poolStakeWithdrawal/0"]) {
        throw new Error("An earlier run submitted a pool stake withdrawal, so it can't be skipped; run without skipPoolStakeWithdrawal to finish it");
      }
      console.warn(`Warning: skipping the pool stake withdrawal, as skipPoolStakeWithdrawal was given; the report will count no rewards from ${ctx.poolStakeAddress}`);
      return { withdrawn: "0", withheld: "0" };
    }
    let { tx, withdrawn, withheld } = await withdrawPoolStakeRewards({
      ...withdrawalOptions,
      stakeAddress: ctx.poolStakeAddress,
      rewardBalance: ctx.rewardBalance,
      blueprint: ctx.v3.blueprint,
      journal: stepJournal(ctx, record, "poolStakeWithdrawal"),
    });
    return { txId: tx.getId(), withdrawn: withdrawn.toString(), withheld: withheld.toString() };
  });

  if (!ctx.genericStakeAddress) {
    return undefined;
  }
  let generic = await step(ctx, record, "genericStakeWithdrawal", () =>
    buildGenericStakeWithdrawal(ctx, ctx.genericStakeAddress!, ctx.stakeKey, stepJournal(ctx, record, "genericStakeWithdrawal")));
  // Only one the co-signer has yet to sign and submit is returned
  return generic.submitted ? undefined : Core.Transaction.fromCbor(Core.TxCBOR(generic.tx));
}

// With the stake key, signed and submitted, returning once it's confirmed;
// without it, built for the co-signer, who has the key, to sign and submit
async function buildGenericStakeWithdrawal(ctx: PipelineContext, stakeAddress: Core.RewardAccount, stakeKey: Core.Ed25519PrivateKey | undefined, journal?: Journal): Promise<NonNullable<RunRecord["genericStakeWithdrawal"]>> {
  let { tx, withdrawn } = await withdrawGenericStake({
    blaze: ctx.blaze,
    provider: ctx.provider,
    walletAddress: ctx.walletAddress,
    stakeAddress,
    rewardBalance: ctx.rewardBalance,
    stakeKey,
    retry: stakeKey ? ctx.retry : undefined,
    txLogDir: ctx.txLogDir,
    journal: stakeKey ? journal : undefined,
  });
  return { txId: tx.getId(), tx: tx.toCbor(), withdrawn: withdrawn.toString(), ...(stakeKey ? { submitted: true } : {}) };
}

// Replaces a generic stake withdrawal that can no longer land, e.g. because an
// epoch passed before the co-signer submitted it, so the balance changed
export async function rebuildGenericStakeWithdrawal(ctx: PipelineContext): Promise<Core.Transaction> {
  if (!ctx.genericStakeAddress) {
    throw new Error("There's no generic stake address in the config");
  }
  let record = await readRecord(ctx);
  if (!record?.genericStakeWithdrawal) {
    throw new Error("Stage 1 hasn't built the generic stake withdrawal yet");
  }
  if (record.genericStakeConfirmed) {
    throw new Error(`The generic stake withdrawal ${record.genericStakeConfirmed.txId} is already confirmed`);
  }
  if (record.genericStakeWithdrawal.submitted) {
    throw new Error(`The generic stake withdrawal ${record.genericStakeWithdrawal.txId} was signed with the stake key and confirmed; run stage 2`);
  }
  if (await ctx.provider.awaitTransactionConfirmation(Core.TransactionId(record.genericStakeWithdrawal.txId), 0)) {
    throw new Error(`The generic stake withdrawal ${record.genericStakeWithdrawal.txId} landed; run stage 2`);
  }
  // Always for the co-signer: one the pipeline submitted is refused above
  record.genericStakeWithdrawal = await buildGenericStakeWithdrawal(ctx, ctx.genericStakeAddress, undefined);
  await ctx.store.writeJSON(ctx.runFilePath, record);
  return Core.Transaction.fromCbor(Core.TxCBOR(record.genericStakeWithdrawal.tx));
}

// Stage 2, once the co-signer has submitted the generic stake withdrawal. The
// scooper report CSV is only read if the report hasn't been built yet. Returns
// the payout's transaction id.
export async function runStage2(ctx: PipelineContext, scooperCsv: (() => string) | undefined): Promise<string> {
  let record = await readRecord(ctx);
  let missing = stage1Steps(ctx).filter((name) => !record?.[name]);
  if (!record || missing.length > 0) {
    throw new Error(`Stage 1 isn't finished (missing ${missing.join(", ")})`);
  }
  await checkFullAllowance(ctx);
  let generic = record.genericStakeWithdrawal;

  if (ctx.genericStakeAddress) {
    await step(ctx, record, "genericStakeConfirmed", async () => {
      if (!(await ctx.provider.awaitTransactionConfirmation(Core.TransactionId(generic!.txId), ctx.retry.confirmationTimeoutMs))) {
        throw new Error(`The generic stake withdrawal ${generic!.txId} isn't confirmed. If the co-signer has yet to submit it, run stage 2 again once they have; if it can no longer land (e.g. an epoch passed), rebuild it.`);
      }
      return { txId: generic!.txId };
    });
  }

  let reportJson = await step(ctx, record, "report", async () => {
    if (!scooperCsv) {
      throw new Error("The report needs the scooper report CSV");
    }
    let report = buildReport({
      rows: parseScooperCsv(scooperCsv()),
      scooperAddresses: JSON.parse(ctx.scooperAddressesJson).scoopers,
      extraScoopers: ctx.delegatedScoopers.extraScoopers,
      delegatedScoopers: ctx.delegatedScoopers.delegatedScoopers,
      // What reached the wallet
      stakingRewards: {
        ...(ctx.genericStakeAddress ? { [ctx.genericStakeAddress]: BigInt(generic!.withdrawn) } : {}),
        [ctx.poolStakeAddress]: BigInt(record.poolStakeWithdrawal!.withheld),
      },
      extraStableswapRevenue: BigInt(record.conversion!.ada),
    });
    return reportToJson(report);
  });
  let report = decodeReportFromJson(reportJson);
  let addresses = decodeAddressesFromJson(ctx.scooperAddressesJson);
  let payments = computePayments(report, addresses);
  checkPayoutTotals(report, payments);

  await step(ctx, record, "v3Withdrawal", async () => {
    if (report.payments.protocolFeesNeeded == 0n) {
      return { withheld: {} };
    }
    let { withheld } = await autoWithdrawRewards({
      blaze: ctx.blaze,
      provider: ctx.provider,
      walletAddress: ctx.walletAddress,
      withheldAddress: ctx.walletAddress,
      signers: ctx.signers,
      retry: ctx.retry,
      txLogDir: ctx.txLogDir,
      todo: undefined,
      poolAddresses: ctx.v3.poolAddresses,
      needed: report.payments.protocolFeesNeeded,
      blueprint: ctx.v3.blueprint,
      stableBlueprint: undefined,
      references: ctx.v3.references,
      skipPools: ctx.v3.skipPools,
      stable: false,
      journal: stepJournal(ctx, record, "v3Withdrawal"),
    });
    return { withheld: json(withheld) };
  });

  let purchase = await step(ctx, record, "sundaePurchase", async () => {
    let received = await buyWithAda({
      blaze: ctx.blaze,
      provider: ctx.provider,
      queryProvider: ctx.queryProvider,
      walletAddress: ctx.walletAddress,
      preferredPools: ctx.preferredPools,
      approve: ctx.retry.approve,
      ...ctx.orders,
      journal: stepJournal(ctx, record, "sundaePurchase"),
      asset: ctx.sundaeAssetId,
      amount: report.payments.yieldFarming,
    });
    return { sundae: received.get(ctx.sundaeAssetId).toString() };
  });

  let paid = await step(ctx, record, "payout", async () => {
    let yieldFarmingAmount = BigInt(purchase.sundae);
    // The SUNDAE is in the payout of the purchase order, which has settled
    let collect = async () => [...await collectChangeMa(ctx.provider, ctx.walletAddress, payoutChangeNeeded(report, ctx.sundaeAssetId, yieldFarmingAmount), true)];
    let journal = stepJournal(ctx, record, "payout");
    // Every attempt spends the first change utxo, as journaled, so the
    // payout can only ever land once
    let anchor = await journaledAnchor(journal, "0", async () => (await collect())[0]);
    let build = async () => buildPayout({
      blaze: ctx.blaze,
      changeUtxos: [anchor, ...(await collect()).filter((u) => u.input().toCbor() != anchor.input().toCbor())],
      report,
      tokenHoldersDestination: ctx.tokenHoldersDestination,
      yieldFarmingDestination: ctx.yieldFarmingDestination,
      yieldFarmingAmount,
      scooperPayments: payments,
      approve: undefined,
      addresses,
      txLogDir: ctx.txLogDir,
      sundaeAssetId: ctx.sundaeAssetId,
      month: record.month,
    });
    let tx = await submitAndAwaitWithRetry(ctx.blaze, ctx.retry, anchor, build, { journal, key: "0", plan: {} });
    return { txId: tx.getId() };
  });
  console.log(`Paid out ${record.month} in ${paid.txId}`);
  return paid.txId;
}

// A stake key that isn't the generic stake address's would only be found out
// when its withdrawal failed on every attempt
export async function checkStakeKey(stakeKey: Core.Ed25519PrivateKey, genericStakeAddress: Core.RewardAccount | undefined) {
  if (!genericStakeAddress) {
    throw new Error("stakeKeyFile was given, but there's no genericStakeAddress for it to sign for");
  }
  let keyHash = (await (await stakeKey.toPublic()).hash()).hex();
  // A reward address keeps its stake credential in paymentPart
  let credential = Core.Address.fromBech32(genericStakeAddress).getProps().paymentPart;
  if (credential?.type != Core.CredentialType.KeyHash || credential.hash != keyHash) {
    throw new Error(`The stake key in stakeKeyFile (key hash ${keyHash}) isn't the key of ${genericStakeAddress}`);
  }
}

// The pipeline context for a config, on the real network
export async function cliContext(argv: any, config: NetworkConfig, store: RunStore, runFilePath: string, approver: Approver): Promise<PipelineContext> {
  let { blaze, provider } = await setupBlazeWithStore(store, argv);
  let address = (a: string) => Core.addressFromBech32(a);
  let required = <T>(value: T | undefined, name: string): T => {
    if (value === undefined) {
      throw new Error(`The pipeline needs ${name} in the config`);
    }
    return value;
  };
  // Config values, as applyConfig gave them to the command line flags
  let configured = (flag: string) => required(argv[flag], flag);
  let protocol = async (p: typeof config.v3, name: string): Promise<ProtocolContext> => {
    if (!p?.poolAddress || !p.references || !p.blueprint) {
      throw new Error(`The pipeline needs ${name}.poolAddress, ${name}.references and ${name}.blueprint in the config`);
    }
    let blueprint = await store.read(p.blueprint);
    if (blueprint === undefined) {
      throw new Error(`The ${name} blueprint ${p.blueprint} wasn't found`);
    }
    return { poolAddresses: [p.poolAddress].flat(), references: await readReferences(store, p.references), blueprint: decodeBlueprint(blueprint), skipPools: p.skipPools ?? [] };
  };
  let approve = await approver(!!argv.forceSubmit);
  let scooperAddressesJson = await store.read(configured("scooperAddresses"));
  if (scooperAddressesJson === undefined) {
    throw new Error(`The scooper addresses file ${argv.scooperAddresses} wasn't found`);
  }
  let preferredPools = await store.readJSON(configured("preferredPoolsFile"));
  if (preferredPools === undefined) {
    throw new Error(`The preferred pools file ${argv.preferredPoolsFile} wasn't found`);
  }
  let delegatedScoopers = await store.readJSON(configured("delegatedScoopersFile"));
  if (delegatedScoopers === undefined) {
    throw new Error(`The delegated scoopers file ${argv.delegatedScoopersFile} wasn't found`);
  }
  let genericStakeAddress = config.genericStakeAddress as Core.RewardAccount | undefined;
  let stakeKey = argv.stakeKeyFile ? await readStakeKey(store, argv.stakeKeyFile) : undefined;
  if (stakeKey) {
    await checkStakeKey(stakeKey, genericStakeAddress);
  }
  return {
    network: config.network,
    blaze,
    provider,
    queryProvider: new QueryProviderSundaeSwap(argv.mainnet ? "mainnet" : "preview"),
    walletAddress: address(configured("walletAddress")),
    signers: configured("signers"),
    sundaeAssetId: configured("sundaeAssetId"),
    v3: await protocol(config.v3, "v3"),
    stable: await protocol(config.stable, "stable"),
    genericStakeAddress,
    stakeKey,
    poolStakeAddress: required(config.poolStakeAddress, "poolStakeAddress") as Core.RewardAccount,
    preferredPools,
    scooperAddressesJson,
    delegatedScoopers,
    tokenHoldersDestination: address(configured("tokenHoldersDestination")),
    yieldFarmingDestination: address(configured("yieldFarmingDestination")),
    change: { count: BigInt(argv.changeCount ?? 20), amount: BigInt(argv.changeAmount ?? 10_000_000) },
    rewardBalance: await blockfrostRewardBalance(store, argv.blockfrostKeyFile, !!argv.mainnet),
    retry: { ...defaultRetryOptions, approve },
    orders: defaultConvertAssetsTiming,
    store,
    txLogDir: argv.txLogDir,
    allowPartialAllowance: !!argv.allowPartialAllowance,
    skipPoolStakeWithdrawal: !!argv.skipPoolStakeWithdrawal,
    runFilePath,
  };
}

// bun run pipeline.ts --config mainnet.config.json --stage 1 [--month YYYY-MM]
// bun run pipeline.ts --config mainnet.config.json --stage 2 --scooperCsv report.csv [--month YYYY-MM]
// bun run pipeline.ts --config mainnet.config.json --rebuildGenericStake [--month YYYY-MM]
// The month defaults to last month, and its record to run-YYYY-MM.json.
if (import.meta.main) {
  let argv: Record<string, any> = minimist(process.argv.slice(2));
  if (!argv.config) {
    throw new Error("Expected --config");
  }
  let store = fileRunStore();
  let config = await readConfig(store, argv.config);
  argv = applyConfig(argv, config);
  let month = argv.month ?? displayPreviousMonth(new Date());
  let ctx = await cliContext(argv, config, store,argv.runFile ?? `run-${month}.json`, cliApprover);
  if (argv.rebuildGenericStake) {
    let tx = await rebuildGenericStakeWithdrawal(ctx);
    console.log(`Rebuilt the generic stake withdrawal for the co-signer: ${tx.toCbor()}`);
  } else if (argv.stage == 1) {
    let tx = await runStage1(ctx, month);
    if (tx) {
      console.log(`Stage 1 done. Once the co-signer has signed and submitted the generic stake withdrawal, run stage 2: ${tx.toCbor()}`);
    } else {
      console.log("Stage 1 done. Nothing is waiting on the co-signer, so run stage 2.");
    }
  } else if (argv.stage == 2) {
    await runStage2(ctx, argv.scooperCsv ? () => fs.readFileSync(argv.scooperCsv, "utf8") : undefined);
  } else {
    throw new Error("Expected --stage 1, --stage 2 or --rebuildGenericStake");
  }
  process.exit(0);
}
