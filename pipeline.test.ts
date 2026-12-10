import { describe, it, expect, beforeEach } from "bun:test";
import * as crypto from "node:crypto";
import {
  CborSet,
  Ed25519PrivateNormalKeyHex,
  Hash28ByteBase16,
  HexBlob,
  NetworkId,
  Transaction,
  VkeyWitness,
  signMessage,
} from "@blaze-cardano/core";
import { Blaze, Core, HotSingleWallet } from "@blaze-cardano/sdk";
import { Emulator } from "@blaze-cardano/emulator";
import { computePayments, decodeAddressesFromJson, decodeReportFromJson, makeChange, makeRandomPool, makeScriptRef, makeSettings } from "./index.ts";
import { checkStakeKey, rebuildGenericStakeWithdrawal, runStage1, runStage2, type PipelineContext, type RunRecord } from "./pipeline.ts";
import { decodePoolDatum, decoder } from "./codec.ts";
import { fromHex } from "./util.ts";
import {
  ContentionProvider,
  FakeQueryProvider,
  FakeScooper,
  Killed,
  STABLE_FEES,
  STABLE_ORDER_HASH,
  STABLE_TOKEN,
  V3_ORDER_HASH,
  blueprint,
  makePoolData,
  makeStablePool,
  makeV3ScriptRef,
  scoopV3Pool,
  setTreasuryAllowance,
  stableBlueprint,
  stablePoolAddress,
  withMapExtensions,
} from "./testFixtures.ts";

const SUNDAE = Core.AssetId("5d".repeat(28) + "53554e444145");
const GENERIC_REWARDS = 40_000_000n;
const POOL_STAKE_REWARDS = 60_000_000n;

function randomAddress(): Core.Address {
  return Core.Address.fromBytes(HexBlob("60" + crypto.randomBytes(28).toString("hex")));
}

// The scooper report: ALICE and the delegated SUNDAE scooped; BOB is an extra
// scooper who gets the flat reward without having scooped
const CSV = [
  "pub_key_hash,address,total_scoops,total_orders,total_protocol_fee,total_transaction_fee,total_num_mempool_orders",
  "aa,addr_alice,10,12,30000000,2000000,3",
  "bb,addr_sundae,20,25,20000000,3000000,4",
].join("\n");

interface Month {
  emulator: Emulator,
  provider: ContentionProvider,
  ctx: PipelineContext,
  scooper: FakeScooper,
  stakeKey: Core.Ed25519PrivateKey,
  record: () => RunRecord | undefined,
}

async function makeMonth(): Promise<Month> {
  await Core.initCrypto();
  let skey = Core.Ed25519PrivateKey.fromNormalBytes(crypto.randomBytes(32));
  let pkh = await (await skey.toPublic()).hash();
  let wallet = Core.Address.fromBytes(HexBlob("60" + pkh.hex()));

  let emulator = new Emulator([]);
  for (let i = 0; i < 10; i++) {
    emulator.addUtxo(makeChange(wallet, 100_000_000n));
  }
  emulator.addUtxo(withMapExtensions(makeSettings(blueprint, pkh)));
  // As on mainnet, the treasury admin may withhold everything
  setTreasuryAllowance(emulator, 1n, 1n);

  // Three v3 pools with 20 ADA of fees each, and two stable pools
  let v3PoolAddress;
  for (let i = 0; i < 3; i++) {
    let [pool] = makeRandomPool(blueprint, pkh);
    emulator.addUtxo(pool);
    v3PoolAddress = pool.output().address();
  }
  for (let i = 0; i < 2; i++) {
    emulator.addUtxo(makeStablePool(stablePoolAddress(pkh.hex()), STABLE_FEES)[0]);
  }
  let v3References = [
    makeScriptRef(wallet, HexBlob(blueprint.poolSpend.validator)),
    makeScriptRef(wallet, HexBlob(blueprint.poolManage.validator)),
  ];
  let stableReferences = [
    makeV3ScriptRef(wallet, stableBlueprint.poolSpend.validator),
    makeV3ScriptRef(wallet, stableBlueprint.poolManage.validator),
  ];
  [...v3References, ...stableReferences].forEach((r) => emulator.addUtxo(r));

  let scriptAccount = (hash: string) => Core.RewardAccount.fromCredential({ type: Core.CredentialType.ScriptHash, hash: Hash28ByteBase16(hash) }, NetworkId.Testnet);
  emulator.accounts.set(scriptAccount(blueprint.poolManage.hash), { balance: 0n });
  emulator.accounts.set(scriptAccount(stableBlueprint.poolManage.hash), { balance: 0n });
  let poolStakeAddress = scriptAccount(blueprint.poolStake.hash);
  emulator.accounts.set(poolStakeAddress, { balance: POOL_STAKE_REWARDS });
  let stakeKey = Core.Ed25519PrivateKey.fromNormalBytes(crypto.randomBytes(32));
  let genericStakeAddress = Core.RewardAccount.fromCredential({ type: Core.CredentialType.KeyHash, hash: Hash28ByteBase16((await stakeKey.toPublic()).hash().hex()) }, NetworkId.Testnet);
  emulator.accounts.set(genericStakeAddress, { balance: GENERIC_REWARDS });

  // 2 ADA per stable token, 1 ADA per SUNDAE
  let query = new FakeQueryProvider();
  let stablePool = makePoolData(crypto.randomBytes(28).toString("hex"), "", STABLE_TOKEN, 2_000_000_000n, 1_000_000_000n);
  let sundaePool = makePoolData(crypto.randomBytes(28).toString("hex"), "", SUNDAE, 1_000_000_000n, 1_000_000_000n);
  query.addPool(stablePool);
  query.addPool(sundaePool);
  let scooper = new FakeScooper(emulator, query);

  let provider = new ContentionProvider(emulator, blueprint.poolSpend.hash, scoopV3Pool);
  let blaze = await Blaze.from(provider, new HotSingleWallet(Ed25519PrivateNormalKeyHex(skey.hex()), NetworkId.Testnet, provider));

  let saved: Map<string, any | undefined> = new Map();
  let ctx: PipelineContext = {
    network: "preview",
    blaze,
    provider,
    queryProvider: query,
    walletAddress: wallet,
    signers: pkh.hex(),
    sundaeAssetId: SUNDAE,
    v3: { poolAddresses: [v3PoolAddress!.toBech32()], references: v3References.map((r) => r.input()), blueprint, skipPools: [] },
    stable: { poolAddresses: [stablePoolAddress(pkh.hex()).toBech32()], references: stableReferences.map((r) => r.input()), blueprint: stableBlueprint, skipPools: [] },
    genericStakeAddress,
    stakeKey: undefined,
    poolStakeAddress,
    preferredPools: { [STABLE_TOKEN]: { pool: stablePool.ident }, [SUNDAE]: { pool: sundaePool.ident } },
    scooperAddressesJson: JSON.stringify({
      scoopers: {
        ALICE: { new: "addr_alice", reward: randomAddress().toBech32() },
        BOB: { new: "addr_bob", reward: randomAddress().toBech32() },
        SUNDAE: { new: "addr_sundae", reward: randomAddress().toBech32() },
      },
    }),
    delegatedScoopers: { extraScoopers: ["BOB"], delegatedScoopers: ["SUNDAE"] },
    tokenHoldersDestination: randomAddress(),
    yieldFarmingDestination: randomAddress(),
    change: { count: 10n, amount: 10_000_000n },
    rewardBalance: async (stakeAddress) => emulator.accounts.get(stakeAddress)?.balance ?? 0n,
    retry: { approve: async () => true, maxAttempts: 3, retryDelayMs: 0, confirmationTimeoutMs: 0 },
    // Time passing between checks for settled orders is when the scooper acts
    orders: { confirmationTimeoutMs: 0, pollIntervalMs: 0, maxPolls: 10, sleep: async () => scooper.scoop() },
    store: {
      read: async (path) => structuredClone(saved.get(path)),
      write: async (path, record) => {
        saved.set(path, structuredClone(record));
      },
      readJSON: async (path) => structuredClone(saved.get(path)),
      writeJSON: async (path, record) => {
        saved.set(path, structuredClone(record));
      },
      readSecret: async (path) => saved.get(path),
    },
    txLogDir: "",
    allowPartialAllowance: false,
    skipPoolStakeWithdrawal: false,
    runFilePath: "run.json",
  };
  return { emulator, provider, ctx, scooper, stakeKey, record: () => saved.get("run.json") };
}

// The co-signer adds the stake key's witness, the wallet adds its own, and the
// co-signer submits
async function coSign(month: Month, tx: Transaction | undefined) {
  tx = tx!;
  await month.ctx.blaze.signTransaction(tx);
  let witnesses = tx.witnessSet();
  let stakeWitness = new VkeyWitness((await month.stakeKey.toPublic()).hex(), signMessage(HexBlob(tx.getId()), month.stakeKey.hex()));
  witnesses.setVkeys(CborSet.fromCore([...witnesses.vkeys()!.toCore(), stakeWitness.toCore()], VkeyWitness.fromCore));
  tx.setWitnessSet(witnesses);
  await month.provider.postTransactionToChain(tx);
}

// The wallet's ada, including the payouts of its swap orders (which carry the
// order's identifier as a bytestring datum) but not the treasury's outputs
// (the fixture treasury is the wallet, paid with a Void datum)
function walletAda(month: Month): bigint {
  return month.emulator.utxos()
    .filter((u) => u.output().address().toBytes() == month.ctx.walletAddress.toBytes() && !u.output().scriptRef())
    .filter((u) => !u.output().datum() || u.output().datum()!.asInlineData()?.asBoundedBytes())
    .reduce((n, u) => n + u.output().amount().coin(), 0n);
}

function v3Fees(month: Month): bigint {
  return month.emulator.utxos()
    .filter((u) => u.output().address().toBech32() == month.ctx.v3.poolAddresses[0])
    .reduce((n, u) => n + decodePoolDatum(decoder(fromHex(u.output().datum()!.asInlineData()!.toCbor()))).protocolFees, 0n);
}

// A pool fee withdrawal pays the pool back first
function isWithdrawalFrom(tx: Transaction, poolAddress: string): boolean {
  return tx.body().outputs()[0]?.address().toBech32() == poolAddress;
}

function isStakeWithdrawalFrom(tx: Transaction, stakeAddress: Core.RewardAccount): boolean {
  return [...(tx.body().withdrawals()?.keys() ?? [])].includes(stakeAddress);
}

function placesOrders(tx: Transaction): boolean {
  return tx.body().outputs().some((o) => [V3_ORDER_HASH, STABLE_ORDER_HASH].includes(o.address().getProps().paymentPart?.hash as string));
}

async function runMonth(month: Month): Promise<string> {
  await coSign(month, await runStage1(month.ctx, "2026-10"));
  return await runStage2(month.ctx, () => CSV);
}

describe("the monthly revenue run", () => {
  let month: Month;

  beforeEach(async () => {
    month = await makeMonth();
  });

  it("pays out the month from the fees and rewards it withdraws", async () => {
    let adaBefore = walletAda(month);
    let feesBefore = v3Fees(month);

    let genericTx = await runStage1(month.ctx, "2026-10");
    // Nothing goes ahead until the co-signer has submitted
    await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(/isn't confirmed/);
    await coSign(month, genericTx);
    let payoutId = await runStage2(month.ctx, () => CSV);

    let record = month.record()!;
    let report = JSON.parse(record.report!);
    // The report counts what was withdrawn, less the pool stake's 2 ADA to the
    // treasury
    expect(report.rewards).toEqual({
      [month.ctx.genericStakeAddress!]: Number(GENERIC_REWARDS),
      [month.ctx.poolStakeAddress]: Number(POOL_STAKE_REWARDS - 2_000_000n),
    });
    expect(month.emulator.accounts.get(month.ctx.genericStakeAddress!)?.balance).toBe(0n);
    expect(month.emulator.accounts.get(month.ctx.poolStakeAddress)?.balance).toBe(0n);
    expect(report.extraStableswapRevenue).toBe(Number(record.conversion!.ada));
    expect(report.extraStableswapRevenue).toBeGreaterThan(0);
    // Exactly the protocol fees the report asked for came out of the v3 pools
    expect(feesBefore - v3Fees(month)).toBe(BigInt(report.payments.protocolFeesNeeded));
    expect(report.payments.protocolFeesNeeded).toBeGreaterThan(0);

    // The payout pays what the report says, and the yield farming SUNDAE bought
    let payoutTx = month.provider.submissions.find((tx) => tx.getId() == payoutId)!;
    let paid = new Map(payoutTx.body().outputs().map((o) => [o.address().toBech32(), o.amount()]));
    let decoded = decodeReportFromJson(record.report!);
    for (let payment of computePayments(decoded, decodeAddressesFromJson(month.ctx.scooperAddressesJson))) {
      expect(paid.get(payment.address.toBech32())!.coin()).toBe(payment.lovelace);
    }
    expect(paid.get(month.ctx.tokenHoldersDestination.toBech32())!.coin()).toBe(decoded.payments.tokenHoldersFee);
    let farm = paid.get(month.ctx.yieldFarmingDestination.toBech32())!;
    expect(farm.multiasset()?.get(SUNDAE)).toBe(BigInt(record.sundaePurchase!.sundae));
    expect(BigInt(record.sundaePurchase!.sundae)).toBeGreaterThan(0n);

    // The month's withdrawals paid for it: the wallet is out only fees and the
    // treasury's minimum shares
    let spent = adaBefore - walletAda(month);
    expect(spent).toBeGreaterThan(0n);
    expect(spent).toBeLessThan(15_000_000n);
  });

  it("does nothing when a finished stage is run again", async () => {
    await runMonth(month);
    let submitted = month.provider.submissions.length;

    await runStage1(month.ctx, "2026-10");
    await runStage2(month.ctx, () => CSV);
    expect(month.provider.submissions.length).toBe(submitted);
  });

  it("picks up where a failed stage left off", async () => {
    // Decline the payout, which is the only transaction with metadata
    let declinePayout = true;
    month.ctx.retry.approve = async (tx) => !(declinePayout && tx.auxiliaryData());
    await coSign(month, await runStage1(month.ctx, "2026-10"));
    await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(/Aborted/);
    let feesAfterFirstTry = v3Fees(month);
    let submitted = month.provider.submissions.length;

    declinePayout = false;
    await runStage2(month.ctx, () => CSV);
    // Only the payout ran: no second withdrawal or purchase
    expect(v3Fees(month)).toBe(feesAfterFirstTry);
    expect(month.provider.submissions.length).toBe(submitted + 1);
    expect(month.record()!.payout).toBeDefined();
  });

  it("doesn't withdraw a pool's fees twice when a v3 withdrawal fails partway", async () => {
    await coSign(month, await runStage1(month.ctx, "2026-10"));
    let feesBefore = v3Fees(month);
    // Decline the second v3 withdrawal, after the first has landed
    let v3Withdrawals = 0;
    month.ctx.retry.approve = async (tx) => !(isWithdrawalFrom(tx, month.ctx.v3.poolAddresses[0]) && ++v3Withdrawals == 2);
    await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(/Aborted/);
    expect(v3Fees(month)).toBeLessThan(feesBefore);

    month.ctx.retry.approve = async () => true;
    await runStage2(month.ctx, () => CSV);
    let report = JSON.parse(month.record()!.report!);
    expect(feesBefore - v3Fees(month)).toBe(BigInt(report.payments.protocolFeesNeeded));
  });

  it("keeps what the first stable withdrawals withheld when the step fails partway", async () => {
    let stableWithdrawals = 0;
    month.ctx.retry.approve = async (tx) => !(isWithdrawalFrom(tx, month.ctx.stable.poolAddresses[0]) && ++stableWithdrawals == 2);
    await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(/Aborted/);

    month.ctx.retry.approve = async () => true;
    await runStage1(month.ctx, "2026-10");
    // Both pools' tokens are withheld (at the 1/1 allowance, all of them), so
    // the conversion sells both
    expect(month.record()!.stableWithdrawal!.withheld[STABLE_TOKEN]).toBe(String(2n * STABLE_FEES[2]));
  });

  // The process is killed right after a submission, with the transaction
  // either on chain or still in the mempool, and the stage is run again
  for (const crash of ["crash", "crashPending"] as const) {
    describe(`when killed after submitting (${crash})`, () => {
      // Kill the run after submitting the nth transaction that passes the test
      function killAt(test: (tx: Transaction) => boolean, n: number) {
        let seen = 0;
        month.ctx.retry.approve = async (tx) => {
          if (test(tx) && ++seen == n) {
            month.provider.script = [crash];
          }
          return true;
        };
      }

      it("doesn't withdraw the v3 fees again", async () => {
        await coSign(month, await runStage1(month.ctx, "2026-10"));
        let feesBefore = v3Fees(month);
        killAt((tx) => isWithdrawalFrom(tx, month.ctx.v3.poolAddresses[0]), 2);
        await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(Killed);

        await runStage2(month.ctx, () => CSV);
        let report = JSON.parse(month.record()!.report!);
        expect(feesBefore - v3Fees(month)).toBe(BigInt(report.payments.protocolFeesNeeded));
      });

      it("keeps what the stable withdrawal withheld", async () => {
        killAt((tx) => isWithdrawalFrom(tx, month.ctx.stable.poolAddresses[0]), 2);
        await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(Killed);

        await runStage1(month.ctx, "2026-10");
        expect(month.record()!.stableWithdrawal!.withheld[STABLE_TOKEN]).toBe(String(2n * STABLE_FEES[2]));
      });

      it("records the whole pool stake withdrawal", async () => {
        killAt((tx) => isStakeWithdrawalFrom(tx, month.ctx.poolStakeAddress), 1);
        await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(Killed);

        await runStage1(month.ctx, "2026-10");
        expect(month.record()!.poolStakeWithdrawal!.withdrawn).toBe(POOL_STAKE_REWARDS.toString());
        expect(month.emulator.accounts.get(month.ctx.poolStakeAddress)?.balance).toBe(0n);
      });

      it("converts the stable pool fees once", async () => {
        killAt(placesOrders, 1);
        await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(Killed);

        await runStage1(month.ctx, "2026-10");
        expect(month.scooper.filled.length).toBe(1);
        // The same as a month that wasn't interrupted
        let clean = await makeMonth();
        await runStage1(clean.ctx, "2026-10");
        expect(month.record()!.conversion).toEqual(clean.record()!.conversion);
      });

      it("buys SUNDAE once", async () => {
        await coSign(month, await runStage1(month.ctx, "2026-10"));
        let fills = month.scooper.filled.length;
        killAt(placesOrders, 1);
        await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(Killed);

        await runStage2(month.ctx, () => CSV);
        expect(month.scooper.filled.length).toBe(fills + 1);
      });

      it("doesn't pay out twice", async () => {
        await coSign(month, await runStage1(month.ctx, "2026-10"));
        killAt((tx) => !!tx.auxiliaryData(), 1);
        await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(Killed);

        let payoutId = await runStage2(month.ctx, () => CSV);
        let payouts = month.provider.submissions.filter((tx) => tx.auxiliaryData() && month.provider.landed.has(tx.getId()));
        // A rebuild identical to the pending payout has the same id
        expect([...new Set(payouts.map((tx) => tx.getId()))]).toEqual([payoutId]);
      });
    });
  }

  it("rebuilds a generic stake withdrawal that can no longer land", async () => {
    let stale = await runStage1(month.ctx, "2026-10");
    // An epoch passes before the co-signer submits, and the balance grows
    month.emulator.accounts.set(month.ctx.genericStakeAddress, { balance: GENERIC_REWARDS + 5_000_000n });
    await expect(coSign(month, stale)).rejects.toThrow(/does not match the actual reward balance/);
    await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(/isn't confirmed/);

    await coSign(month, await rebuildGenericStakeWithdrawal(month.ctx));
    await runStage2(month.ctx, () => CSV);
    let report = JSON.parse(month.record()!.report!);
    expect(report.rewards[month.ctx.genericStakeAddress!]).toBe(Number(GENERIC_REWARDS + 5_000_000n));
  });

  it("won't rebuild a generic stake withdrawal that landed", async () => {
    await coSign(month, await runStage1(month.ctx, "2026-10"));
    await expect(rebuildGenericStakeWithdrawal(month.ctx)).rejects.toThrow(/landed/);
  });

  it("signs and submits the generic stake withdrawal itself when it has the stake key", async () => {
    month.ctx.stakeKey = month.stakeKey;
    // Nothing is left for the co-signer
    expect(await runStage1(month.ctx, "2026-10")).toBeUndefined();
    let generic = month.record()!.genericStakeWithdrawal!;
    expect(generic.submitted).toBe(true);
    expect(month.emulator.accounts.get(month.ctx.genericStakeAddress!)?.balance).toBe(0n);
    expect(month.provider.submissions.some((tx) => tx.getId() == generic.txId)).toBe(true);

    await runStage2(month.ctx, () => CSV);
    let record = month.record()!;
    expect(record.genericStakeConfirmed).toEqual({ txId: generic.txId });
    expect(JSON.parse(record.report!).rewards[month.ctx.genericStakeAddress!]).toBe(Number(GENERIC_REWARDS));
    await expect(rebuildGenericStakeWithdrawal(month.ctx)).rejects.toThrow(/already confirmed/);
  });

  it("finishes a generic stake withdrawal it submitted rather than starting another", async () => {
    month.ctx.stakeKey = month.stakeKey;
    await runStage1(month.ctx, "2026-10");
    let txId = month.record()!.genericStakeWithdrawal!.txId;
    let submitted = month.provider.submissions.length;
    // As if the run stopped after submitting the withdrawal but before
    // recording it; the balance is gone, so a fresh withdrawal would fail
    delete month.record()!.genericStakeWithdrawal;

    expect(await runStage1(month.ctx, "2026-10")).toBeUndefined();
    expect(month.provider.submissions.length).toBe(submitted);
    expect(month.record()!.genericStakeWithdrawal).toMatchObject({ txId, withdrawn: GENERIC_REWARDS.toString(), submitted: true });
  });

  it("won't take a stake key that isn't the generic stake address's", async () => {
    await checkStakeKey(month.stakeKey, month.ctx.genericStakeAddress);
    let other = Core.Ed25519PrivateKey.fromNormalBytes(crypto.randomBytes(32));
    await expect(checkStakeKey(other, month.ctx.genericStakeAddress)).rejects.toThrow(/isn't the key of/);
    await expect(checkStakeKey(month.stakeKey, undefined)).rejects.toThrow(/no genericStakeAddress/);
  });

  it("won't start stage 2 before stage 1 is finished", async () => {
    await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(/Stage 1 isn't finished/);

    // Stage 1 stops at the conversion, when the scooper doesn't fill its order
    month.scooper.delayScoops = 100;
    await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(/settled/);
    await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(/missing conversion, poolStakeWithdrawal, genericStakeWithdrawal/);
  });

  it("goes straight from stage 1 to stage 2 with no generic stake address", async () => {
    month.ctx.genericStakeAddress = undefined;
    expect(await runStage1(month.ctx, "2026-10")).toBeUndefined();
    await runStage2(month.ctx, () => CSV);

    let record = month.record()!;
    expect(record.genericStakeWithdrawal).toBeUndefined();
    expect(record.genericStakeConfirmed).toBeUndefined();
    expect(JSON.parse(record.report!).rewards).toEqual({
      [month.ctx.poolStakeAddress]: Number(POOL_STAKE_REWARDS - 2_000_000n),
    });
    await expect(rebuildGenericStakeWithdrawal(month.ctx)).rejects.toThrow(/no generic stake address/);
  });

  it("won't withdraw stable pool fees it has no pool to convert", async () => {
    delete month.ctx.preferredPools[STABLE_TOKEN];
    await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(/No preferred pool to convert (ab)+7553444d/);
    // Only the change was made
    expect(month.provider.submissions.length).toBe(1);
    expect(month.record()!.stableWithdrawal).toBeUndefined();
  });

  it("won't run with a treasury allowance under 1/1", async () => {
    setTreasuryAllowance(month.emulator, 1n, 10n);
    await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(/treasury allowance is 1\/10/);
    expect(month.provider.submissions.length).toBe(0);

    // Nor carry on into stage 2 if the allowance changes between stages
    setTreasuryAllowance(month.emulator, 1n, 1n);
    await coSign(month, await runStage1(month.ctx, "2026-10"));
    let submitted = month.provider.submissions.length;
    setTreasuryAllowance(month.emulator, 1n, 10n);
    await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(/treasury allowance is 1\/10/);
    expect(month.provider.submissions.length).toBe(submitted);
  });

  it("runs at a partial allowance when told to, paying out only what reached the wallet", async () => {
    setTreasuryAllowance(month.emulator, 1n, 10n);
    month.ctx.allowPartialAllowance = true;
    await runMonth(month);

    let record = month.record()!;
    expect(record.payout).toBeDefined();
    // The treasury took most of the pool stake rewards, and the report counts
    // the rest
    let report = JSON.parse(record.report!);
    expect(BigInt(report.rewards[month.ctx.poolStakeAddress])).toBe(BigInt(record.poolStakeWithdrawal!.withheld));
    expect(BigInt(record.poolStakeWithdrawal!.withheld)).toBeLessThan(POOL_STAKE_REWARDS / 5n);
  });

  it("leaves the pool stake rewards alone when told to, counting them as zero", async () => {
    month.ctx.skipPoolStakeWithdrawal = true;
    await runMonth(month);

    let record = month.record()!;
    expect(record.payout).toBeDefined();
    expect(record.poolStakeWithdrawal).toEqual({ withdrawn: "0", withheld: "0" });
    expect(month.emulator.accounts.get(month.ctx.poolStakeAddress)?.balance).toBe(POOL_STAKE_REWARDS);
    expect(JSON.parse(record.report!).rewards[month.ctx.poolStakeAddress]).toBe(0);
  });

  it("won't skip a pool stake withdrawal an earlier run submitted", async () => {
    // As if the first run stopped after submitting the pool stake withdrawal
    // but before recording it
    await runStage1(month.ctx, "2026-10");
    expect(month.record()!.journal?.["poolStakeWithdrawal/0"]).toBeDefined();
    delete month.record()!.poolStakeWithdrawal;

    month.ctx.skipPoolStakeWithdrawal = true;
    await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(/can't be skipped/);
    expect(month.record()!.poolStakeWithdrawal).toBeUndefined();
  });

  it("won't continue another month's run", async () => {
    await runStage1(month.ctx, "2026-10");
    await expect(runStage1(month.ctx, "2026-11")).rejects.toThrow(/for 2026-10, not 2026-11/);
  });

  it("won't continue another network's run", async () => {
    let genericTx = await runStage1(month.ctx, "2026-10");
    let submitted = month.provider.submissions.length;
    month.ctx.network = "mainnet";
    await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(/for preview, not mainnet/);
    await coSign(month, genericTx);
    await expect(runStage2(month.ctx, () => CSV)).rejects.toThrow(/for preview, not mainnet/);
    await expect(rebuildGenericStakeWithdrawal(month.ctx)).rejects.toThrow(/for preview, not mainnet/);
    // Only the co-signer's submission
    expect(month.provider.submissions.length).toBe(submitted + 1);
  });

  it("won't continue a run whose record doesn't say its network", async () => {
    // As written before records said their network
    await month.ctx.store.write("run.json", { month: "2026-10", makeChange: { txId: "00".repeat(32) } } as any);
    await expect(runStage1(month.ctx, "2026-10")).rejects.toThrow(/for an unknown network, not preview/);
  });
});

// Approves every transaction except the one at the given position, and keeps
// track of what it approved
function auditedApprover(declineAt = Infinity) {
  let audit = {
    calls: 0,
    approved: new Set<string>(),
    declined: undefined as string | undefined,
    approve: async (tx: Transaction) => {
      if (audit.calls++ == declineAt) {
        audit.declined = tx.getId();
        return false;
      }
      audit.approved.add(tx.getId());
      return true;
    },
  };
  return audit;
}

// Submissions other than the co-signer's
function pipelineSubmissions(month: Month): string[] {
  let generic = month.record()?.genericStakeWithdrawal?.txId;
  return month.provider.submissions.map((tx) => tx.getId()).filter((id) => id != generic);
}

describe("approval", () => {
  it("is given for every transaction the run submits", async () => {
    let month = await makeMonth();
    let audit = auditedApprover();
    month.ctx.retry.approve = audit.approve;
    await runMonth(month);

    let submitted = pipelineSubmissions(month);
    expect(submitted.length).toBeGreaterThan(0);
    expect(submitted.filter((id) => !audit.approved.has(id))).toEqual([]);
  });

  it("when withheld, stops the run before that transaction or any later one is submitted", async () => {
    // How many transactions a whole run asks to approve
    let full = await makeMonth();
    let fullAudit = auditedApprover();
    full.ctx.retry.approve = fullAudit.approve;
    await runMonth(full);
    // Each step asks at least once
    expect(fullAudit.calls).toBeGreaterThanOrEqual(7);

    for (let declineAt = 0; declineAt < fullAudit.calls; declineAt++) {
      let month = await makeMonth();
      let audit = auditedApprover(declineAt);
      month.ctx.retry.approve = audit.approve;
      await expect(runMonth(month)).rejects.toThrow(/Aborted/);

      // Only what was approved before the declined transaction went out
      expect(audit.declined).toBeDefined();
      expect(pipelineSubmissions(month)).toEqual([...audit.approved]);
      expect(audit.calls).toBe(declineAt + 1);
    }
  // A whole run per approval
  }, 120_000);
});
