import * as rl from "node:readline/promises";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import { mkdir } from "node:fs/promises";
import * as readline from "node:readline/promises";
import { stdin, stdout } from "node:process";
import {
  Address,
  CborSet,
  Datum,
  DatumKind,
  Ed25519PrivateNormalKeyHex,
  Ed25519PrivateKey,
  Hash28ByteBase16,
  Hash32ByteBase16,
  HexBlob,
  NetworkId,
  PlutusData,
  PlutusV2Script,
  PlutusV3Script,
  Script,
  Transaction,
  TransactionId,
  TransactionInput,
  TransactionOutput,
  TransactionWitnessSet,
  Value,
  VkeyWitness,
} from "@blaze-cardano/core";
import { ColdWallet, HotSingleWallet, Core, Blaze, Blockfrost, Provider, Wallet } from "@blaze-cardano/sdk";
import { TxBuilder } from "@blaze-cardano/tx";
import { Emulator, EmulatorProvider } from "@blaze-cardano/emulator";
import { Ed25519KeyHash } from "@cardano-sdk/crypto";
import * as ed from "@noble/ed25519";
import {
  decoder,
  decodeNewFees,
  decodeNewFeeManager,
  decodePoolDatum,
  decodeSettingsDatum,
  decodeStablePoolDatum,
  multisigFromJson,
  encoder,
  withEncoder,
  withEncoderHex,
  encodePoolDatum,
  encodePoolSpendRedeemer,
  encodePoolManageRedeemer,
  encodeConvenienceFeeManagerRedeemer,
  encodeNewFees,
  encodeNewFeeManager,
  encodeSettingsDatum,
  encodeStablePoolDatum,
  encodeStablePoolManageRedeemer,
  encodeStablePoolSpendRedeemer,
  assetClassIsAda,
  type AssetClass,
  assetClassToAssetId,
  newAddress,
  MultisigSignature,
  Address as CodecAddress,
  NewFees,
  NewFeeManager,
  ConvenienceFeeManagerRedeemerUpdateFee,
  ConvenienceFeeManagerRedeemerUpdateFeeManager,
  PoolDatum,
  StablePoolDatum,
  SettingsDatum,
  AssetPair,
} from "./codec.ts";
import {
  fromHex,
  stringify,
} from "./util.ts";
import { buildReport, parseScooperCsv, reportToJson } from "./report.ts";
import { applyConfig, readConfig } from "./config.ts";

import minimist from "minimist";

import type { IPoolData as PoolData } from "@sundaeswap/core";
import { EContractVersion, EDatumType, QueryProviderSundaeSwap, SundaeSDK, DatumBuilderV3, SwapConfig, ESwapType } from "@sundaeswap/core";
import { AssetAmount } from "@sundaeswap/asset";

export interface RunStore {
  read(path: string): Promise<string | undefined>,
  write(path: string, content: string): Promise<void>,
  readJSON(path: string): Promise<any | undefined>,
  writeJSON(path: string, record: any): Promise<void>,
  // secretName may be a file path or an AWS secret identifier depending on
  // implementation
  readSecret(secretName: string): Promise<string | undefined>,
}

export function fileRunStore(): RunStore {
  return {
    read: async (path) => fs.existsSync(path) ? fs.readFileSync(path, "utf8") : undefined,
    write: async (path, content) => fs.writeFileSync(path, content),
    readJSON: async (path) => fs.existsSync(path) ? JSON.parse(fs.readFileSync(path, "utf8")) : undefined,
    writeJSON: async (path, record) => fs.writeFileSync(path, JSON.stringify(record, null, 2) + "\n"),
    readSecret: async (path) => fs.existsSync(path) ? fs.readFileSync(path, "utf8") : undefined,
  };
}

const delay = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

function valueIsZero(v: Value) {
  let coreValue = v.toCore();
  if (coreValue.assets) {
    for (let [assetId, amount] of coreValue.assets) {
      if (amount != 0n) {
        return false;
      }
    }
  }
  return coreValue.coins == 0n;
}

// Looks up the rewards withdrawable from a stake address. A withdrawal must
// take exactly this amount.
export type RewardBalance = (stakeAddress: Core.RewardAccount) => Promise<bigint>;

export async function blockfrostRewardBalance(store: RunStore, blockfrostKeyFile: string, mainnet: boolean): Promise<RewardBalance> {
  if (!blockfrostKeyFile) {
    throw new Error("Missing blockfrost key path");
  }
  let projectId = await store.readSecret(blockfrostKeyFile);
  if (projectId === undefined) {
    throw new Error(`blockfrost key not found: ${blockfrostKeyFile}`);
  }

  let network = mainnet ? "cardano-mainnet" : "cardano-preview";
  return async (stakeAddress) => {
    const response = await fetch(`https://${network}.blockfrost.io/api/v0/accounts/${stakeAddress}`, {
      headers: { "project_id": projectId },
    });
    if (!response.ok) {
      throw new Error(`Couldn't look up the rewards at ${stakeAddress}: ${response.status} ${await response.text()}`);
    }
    return BigInt((await response.json())["withdrawable_amount"]);
  };
}

async function prompt(s: string): Promise<string> {
  const rl = readline.createInterface({ input: stdin, output: stdout });
  let answer = await rl.question(s + ' ');
  rl.close();
  return answer;
}

function envelope(txBytes: string) {
  return `{
  "type": "Witnessed Tx ConwayEra",
  "description": "Ledger Cddl Format",
  "cborHex": "${txBytes}"
}`;
}

function hexEncode(s: string): string {
  return Buffer.from(s, "utf8").toString("hex");
}

function hexEncodeBuffer(b: Buffer): string {
  return b.toString("hex");
}

async function findSettings(provider: Provider, settingsAddress: Address, settingsPolicyId: string): Promise<Core.TransactionUnspentOutput> {
  let settingsUtxos: Core.TransactionUnspentOutput[] = await provider.getUnspentOutputs(settingsAddress);
  for (let settingsUtxo of settingsUtxos) {
    let assetId = Core.AssetId(settingsPolicyId + hexEncode("settings"));
    let ma = settingsUtxo.output().amount().multiasset();
    if (ma == undefined) {
      continue;
    }
    if (ma.get(assetId) == 1n) {
      return settingsUtxo;
    }
  }
  throw new Error("findSettings: Couldn't find a UTxO with the settings NFT at the settings address.");
}

// The protocol settings, from the v3 blueprint's settings script (the stable
// pools share them)
export async function readSettingsDatum(provider: Provider, blueprint: Blueprint): Promise<SettingsDatum> {
  const settingsAddress = new Core.Address({
    type: Core.AddressType.EnterpriseScript,
    networkId: provider.network,
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(blueprint.settingsSpend.hash),
    },
  });
  const settings = await findSettings(provider, settingsAddress, blueprint.settingsSpend.hash);
  let settingsDatumCbor = settings.output().datum()?.asInlineData()?.toCbor();
  if (!settingsDatumCbor) {
    throw new Error("Couldn't get settings datum");
  }
  return decodeSettingsDatum(decoder(fromHex(settingsDatumCbor)));
}

async function findPoolByIdent(provider: Provider, poolAddress: Core.Address, poolIdent: string): Promise<Core.TransactionUnspentOutput> {
  let pool = null;
  // the pool policy is the same as the spending validator hash
  let poolPolicy = poolAddress.getProps().paymentPart?.hash;
  if (!poolPolicy) {
    throw new Error("Couldn't get pool policy");
  }
  let poolNft = poolPolicy + "000de140" + poolIdent;
  let poolNftAssetId = Core.AssetId(poolNft);
  let knownPool = await provider.getUnspentOutputByNFT(poolNftAssetId);
  if (knownPool) {
    let datum = knownPool.output().datum();
    if (!datum) {
      throw new Error("invalid datum");
    }
    let datumCbor = (datum.toCore() as any).cbor;
    let pd = decodePoolDatum(decoder(fromHex(datumCbor)));
    //console.log(pd.identifier.toString('hex'));
    if (pd.identifier.toString('hex') == poolIdent) {
      //console.log("found pool");
      pool = knownPool;
    }
  }
  if (!pool) {
    throw new Error(`Couldn't find pool with ident: ${poolIdent}`);
  }
  return pool;
}

export async function findStablePoolByIdent(provider: Provider, poolAddress: Core.Address, poolIdent: string): Promise<Core.TransactionUnspentOutput> {
  let pool = null;
  let poolPolicy = poolAddress.getProps().paymentPart?.hash;
  if (!poolPolicy) {
    throw new Error("Couldn't get pool policy");
  }
  let poolNft = poolPolicy + "000de140" + poolIdent;
  let poolNftAssetId = Core.AssetId(poolNft);
  let knownPool = await provider.getUnspentOutputByNFT(poolNftAssetId);
  if (knownPool) {
    let datum = knownPool.output().datum();
    if (!datum) {
      throw new Error("invalid datum");
    }
    let datumInline = datum.asInlineData();
    if (!datumInline) {
      throw new Error("expected inline datum on stable pool");
    }
    let datumCbor = datumInline.toCbor();
    let pd = decodeStablePoolDatum(decoder(fromHex(datumCbor)));
    if (pd.identifier.toString('hex') == poolIdent) {
      pool = knownPool;
    }
  }
  if (!pool) {
    throw new Error(`Couldn't find stable pool with ident: ${poolIdent}`);
  }
  return pool;
}

// Find a change utxo in the wallet having at least the given amount
async function findChange(provider: Provider, address: Core.Address, amount: bigint): Promise<Core.TransactionUnspentOutput> {
  const utxos: Core.TransactionUnspentOutput[] = await provider.getUnspentOutputs(address);
  for (const utxo of utxos) {
    // Skip utxos with assets
    let ma = utxo.output().amount().multiasset();
    if (ma != undefined && ma.size > 0) {
      continue;
    }
    // Skip utxos with scripts
    if (utxo.output().scriptRef()) {
      continue;
    }
    // Skip utxos with datums
    if (utxo.output().datum()) {
      continue;
    }
    if (utxo.output().amount().coin() >= amount) {
      return utxo;
    }
  }
  throw new Error(`Couldn't find a change utxo with ${amount} lovelace`);
}

// Collect many change utxos each having a minimum amount
async function findChangeMany(provider: Provider, address: Core.Address, amount: bigint, count: bigint, exclude: Core.TransactionUnspentOutput[] = []): Promise<Core.TransactionUnspentOutput[]> {
  const utxos = await provider.getUnspentOutputs(address);
  let change = [];
  for (const utxo of utxos) {
    if (exclude.some((e) => e.input().toCbor() == utxo.input().toCbor())) {
      continue;
    }
    // Skip utxos with assets
    let ma = utxo.output().amount().multiasset();
    if (ma != undefined && ma.size > 0) {
      continue;
    }
    // Skip utxos with scripts
    if (utxo.output().scriptRef()) {
      continue;
    }
    // Skip utxos with datums
    if (utxo.output().datum()) {
      continue;
    }
    if (utxo.output().amount().coin() >= amount) {
      change.push(utxo);
      if (change.length >= count) {
        break;
      }
    }
  }
  if (change.length < count) {
    throw new Error(`Couldn't find enough change utxos: ${change.length}/${count}`);
  }
  return change;
}

export class Multiasset {
  ma: Map<string, bigint>;
  
  public constructor() {
    this.ma = new Map();
  }

  public isEmpty() {
    return this.ma.size == 0;
  }
  
  public get(a: string) {
    let q = this.ma.get(a);
    if (q) {
      return q;
    } else {
      return 0n;
    }
  }

  // cardano-js-sdk assetId is "normalized" i.e. the concatenation of the hex
  // policy id and the hex asset name without a dot separator. so we use the same
  // convention
  public normalizeAsset(value: string): string {
    const normalizedValue = value.split('.').join('');
    if (normalizedValue.length > 0 && !/^[\da-f]+$/i.test(normalizedValue)) {
      throw new Error('normalizeAsset: expected hex string');
    }
    if (normalizedValue.length % 2 != 0) {
      throw new Error('normalizeAsset: odd length of asset');
    }
    if (normalizedValue.length > 120) throw new Error('normalizeAsset: asset longer than 120');
    if (normalizedValue.length < 56) throw new Error('normalizeAsset: asset shorter than 56');
    return normalizedValue;
  }

  public addAsset(aRaw: string, amount: bigint) {
    let a = "";
    if (aRaw != "" && aRaw != "ada.lovelace") {
      a = this.normalizeAsset(aRaw);
    }
    let q = this.ma.get(a);
    if (q) {
      this.ma.set(a, q + amount);
    } else {
      this.ma.set(a, amount);
    }
  }

  public contains(ma: Multiasset) {
    for (const [otherAsset, otherQuantity] of ma) {
      if (this.get(otherAsset) < otherQuantity) {
        return false;
      }
    }
    return true;
  }

  public addMultiasset(ma: Multiasset) {
    for (const [otherAsset, otherQuantity] of ma) {
      this.addAsset(otherAsset, otherQuantity);
    }
  }

  public unwrap(): [bigint, Map<Core.AssetId, bigint>] {
    let coin = 0n;
    let result = new Map<Core.AssetId, bigint>();
    for (const [k, v] of this.ma) {
      if (k == "") {
        coin = v;
      } else {
        let assetId = Core.AssetId(k);
        result.set(assetId, v);
      }
    }
    return [coin, result];
  }

  public toJSON(): string {
    let [coin, ma] = this.unwrap();
    let obj: Record<string, string> = { "": String(coin) };
    for (let [asset, quantity] of ma) {
      obj[asset] = String(quantity);
    }
    return JSON.stringify(obj);
  }

  public static fromJSON(s: string): Multiasset {
    let ret = new Multiasset();
    let o = JSON.parse(s);
    if (typeof(o) != "object") {
      throw new Error("expected object");
    }
    for (let [asset, quantity] of Object.entries(o)) {
      ret.addAsset(asset, BigInt(quantity as string));
    }
    return ret;
  }

  public addCardanoSdkValue(value: Core.Value) {
    this.addAsset("", value.coin());
    let ma = value.multiasset();
    if (!ma) {
      return;
    }
    for (let [assetId, amount] of ma) {
      this.addAsset(assetId, amount);
    }
  }

  public toCoreValue(): Core.Value {
    let [coin, ma] = this.unwrap();
    let output = new Core.Value(coin);
    output.setMultiasset(ma);
    return output;
  }

  *[Symbol.iterator](): Generator<[string, bigint]> {
    yield* this.ma;
  }
}

// Collect utxos in the wallet containing the supplied asset until the amount is
// met. Utxos whose only native asset is the one supplied are preferred, but
// utxos with other native assets are used if needed (the extraneous assets are
// returned as change). Utxos in `used` are skipped, and the chosen utxos are
// added to it, so that repeated calls choose disjoint utxos. Utxos with datums
// are skipped unless the datum is an inline bytestring in `allowedDatums` (hex),
// e.g. the payout of a swap order we placed.
async function collectChangeSingleAsset(provider: Provider, address: Core.Address, asset: string, amount: bigint, used: Set<string> = new Set(), allowedDatums: Set<string> = new Set()): Promise<Core.TransactionUnspentOutput[]> {
  let utxos = await provider.getUnspentOutputs(address);
  utxos = utxos.filter(utxo => {
    // Skip utxos that do not contain our desired asset
    let ma = utxo.output().amount().multiasset();
    if (!ma || !ma.get(asset)) {
      return false;
    }
    // Skip utxos with scripts
    if (utxo.output().scriptRef()) {
      return false;
    }
    // Skip utxos with datums, other than explicitly allowed ones
    let datum = utxo.output().datum();
    if (datum) {
      let bytes = datum.asInlineData()?.asBoundedBytes();
      if (!bytes || !allowedDatums.has(bytes.toHex())) {
        return false;
      }
    }
    return !used.has(txref(utxo));
  });
  let byAmount = compareUtxoByAsset(Core.AssetId(asset));
  utxos.sort((a, b) => {
    let aSingle = a.output().amount().multiasset()!.size == 1;
    let bSingle = b.output().amount().multiasset()!.size == 1;
    if (aSingle != bSingle) {
      return aSingle ? -1 : 1;
    }
    return byAmount(a, b);
  });
  let change = [];
  let sum = 0n;
  for (const utxo of utxos) {
    used.add(txref(utxo));
    change.push(utxo);
    sum += utxo.output().amount().multiasset()?.get(Core.AssetId(asset)) ?? 0n;
    if (sum >= amount) {
      return change;
    }
  }
  throw new Error(`Couldn't find enough change: want ${amount} but only ${sum} is available from among ${change.length} eligible change utxos`);
}

// Collect all available (non-script, non-datum) change utxos in the wallet
// until the total value meets the supplied multiasset value. The resulting
// change set may contain extraneous assets. Tries to optimize somewhat by
// picking the largest available utxos for each needed asset.
//
// With allowOrderPayouts, utxos whose datum is an inline bytestring are also
// collected: the payouts of our swap orders, which carry the order's
// identifier. Only do this once no orders are waiting to settle, since
// settleOrders finds a settled order by its payout.
export async function collectChangeMa(provider: Provider, address: Core.Address, multiasset: Multiasset, allowOrderPayouts: boolean = false): Promise<Core.TransactionUnspentOutput[]> {
  let utxos = await provider.getUnspentOutputs(address);
  let change = new Set<Core.TransactionUnspentOutput>();
  let utxosByAsset: Map<string, Core.TransactionUnspentOutput[]> = new Map();
  // For each asset that we want, make a copy of our utxo list in descending order of quantity of that asset
  for (const [asset] of multiasset) {
    let utxosCopy = [...utxos];
    utxosCopy.sort(compareUtxoByAsset(asset == "" ? null : Core.AssetId(asset)));
    utxosByAsset.set(asset, utxosCopy);
  }
  // For each asset that we want, add utxos in order from most to least until
  // we have enough of that asset
  let have: Multiasset = new Multiasset();
  for (const [asset, need] of multiasset) {
    if (need == 0n) {
      continue;
    }
    for (const utxo of utxosByAsset.get(asset)!) {
      // Skip utxos with scripts
      if (utxo.output().scriptRef()) {
        continue;
      }
      // Skip utxos with datums, except order payouts if they're allowed
      let datum = utxo.output().datum();
      if (datum && !(allowOrderPayouts && datum.asInlineData()?.asBoundedBytes())) {
        continue;
      }
      if (change.has(utxo)) {
        continue;
      }

      if (asset == "") {
        have.addAsset(asset, utxo.output().amount().coin());
        for (const [asset, quantity] of utxo.output().amount().multiasset() ?? []) {
          have.addAsset(asset, quantity);
        }
        change.add(utxo);
      } else if (utxo.output().amount().multiasset()?.get(Core.AssetId(asset))) {
        for (const [asset, quantity] of utxo.output().amount().multiasset()!) {
          have.addAsset(asset, quantity);
        }
        change.add(utxo);
      }

      if (have.get(asset) >= need) {
        break;
      }
    }
    if (have.get(asset) < need) {
      throw new Error(`Couldn't find enough change: want ${need} of asset '${asset}' but only ${have.get(asset)} is available from among ${change.size} eligible change utxos`);
    }
  }
  return [...change];
}

async function collectChangeAllowingAssets(provider: Provider, address: Core.Address, amount: bigint): Promise<Core.TransactionUnspentOutput[]> {
  let utxos = await provider.getUnspentOutputs(address);
  let change = [];
  let sum = 0n;
  utxos.sort(compareUtxo);
  for (const utxo of utxos) {
    // Skip utxos with scripts
    if (utxo.output().scriptRef()) {
      continue;
    }
    // Skip utxos with datums
    if (utxo.output().datum()) {
      continue;
    }
    change.push(utxo);
    sum += utxo.output().amount().coin();
    if (sum >= amount) {
      return change;
    }
  }
  throw new Error(`Couldn't find enough change: want ${amount} but only ${sum} is available from among ${change.length} eligible change utxos`);
}

function compareUtxoByAsset(asset: Core.AssetId | null) {
  return function(a: Core.TransactionUnspentOutput, b: Core.TransactionUnspentOutput): number {
    let amountA = asset ? a.output().amount().multiasset()?.get(asset) ?? 0n : a.output().amount().coin();
    let amountB = asset ? b.output().amount().multiasset()?.get(asset) ?? 0n : b.output().amount().coin();
    if (amountA > amountB) {
      return -1;
    } else if (amountA < amountB ){
      return 1;
    } else {
      return 0;
    }
  };
}

function compareUtxo(a: Core.TransactionUnspentOutput, b: Core.TransactionUnspentOutput): number {
  if (a.input().transactionId() < b.input().transactionId()) {
    return -1;
  } else if (a.input().transactionId() > b.input().transactionId()) {
    return 1;
  } else {
    if (a.input().index() < b.input().index()) {
      return -1;
    } else if (a.input().index() > b.input().index()) {
      return 1;
    } else {
      return 0;
    }
  }
}

export interface BlueprintScript {
  hash: string,
  validator: string,
}

export interface Blueprint {
  settingsSpend: BlueprintScript,
  poolSpend: BlueprintScript,
  poolManage: BlueprintScript,
  poolStake: BlueprintScript,
}

export function decodeBlueprint(blueprint: string): Blueprint {
  let bp: any = {};
  let o = JSON.parse(blueprint);
  for (let v of o.validators) {
    if (v.title.endsWith("settings.spend")) {
      bp.settingsSpend = {
        hash: v.hash,
        validator: v.compiledCode,
      };
    }
    if (v.title.endsWith("pool.spend")) {
      bp.poolSpend = {
        hash: v.hash,
        validator: v.compiledCode,
      };
    }
    if (v.title.endsWith("pool.manage") || v.title.endsWith("pool.manage.else")) {
      bp.poolManage = {
        hash: v.hash,
        validator: v.compiledCode,
      };
    }
    if (v.title.endsWith("pool_stake.stake") || v.title.endsWith("pool_stake.else")) {
      bp.poolStake = {
        hash: v.hash,
        validator: v.compiledCode,
      };
    }
  }
  return bp as Blueprint;
}

async function buildUpdateFeeManager(args: any): Promise<Core.Transaction> {
  let { blaze, provider } = await setupBlaze(args);

  let bp = decodeBlueprint(fs.readFileSync(args.blueprint, "utf8"));
  let poolAddress = Core.addressFromBech32(args.poolAddress);

  let address = Core.addressFromBech32(args.address);

  let poolIdent = args.poolIdent;
  let pool = await findPoolByIdent(provider, poolAddress, poolIdent);

  if (!pool) {
    throw new Error("can't find pool");
  }

  let poolDatum = pool.output().datum();

  if (!poolDatum) {
    throw new Error("no pool datum");
  }

  // Update pool datum in output
  let pd = poolDatum.asInlineData();
  if (!pd) {
    throw new Error("pool datum is not inline");
  }
  let poolDatumDecoded = decodePoolDatum(decoder(fromHex(pd.toCbor())));
  if (args.updateFees) {
    poolDatumDecoded.askFees = BigInt(args.askFee);
    poolDatumDecoded.bidFees = BigInt(args.bidFee);
  } else if (args.updateFeeManager) {
    poolDatumDecoded.feeManager = JSON.parse(args.feeManager);
  }
  let newPoolDatum = PlutusData.fromCbor(HexBlob(withEncoderHex(encodePoolDatum, poolDatumDecoded)));

  let myChange = await findChange(provider, address, 20_000_000n);

  if (!myChange) {
    throw new Error("can't find change");
  }

  let inputs = [myChange, pool];
  inputs.sort(compareUtxo);

  let poolInputIndex = -1n;
  let ix = 0;
  for (let u of inputs) {
    if (u.output().address().toBech32() == poolAddress.toBech32()) {
      poolInputIndex = BigInt(ix);
      break;
    }
    ix += 1;
  }

  if (poolInputIndex == -1n) {
    throw new Error("can't find pool in inputs (impossible)");
  }

  let poolRedeemer = HexBlob(withEncoderHex(encodePoolSpendRedeemer, {
    tag: "Manage",
  }));

  let poolManageRedeemer = HexBlob(withEncoderHex(encodePoolManageRedeemer, {
    tag: "UpdatePoolFees",
    poolInputIndex: poolInputIndex,
  }));

  const poolManageAddress = new Core.Address({
    type: Core.AddressType.RewardScript,
    networkId: provider.network,
    // See https://github.com/input-output-hk/cardano-js-sdk/blob/a1d85a290e9caed7e2c53ed46a0633e84b307458/packages/core/src/Cardano/Address/RewardAddress.ts#L117
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(bp.poolManage.hash),
    },
  });

  const feeManagerAddress = args.feeManagerAddress;
  let feeManagerRedeemer = args.feeManagerRedeemer;

  let referenceData = fs.readFileSync(args.references, "utf8");
  let referenceRefs = [];
  for (let utxoRef of JSON.parse(referenceData)) {
    referenceRefs.push(
      new TransactionInput(
        TransactionId.fromHexBlob(utxoRef.txHash),
        BigInt(utxoRef.index),
      )
    );
  }
  let references = await provider.resolveUnspentOutputs(referenceRefs);

  let feeManagerScriptBytes = fs.readFileSync(args.feeManagerScript, "utf8");
  let feeManagerScript = Script.newPlutusV3Script(
    new PlutusV3Script(HexBlob(feeManagerScriptBytes))
  );

  let poolManageScript = Script.newPlutusV2Script(
    new PlutusV2Script(HexBlob(bp.poolManage.validator))
  );

  let tx = await blaze
    .newTransaction()

    // Spend the pool.
    .addInput(pool, PlutusData.fromCbor(poolRedeemer))

    // Spend pre-selected change (picked before balancing to ensure pool input
    // index is correct).
    .addInput(myChange)

    // Pay the input pool as an output. The amount is unchanged, and the datum
    // is changed according to the update.
    .lockAssets(poolAddress, pool.output().amount(), newPoolDatum as unknown as Datum)

    // Managing the pool requires invoking the pool manage stake validator. The
    // redeemer tells the validator that we want to update the fee manager.
    .addWithdrawal(
      poolManageAddress.toBech32() as Core.RewardAccount,
      BigInt(0),
      PlutusData.fromCbor(poolManageRedeemer)
    )

    // // The confusingly-named sundaeswap "fee manager" validator which is intended
    // // to be used as the multisig "fee manager" field on a pool. Redeemer
    // // specifies the operation to be performed and demonstrates signatures
    // // authorizing that operation on behalf of the 'owner'.
    .addWithdrawal(
      feeManagerAddress,
      BigInt(0),
      PlutusData.fromCbor(feeManagerRedeemer)
    )

    .useCoinSelector((inputs, dearth) => {
      return {
        selectedInputs: [],
        selectedValue: new Value(0n),
        inputs: [],
        leftoverInputs: [],
      }
    })

  for (let reference of references) {
    tx = tx.addReferenceInput(reference);
  }

  tx = tx.provideScript(poolManageScript);
  tx = tx.provideScript(feeManagerScript);

  // No signers are required since the pool's fee manager is just a stake validator.
  let completed = await tx.complete();
  return completed;
}

interface Signature {
  verificationKey: Buffer,
  signature: Buffer,
}

function parseSignatures(signatures: string): Signature[] {
  let result = [];
  let o = JSON.parse(signatures);
  for (let item of o) {
    if (!item.length || item.length != 2) {
      throw new Error(`invalid signatures object: ${signatures}`);
    }
    let key = fromHex(item[0]);
    let sig = fromHex(item[1]);
    result.push({
      verificationKey: key,
      signature: sig,
    });
  }
  return result;
}

export function prepareUpdate(argv: any) {
  if (argv.updateFees) {
    let updateObject: NewFees = {
      validRange: {
        lowerBound: { boundType: { tag: "NegativeInfinity" }, isInclusive: true },
        upperBound: { boundType: { tag: "PositiveInfinity" }, isInclusive: true },
      },
      newBidFees: BigInt(argv.newBidFees),
      newAskFees: BigInt(argv.newAskFees),
    };
    console.log(withEncoderHex(encodeNewFees, updateObject));
  } else if (argv.updateManager) {
    let updateObject: NewFeeManager = {
      validRange: {
        lowerBound: { boundType: { tag: "NegativeInfinity" }, isInclusive: true },
        upperBound: { boundType: { tag: "PositiveInfinity" }, isInclusive: true },
      },
      feeManager: JSON.parse(argv.feeManager),
    };
    console.log(withEncoderHex(encodeNewFeeManager, updateObject));
  }
}

export async function signMessage(argv: any) {
  const skeyHex = process.env["SKEY_HEX"];
  let key = skeyHex;
  if (key == undefined) {
    throw new Error(`signing key not configured`);
  }
  const signature = await ed.signAsync(argv.message, key);
  console.log("message: " + argv.message);
  console.log("signature: " + Buffer.from(signature).toString('hex'));
}

export async function makeRedeemer(argv: any) {
  if (argv.updateFees) {
    let updateObject = decodeNewFees(decoder(fromHex(argv.updateObject)));
    let signatures = parseSignatures(argv.signatures);
    let redeemer: ConvenienceFeeManagerRedeemerUpdateFee = {
      tag: "UpdateFee",
      newFees: updateObject,
      signatures: signatures,
    };
    console.log("redeemer: " + withEncoderHex(encodeConvenienceFeeManagerRedeemer, redeemer));
    let allValid = true;
    for (let item of signatures) {
      const isValid = await ed.verifyAsync(item.signature, argv.updateObject, item.verificationKey);
      if (!isValid) {
        console.log(`invalid signature: key ${item.verificationKey}`);
      }
    }
    if (allValid) {
      console.log("all signatures are valid");
    }
  } else if (argv.updateManager) {
    let updateObject = decodeNewFeeManager(decoder(fromHex(argv.updateObject)));
    let signatures = parseSignatures(argv.signatures);
    let redeemer: ConvenienceFeeManagerRedeemerUpdateFeeManager = {
      tag: "UpdateFeeManager",
      newFeeManager: updateObject,
      signatures: signatures,
    };
    console.log("redeemer: " + withEncoderHex(encodeConvenienceFeeManagerRedeemer, redeemer));
    let allValid = true;
    for (let item of signatures) {
      const isValid = await ed.verifyAsync(item.signature, argv.updateObject, item.verificationKey);
      if (!isValid) {
        console.log(`invalid signature: key ${item.verificationKey}`);
      }
    }
    if (allValid) {
      console.log("all signatures are valid");
    }
  }
}

export async function updateFeeManager(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let completed = await buildUpdateFeeManager(argv);
  if (argv.submit) {
    let signed = await blaze.signTransaction(completed);
    console.log(`Signed...`);
    let hash = await blaze.submitTransaction(completed);
    console.log(`Submitted (${hash})...`);
    let confirmed = await provider.awaitTransactionConfirmation(hash, 60_000);
    if (confirmed) {
      console.log("Confirmed");
    } else {
      console.log("Couldn't confirm submission");
    }
  } else {
    console.log(`Please sign and submit this transaction: ${completed.toCbor()}`);
  }
}

export async function updatePoolStakeCredential(args: any, pool: Core.TransactionUnspentOutput, change: Core.TransactionUnspentOutput) {
  let { blaze, provider } = await setupBlaze(args);
  let bp = decodeBlueprint(fs.readFileSync(args.blueprint, "utf8"));
  let poolAddress = pool.output().address();

  let address = Core.addressFromBech32(args.address);

  let poolDatum = pool.output().datum()?.asInlineData();
  if (!poolDatum) {
    throw new Error("No pool datum");
  }

  const poolManageAddress = new Core.Address({
    type: Core.AddressType.RewardScript,
    networkId: provider.network,
    // See https://github.com/input-output-hk/cardano-js-sdk/blob/a1d85a290e9caed7e2c53ed46a0633e84b307458/packages/core/src/Cardano/Address/RewardAddress.ts#L117
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(bp.poolManage.hash),
    },
  });

  let poolManageScript = Script.newPlutusV2Script(
    new PlutusV2Script(HexBlob(bp.poolManage.validator))
  );

  let referenceData = fs.readFileSync(args.references, "utf8");
  let referenceRefs = [];
  for (let utxoRef of JSON.parse(referenceData)) {
    referenceRefs.push(
      new TransactionInput(
        TransactionId.fromHexBlob(utxoRef.txHash),
        BigInt(utxoRef.index),
      )
    );
  }
  let references: Core.TransactionUnspentOutput[] = [];
  if (referenceRefs.length > 0) {
    references = await provider.resolveUnspentOutputs(referenceRefs);
  }

  let inputs = [change, pool];
  inputs.sort(compareUtxo);

  let poolInputIndex = -1n;
  let ix = 0;
  for (let u of inputs) {
    if (u.output().address().toBech32() == poolAddress.toBech32()) {
      poolInputIndex = BigInt(ix);
      break;
    }
    ix += 1;
  }

  if (poolInputIndex == -1n) {
    throw new Error("can't find pool in inputs (impossible)");
  }

  let poolRedeemer = HexBlob(withEncoderHex(encodePoolSpendRedeemer, {
    tag: "Manage",
  }));

  let poolManageRedeemer = HexBlob(withEncoderHex(encodePoolManageRedeemer, {
    tag: "WithdrawFees",
    amount: 0n,
    treasuryOutput: 1n,
    poolInput: poolInputIndex,
  }));

  let treasuryDatum = PlutusData.fromCbor(HexBlob("d87980"));
  let treasuryAddress = Core.addressFromBech32(args.treasuryAddress);

  let newPoolAddress = Core.addressFromBech32(args.newPoolAddress);

  let tx = await blaze
    .newTransaction()

    // Spend the pool.
    .addInput(pool, PlutusData.fromCbor(poolRedeemer))

    // Spend pre-selected change (selected manually to support chaining).
    .addInput(change)

    // Pay the input pool as an output. The amount is unchanged, and the datum
    // is changed according to the update.
    .lockAssets(newPoolAddress, pool.output().amount(), poolDatum)

    // We have to withdraw fees in order to change the stake credential. We can
    // withdraw 0 fees, but a treasury output must exist, or else the validator
    // will fail.
    .lockAssets(treasuryAddress, new Value(500_000n), treasuryDatum)

    // Managing the pool requires invoking the pool manage stake validator. The
    // redeemer tells the validator that we want to withdraw fees.
    .addWithdrawal(
      poolManageAddress.toBech32() as Core.RewardAccount,
      BigInt(0),
      PlutusData.fromCbor(poolManageRedeemer)
    )

    // This transaction must be signed by the treasury admin
    .addRequiredSigner(args.treasuryAdminPkhHex)

    .useCoinSelector((inputs, dearth) => {
      return {
        selectedInputs: [],
        selectedValue: new Value(0n),
        inputs: [],
        leftoverInputs: [],
      }
    })

  for (let reference of references) {
    tx = tx.addReferenceInput(reference);
  }

  tx = tx.provideScript(poolManageScript);

  let completed = await tx.complete();
  return completed;
}

export async function updateSinglePoolStakeCredential(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let address = Core.addressFromBech32(argv.address);
  let poolAddress = Core.addressFromBech32(argv.poolAddress);

  let pool = null;
  // the pool policy is the same as the spending validator hash
  let poolPolicy = poolAddress.getProps().paymentPart?.hash;
  if (!poolPolicy) {
    throw new Error("Couldn't get pool policy");
  }
  let poolNft = poolPolicy + "000de140" + argv.poolIdent;
  let knownPool = await provider.getUnspentOutputByNFT(Core.AssetId(poolNft));
  if (knownPool) {
    let datum = knownPool.output().datum();
    if (!datum) {
      throw new Error("invalid datum");
    }
    let datumCbor = (datum.toCore() as any).cbor;
    let pd = decodePoolDatum(decoder(fromHex(datumCbor)));
    let ident = pd.identifier.toString('hex');
    if (ident.slice(0,2) == "60") {
      console.log(ident);
      console.log(knownPool.output().address().getProps().delegationPart);
      console.log(knownPool.input().transactionId(), knownPool.input().index());
    }
    if (pd.identifier.toString('hex') == argv.poolIdent) {
      pool = knownPool;
    }
  }
  if (!pool) {
    throw new Error(`couldn't find the pool ${argv.poolIdent}`);
  }
  let change = await findChange(provider, address, 20_000_000n);
  let completed = await updatePoolStakeCredential(argv, pool, change);
  if (argv.submit) {
    let signed = await blaze.signTransaction(completed);
    console.log(`Signed...`);
    let hash = await blaze.submitTransaction(completed);
    console.log(`Submitted (${hash})...`);
    let confirmed = await provider.awaitTransactionConfirmation(hash, 60_000);
    if (confirmed) {
      console.log("Confirmed");
    } else {
      console.log("Couldn't confirm submission");
    }
  } else {
    console.log(`Please sign and submit this transaction: ${completed.toCbor()}`);
  }
}

// Spend the settings utxo with the SettingsAdminUpdate redeemer and pay it back
// to the settings address with an updated datum. Currently this sets the
// extensions field to an empty map (Pairs<Int, Data>). Ported from addScooper in
// lucid-preview-sundae-aiken.
export async function updateSettingsDatum(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let bp = decodeBlueprint(fs.readFileSync(argv.blueprint, "utf8"));
  let address = Core.addressFromBech32(argv.address);

  const settingsAddress = new Core.Address({
    type: Core.AddressType.EnterpriseScript,
    networkId: provider.network,
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(bp.settingsSpend.hash),
    },
  });
  const settings = await findSettings(provider, settingsAddress, bp.settingsSpend.hash);

  let settingsDatumCbor = settings.output().datum()?.asInlineData()?.toCbor();
  if (!settingsDatumCbor) {
    throw new Error("Couldn't get settings datum");
  }
  let settingsDatum = decodeSettingsDatum(decoder(fromHex(settingsDatumCbor)));
  // Empty CBOR map; extensions is Pairs<Int, Data> on-chain
  settingsDatum.extensions = Buffer.from([0xa0]);
  // Only the settings admin may change the treasury admin
  if (argv.treasuryAdmin) {
    settingsDatum.treasuryAdmin = multisigFromJson(JSON.parse(argv.treasuryAdmin));
  }

  let newSettingsDatumCbor = withEncoderHex(encodeSettingsDatum, settingsDatum);
  console.log(`old settings datum: ${settingsDatumCbor}`);
  console.log(`new settings datum: ${newSettingsDatumCbor}`);

  let newSettingsDatum = PlutusData.fromCbor(HexBlob(newSettingsDatumCbor));

  // SettingsAdminUpdate
  let settingsRedeemer = PlutusData.fromCbor(HexBlob("d87a9fd8799fffff"));

  let settingsScript = Script.newPlutusV2Script(
    new PlutusV2Script(HexBlob(bp.settingsSpend.validator))
  );

  // The settings admin must sign. --settingsAdminPkhHex is a comma-separated
  // list (e.g. enough keys to satisfy an AtLeast multisig). Defaults to the
  // payment key of --address.
  let signerPkhs: string[] = argv.settingsAdminPkhHex
    ? String(argv.settingsAdminPkhHex).split(",")
    : [address.getProps().paymentPart?.hash].filter((h): h is string => !!h);
  if (signerPkhs.length == 0) {
    throw new Error("Couldn't determine settings admin pkh");
  }

  let change = await findChange(provider, address, 20_000_000n);

  let tx = blaze
    .newTransaction()

    // Spend the settings utxo.
    .addInput(settings, settingsRedeemer)

    // Spend pre-selected change.
    .addInput(change)

    // Pay the settings utxo back with the same value and the updated datum.
    .lockAssets(settings.output().address(), settings.output().amount(), newSettingsDatum as unknown as Datum)

    .useCoinSelector((inputs, dearth) => {
      return {
        selectedInputs: [],
        selectedValue: new Value(0n),
        inputs: [],
        leftoverInputs: [],
      }
    })

    .provideScript(settingsScript);

  for (let s of signerPkhs) {
    tx.addRequiredSigner(Core.Ed25519KeyHashHex(s));
  }

  tx.provideCollateral([change]);

  console.log(`Will complete tx: ${tx.toCbor()}`);

  let completed = await tx.complete();
  if (argv.submit) {
    let signed = await blaze.signTransaction(completed);
    console.log(`Signed...`);
    let hash = await blaze.submitTransaction(completed);
    console.log(`Submitted (${hash})...`);
    let confirmed = await provider.awaitTransactionConfirmation(hash, 60_000);
    if (confirmed) {
      console.log("Confirmed");
    } else {
      console.log("Couldn't confirm submission");
    }
  } else {
    console.log(`Please sign and submit this transaction: ${completed.toCbor()}`);
  }
}

function getPoolDatum(pool: Core.TransactionUnspentOutput): PoolDatum | null {
  let datum = pool.output().datum();
  if (!datum) {
    return null;
  }
  let datumCbor = (datum.toCore() as any).cbor;
  try {
    let pd = decodePoolDatum(decoder(fromHex(datumCbor)));
    return pd;
  } catch (e) {
    return null;
  }
}

function getStablePoolDatum(pool: Core.TransactionUnspentOutput): StablePoolDatum | null {
  let datum = pool.output().datum();
  if (!datum) {
    return null;
  }
  let datumCbor = (datum.toCore() as any).cbor;
  try {
    let pd = decodeStablePoolDatum(decoder(fromHex(datumCbor)));
    return pd;
  } catch (e) {
    return null;
  }
}

// We don't really care about exotic pools with little ada because they won't contribute much to staking rewards
function poolTVL(pool: Core.TransactionUnspentOutput): bigint {
  return pool.output().amount().coin() * 2n;
}

function txref(utxo: Core.TransactionUnspentOutput): string {
  let txid = utxo.input().transactionId();
  let txix = utxo.input().index();
  return `${txid}#${txix}`;
}

function comparePoolTVL(a: Core.TransactionUnspentOutput, b: Core.TransactionUnspentOutput): number {
  let tvlA = poolTVL(a);
  let tvlB = poolTVL(b);
  if (tvlA > tvlB) {
    return -1;
  } else if (tvlA < tvlB) {
    return 1;
  } else {
    return 0;
  }
}

function randomIdentifier(): Buffer {
  return crypto.randomBytes(28);
}

function randomTxId(): Buffer {
  return crypto.randomBytes(32);
}

function makeSettingsNft(settingsScriptHash: Buffer): Buffer {
  return Buffer.concat([settingsScriptHash, Buffer.from("settings", "utf8")]);
}

function makePoolNft(poolScriptHash: Buffer, identifier: Buffer): Buffer {
  let prefix = Buffer.from([0x00, 0x0d, 0xe1, 0x40]);
  return Buffer.concat([poolScriptHash, prefix, identifier]);
}

export function makeChange(myAddress: Address, amount: bigint): Core.TransactionUnspentOutput {
  let txid = randomTxId();
  txid[0] = 0x11;
  let input =
    new Core.TransactionInput(
      Core.TransactionId(hexEncodeBuffer(txid)),
      0n
  );

  let output =
    new Core.TransactionOutput(
      myAddress,
      new Core.Value(amount),
  );

  let utxo =
    new Core.TransactionUnspentOutput(input, output);

  return utxo;
}

export function makeTokenChange(myAddress: Address, txId: string, index: bigint, asset: string, amount: bigint): Core.TransactionUnspentOutput {
  let input =
    new Core.TransactionInput(
      Core.TransactionId(txId),
      index,
    );

  let output =
    new Core.TransactionOutput(
      myAddress,
      new Core.Value(
        2_000_000n,
        new Map([
          [Core.AssetId(asset), amount],
        ])
      ),
    );

  return new Core.TransactionUnspentOutput(input, output);
}

function multisigSignature(keyHash: Ed25519KeyHash): MultisigSignature {
  let buf: Buffer = Buffer.from(keyHash.bytes());
  return ({
    tag: "Signature",
    keyHash: buf,
  } as MultisigSignature);
}

function paymentAddress(keyHash: Ed25519KeyHash): CodecAddress {
  return newAddress(Buffer.from(keyHash.bytes()), 121n);
}

export function makeSettings(bp: Blueprint, keyHash: Ed25519KeyHash): Core.TransactionUnspentOutput {
  let settingsScriptHash = Buffer.from(bp.settingsSpend.hash, "hex");
  let settingsAddr = new Core.Address({
    type: Core.AddressType.EnterpriseScript,
    networkId: NetworkId.Testnet,
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(bp.settingsSpend.hash),
    },
  });

  let txid = randomTxId();
  txid[0] = 0x00;
  let settingsInput = new Core.TransactionInput(
    Core.TransactionId(hexEncodeBuffer(txid)),
    0n
  );

  let settingsInputOutput =
    new Core.TransactionOutput(
      settingsAddr,
      new Core.Value(
        10_000_000n,
        new Map([
          [Core.AssetId(hexEncodeBuffer(makeSettingsNft(settingsScriptHash))), 1n],
        ])
      ),
    );

  let settingsDatum: SettingsDatum = {
    settingsAdmin: multisigSignature(keyHash),
    metadataAdmin: paymentAddress(keyHash),
    treasuryAdmin: multisigSignature(keyHash),
    treasuryAddress: paymentAddress(keyHash),
    treasuryAllowance: { numerator: 1n, denominator: 10n },
    authorizedScoopers: [Buffer.from(keyHash.bytes())],
    authorizedStakingKeys: [{ tag: 121n, cred: Buffer.from(keyHash.bytes()) }],
    baseFee: 1000000n,
    simpleFee: 1000000n,
    strategyFee: 1000000n,
    poolCreationFee: 1000000n,
  };

  let settingsDatumPd = PlutusData.fromCbor(HexBlob(withEncoderHex(encodeSettingsDatum, settingsDatum)));
  settingsInputOutput.setDatum(new Core.Datum(undefined, settingsDatumPd));

  let settings =
    new Core.TransactionUnspentOutput(
      settingsInput,
      settingsInputOutput
    );

  return settings;
}

export function makeRandomPool(bp: Blueprint, keyHash: Ed25519KeyHash): [Core.TransactionUnspentOutput, Buffer] {
  let poolScriptHash = Buffer.from(bp.poolSpend.hash, "hex");
  let poolAddr = new Core.Address({
    type: Core.AddressType.BasePaymentScriptStakeKey,
    networkId: NetworkId.Testnet,
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(bp.poolSpend.hash),
    },
    delegationPart: {
      type: Core.CredentialType.KeyHash,
      hash: Hash28ByteBase16(keyHash.hex()),
    },
  });

  let identifier = randomIdentifier();

  let txid = randomTxId();
  txid[0] = 0x22;

  let poolInput =
    new Core.TransactionInput(
      Core.TransactionId(hexEncodeBuffer(txid)),
      0n
    );

  let rberryPolicy = "99b071ce8580d6a3a11b4902145adb8bfd0d2a03935af8cf66403e15";
  let rberryToken = "524245525259";
  let sberryToken = "534245525259";
  let assetPair: AssetPair =
    [
      [fromHex(rberryPolicy), fromHex(rberryToken)],
      [fromHex(rberryPolicy), fromHex(sberryToken)],
    ];

  let poolInputOutput =
    new Core.TransactionOutput(
      poolAddr,
      new Core.Value(
        23_000_000n,
        new Map([
          [Core.AssetId(rberryPolicy + rberryToken), 100_000_000n],
          [Core.AssetId(rberryPolicy + sberryToken), 100_000_000n],
          [Core.AssetId(hexEncodeBuffer(makePoolNft(poolScriptHash, identifier))), 1n],
        ])
      ),
    );
  let poolDatum: PoolDatum = {
    identifier: identifier,
    assetPair: assetPair,
    circulatingLp: 100_000_000n,
    bidFees: 50n,
    askFees: 50n,
    feeManager: {
      tag: "Signature",
      keyHash: Buffer.from(keyHash.bytes()),
    },
    marketOpen: 0n,
    protocolFees: 20_000_000n,
  };

  let poolDatumPd = PlutusData.fromCbor(HexBlob(withEncoderHex(encodePoolDatum, poolDatum)));
  poolInputOutput.setDatum(new Core.Datum(undefined, poolDatumPd));

  let pool =
    new Core.TransactionUnspentOutput(
      poolInput,
      poolInputOutput
    );

  return [pool, identifier];
}

export function makeScriptRef(address: Address, validator: HexBlob) {
  let txid = randomTxId();
  txid[0] = 0xff;

  let refInput =
    new Core.TransactionInput(
      Core.TransactionId(hexEncodeBuffer(txid)),
      0n
    );

  let refInputOutput =
    new Core.TransactionOutput(
      address,
      new Core.Value(100_000_000n),
    );

    let script = Script.newPlutusV2Script(new PlutusV2Script(validator));
    refInputOutput.setScriptRef(script);

    let ref =
      new Core.TransactionUnspentOutput(
        refInput,
        refInputOutput
      );

    return ref;
}

export async function testAutoWithdraw(argv: any) {
  let testSkey = Core.Ed25519PrivateKey.fromNormalBytes(crypto.randomBytes(32));
  let testVkey = await testSkey.toPublic();
  let testPkh = await testVkey.hash();

  console.log(`testPkh: ${testPkh.hex()}`);

  let myAddress = Core.Address.fromBytes(Core.HexBlob("60" + testPkh.hex()));

  let emulator = new Emulator([]);

  let changes = [];
  for (let i = 0; i < 20; i++) {
    let change = makeChange(myAddress, 20_000_000n);
    changes.push(change);
    emulator.addUtxo(change);
  }

  let bp = decodeBlueprint(fs.readFileSync(argv.blueprint, "utf8"));

  let poolIds = [];
  for (let i = 0; i < 10; i++) {
    let [pool, identifier] = makeRandomPool(bp, testPkh);
    poolIds.push(identifier);
    emulator.addUtxo(pool);
  }

  let network = NetworkId.Testnet;

  let poolAddress = new Core.Address({
    type: Core.AddressType.BasePaymentScriptStakeKey,
    networkId: network,
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(bp.poolSpend.hash),
    },
    delegationPart: {
      type: Core.CredentialType.KeyHash,
      hash: Hash28ByteBase16(testPkh.hex()),
    },
  });

  let settings = makeSettings(bp, testPkh);
  emulator.addUtxo(settings);

  let settingsDatumCbor = settings.output().datum()?.asInlineData()?.toCbor();
  if (!settingsDatumCbor) {
    throw new Error("Couldn't get inline datum of settings utxo");
  }
  console.log(`settingsDatumCbor: ${settingsDatumCbor}`);
  let settingsDatum = decodeSettingsDatum(decoder(fromHex(settingsDatumCbor)));

  let treasuryAddr = settingsDatum.treasuryAddress.bytes(network);
  console.log(`treasuryAddr: ${treasuryAddr}`);

  let poolScriptRef = makeScriptRef(myAddress, HexBlob(bp.poolSpend.validator));
  emulator.addUtxo(poolScriptRef);

  let poolManageScriptRef = makeScriptRef(myAddress, HexBlob(bp.poolManage.validator));
  emulator.addUtxo(poolManageScriptRef);

  let references = [poolScriptRef, poolManageScriptRef];

  let provider = new EmulatorProvider(emulator);
  let myWallet = new HotSingleWallet(Ed25519PrivateNormalKeyHex(testSkey.hex()), network, provider);
  let blaze = await Blaze.from(provider, myWallet);

  let options: BuildWithdrawPoolRewards = {
    blaze: blaze,
    provider: provider,
    poolAddress: poolAddress,
    settings: settings,
    change: changes[0],
    targetPool: poolIds[0].toString("hex"),
    signers: testPkh.hex(),
    withdrawnAmount: 10_000_000n,
    remainingAmount: undefined,
    withheldAddress: myAddress,
    references: references,
    blueprint: bp,
    treasuryAddress: Core.Address.fromBytes(Core.HexBlob(treasuryAddr)),
    allowance: settingsDatum.treasuryAllowance,
    treasuryAmount: undefined,
    txLogDir: argv.txLogDir,
  };

  for (let utxo of emulator.utxos()) {
    let txid = txref(utxo);
    let cbor = utxo.output().datum()?.asInlineData()?.toCbor();
    console.log(`${txid}: ${cbor}`);
    console.log(utxo.toCbor());
  }

  const tx = await buildWithdrawPoolRewards(options);
  console.log(`Test tx: ${tx.toCbor()}`);
}

export async function debugConditionedScoop(argv: any) {
  let myAddr = Core.Address.fromBech32("addr_test1vqp4mmnx647vyutfwugav0yvxhl6pdkyg69x4xqzfl4vwwck92a9t");
  let poolAddr = Core.Address.fromBech32("addr_test1xzly6g2kvwgfhdvntwfrct0kz9erfqyntw68yt2lz54kg6kvy7vq4p2hl6wm9jdvpgn80ax3xpkm7yrgnxphtrct3klqnkjjzt");
  let scriptRefAddr = Core.Address.fromBech32("addr_test1wza7ec20249sqg87yu2aqkqp735qa02q6yd93u28gzul93gvc4wuw");
  let poolScriptBytes = fs.readFileSync("poolScript", "utf8");
  let poolScript = Script.newPlutusV3Script(new PlutusV3Script(Core.HexBlob(poolScriptBytes)));
  let genesisOutputs: Core.TransactionOutput[] = [];
  let emulator = new Emulator(genesisOutputs);

  let change1Input =
    new Core.TransactionInput(
      Core.TransactionId("75f9bbb87bea926c8a6b4c8d8aed84b0f0d1b4fb307da4a2b60816af2587009e"),
      0n
    );
  let change1InputOutput =
    new Core.TransactionOutput(
      myAddr,
      new Core.Value(
        8_934_871_210n
      ),
  );
  let change1 =
    new Core.TransactionUnspentOutput(
      change1Input,
      change1InputOutput
    );

  let change2Input =
    new Core.TransactionInput(
      Core.TransactionId("75f9bbb87bea926c8a6b4c8d8aed84b0f0d1b4fb307da4a2b60816af2587009e"),
      1n
    );
  let change2InputOutput =
    new Core.TransactionOutput(
      myAddr,
      new Core.Value(
        8_934_871_210n
      ),
  );
  let change2 =
    new Core.TransactionUnspentOutput(
      change2Input,
      change2InputOutput
    );


  let poolScriptReferenceInput =
    new Core.TransactionInput(
      Core.TransactionId(Core.HexBlob("45394d375379204a64d3fd6987afa83d1dd0c4f14a36094056f136bc21ed07b5")),
      0n
    );
  let poolScriptReferenceInputOutput =
    new Core.TransactionOutput(
      scriptRefAddr,
      new Core.Value(
        57_120_430n
      ),
    );
  poolScriptReferenceInputOutput.setScriptRef(poolScript);
  let poolScriptReference =
    new Core.TransactionUnspentOutput(
      poolScriptReferenceInput,
      poolScriptReferenceInputOutput
    );

  let poolInput =
    new Core.TransactionInput(
      Core.TransactionId(Core.HexBlob("4135f635b4f26859231c696699593781e04ffb8eef4576c9917694dcad61693b")),
      0n
    );

  let poolInputOutput =
    new Core.TransactionOutput(
      poolAddr,
      new Core.Value(
        13_000_000n,
        new Map([
          [Core.AssetId("99b071ce8580d6a3a11b4902145adb8bfd0d2a03935af8cf66403e15524245525259"), 100000n],
          [Core.AssetId("be4d215663909bb5935b923c2df611723480935bb4722d5f152b646a000de140a4745a3d72cd31eba160563dbaa3538b574b21cb4a08aef57e18f457"), 1n],
        ])
      ),
    );
  let poolInputDatum = "d8799f581ca4745a3d72cd31eba160563dbaa3538b574b21cb4a08aef57e18f4579f9f4040ff9f581c99b071ce8580d6a3a11b4902145adb8bfd0d2a03935af8cf66403e1546524245525259ffff1a000f42400a0ad87a80001a002dc6c0d8799f581c60c5ca218d3fa6ba7ecf4697a7a566ead9feb87068fc1229eddcf287ffd8799fd8799fa1581c99b071ce8580d6a3a11b4902145adb8bfd0d2a03935af8cf66403e15a1465342455252591903e8d87980ffffff";
  poolInputOutput.setDatum(new Core.Datum(undefined, PlutusData.fromCbor(Core.HexBlob(poolInputDatum))));

  let pool =
    new Core.TransactionUnspentOutput(
      poolInput,
      poolInputOutput
    );

  emulator.addUtxo(change1);
  emulator.addUtxo(pool);
  emulator.addUtxo(poolScriptReference);

  let provider = new EmulatorProvider(emulator);
  const skeyHex = process.env["SKEY_HEX"];
  if (!skeyHex) {
    throw new Error(`signing key not configured`);
  }

  let myWallet = new HotSingleWallet(Ed25519PrivateNormalKeyHex(skeyHex), provider.network, provider);
  let blaze = await Blaze.from(provider, myWallet);

  let poolScoopRedeemer = PlutusData.fromCbor(Core.HexBlob("d87a9fd8799f00009f9f01d87a8000ffffffff"));

  console.log(`emulator: initialized`);
  let tx = new TxBuilder(emulator.params)
    .addInput(pool, poolScoopRedeemer)
    .addInput(change1)
    .provideCollateral([change2])
    .useEvaluator(emulator.evaluator)
    .addReferenceInput(poolScriptReference)
    .setChangeAddress(myAddr)
    .setNetworkId(provider.network);
  let completed = await tx.complete();

  // HotSingleWallet.signTransaction doesn't mutate the tx, it returns a witness
  // set containing exactly one signature. you have to write it into the tx
  // yourself
  let signature = await myWallet.signTransaction(completed);
  completed.setWitnessSet(signature);

  console.log(`emulator: built tx: ${completed.toCbor()}`);

  let txid = await emulator.submitTransaction(completed);
  console.log(`emulator: submitted tx: ${txid}`);
}

export async function registerStakeAddress(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let address = Core.addressFromBech32(argv.address);

  const cred = {
    type: Core.CredentialType.ScriptHash,
    hash: argv.stakeAddrHash,
  };
  const stakeAddress = new Core.Address({
    type: Core.AddressType.RewardScript,
    networkId: provider.network,
    // See https://github.com/input-output-hk/cardano-js-sdk/blob/a1d85a290e9caed7e2c53ed46a0633e84b307458/packages/core/src/Cardano/Address/RewardAddress.ts#L117
    paymentPart: cred,
  });

  let change = await findChange(provider, address, 20_000_000n);
  let inputs = [change];

  let tx = blaze
    .newTransaction()

    // Spend pre-selected change.
    .addInput(change)

    .setMinimumFee(289741n)

    .addRegisterStake(Core.Credential.fromCore(cred))

    //.useCoinSelector((inputs, dearth) => {
    //  return {
    //    selectedInputs: [],
    //    selectedValue: new Value(0n),
    //    inputs: [],
    //    leftoverInputs: [],
    //  }
    //});

  let completed = await tx.complete();
  if (argv.submit) {
    let signed = await blaze.signTransaction(completed);
    console.log(`Signed...`);
    let hash = await blaze.submitTransaction(completed);
    console.log(`Submitted (${hash})...`);
    let confirmed = await provider.awaitTransactionConfirmation(hash, 60_000);
    if (confirmed) {
      console.log("Confirmed");
    } else {
      console.log("Couldn't confirm submission");
    }
  } else {
    console.log(`Please sign and submit this transaction: ${completed.toCbor()}`);
  }
}

export async function updateAllPoolStakeCredentials(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let address = Core.addressFromBech32(argv.address);
  let knownPools = await provider.getUnspentOutputs(Core.addressFromBech32(argv.poolAddress));
  let valid = 0n;
  let invalid = 0n;
  let pools = [];
  console.log(knownPools.length);
  knownPools.sort(comparePoolTVL);
  for (let knownPool of knownPools) {
    if (pools.length >= argv.count) {
      break;
    }
    let datum = getPoolDatum(knownPool);
    if (!datum) {
      invalid += 1n;
      continue;
    }
    if (datum.circulatingLp == 0n) {
      continue;
    }
    console.log(`${txref(knownPool)}: ${poolTVL(knownPool)}`);
    pools.push(knownPool);
    valid += 1n;
  }
  if (pools.length < argv.count) {
    throw new Error(`couldn't find the desired number of pools: ${pools.length}/${argv.count}`);
  }
  let hashes = [];
  let change = await findChangeMany(provider, address, 7_000_000n, argv.count);
  for (let i = 0; i < argv.count; i++) {
    let thisPool = pools[i];
    let thisChange = change[i];
    let completed;
    try {
      completed = await updatePoolStakeCredential(argv, thisPool, thisChange);
    } catch (e) {
      console.log(`Skipping pool due to error: ${e}`);
      continue;
    }
    if (argv.submit) {
      let signed = await blaze.signTransaction(completed);
      console.log(`Signed...`);
      let hash = await blaze.submitTransaction(completed);
      console.log(`Submitted (${hash})...`);
      hashes.push(hash);
    } else {
      console.log(`Please sign and submit this transaction: ${completed.toCbor()}`);
    }
  }
  for (let hash of hashes) {
    let confirmed = await provider.awaitTransactionConfirmation(hash, 60_000);
    if (confirmed) {
      console.log(`Confirmed ${hash}`);
    } else {
      console.log(`Couldn't confirm hash ${hash}`);
    }
  }
}

interface BuildWithdrawStablePoolRewards {
  blaze: Blaze<Provider, Wallet>,
  provider: Provider,
  settings: Core.TransactionUnspentOutput,
  change: Core.TransactionUnspentOutput,
  targetPool: string,
  signers: string,
  withdrawnAmountFlat: bigint,
  withdrawnAmountA: bigint,
  withdrawnAmountB: bigint,
  remainingAmountFlat: bigint | undefined,
  remainingAmountA: bigint | undefined,
  remainingAmountB: bigint | undefined,
  withheldAddress: Address,
  references: Core.TransactionUnspentOutput[],
  blueprint: Blueprint,
  treasuryAddress: Address,
  poolAddress: Address,
  allowance: { numerator: bigint, denominator: bigint } | undefined,
  treasuryAmountFlat: bigint | undefined,
  treasuryAmountA: bigint | undefined,
  treasuryAmountB: bigint | undefined,
  txLogDir: string,
}

export async function buildWithdrawStablePoolRewards(options: BuildWithdrawStablePoolRewards) {
  let targetPool = await findStablePoolByIdent(options.provider, options.poolAddress, options.targetPool);
  if (!targetPool) {
    throw new Error(`Couldn't find pool utxo with target ident ${options.targetPool}`);
  }
  let targetPoolDatum = targetPool.output().datum();
  if (!targetPoolDatum) {
    throw new Error(`Missing datum on target pool`);
  }
  let targetPoolDatumInline = targetPoolDatum.asInlineData();
  if (!targetPoolDatumInline) {
    throw new Error(`Missing inline datum on target pool`);
  }
  let datumCbor = targetPoolDatumInline.toCbor();
  //console.log(`pool datum: ${datumCbor}`);
  let newPoolDatum = decodeStablePoolDatum(decoder(fromHex(datumCbor)));
  //console.log(`decoded pool datum: ${stringify(newPoolDatum)}`);
  let withdrawnAmountFlat;
  if (options.withdrawnAmountFlat != undefined) {
    withdrawnAmountFlat = BigInt(options.withdrawnAmountFlat);
    newPoolDatum.protocolFees[0] = newPoolDatum.protocolFees[0] - withdrawnAmountFlat;
    if (newPoolDatum.protocolFees[0] < 0n) {
      throw new Error("withdrawal would leave negative protocol fees");
    }
  } else if (options.remainingAmountFlat != undefined) {
    let remainingPoolFees = BigInt(options.remainingAmountFlat);
    withdrawnAmountFlat = newPoolDatum.protocolFees[0] - remainingPoolFees;
    newPoolDatum.protocolFees[0] = remainingPoolFees;
    if (newPoolDatum.protocolFees[0] < 0n) {
      throw new Error("withdrawal would leave negative protocol fees");
    }
  } else {
    throw new Error("must pass either withdrawnAmount or remainingAmount");
  }
  let withdrawnAmountA;
  if (options.withdrawnAmountA != undefined) {
    withdrawnAmountA = BigInt(options.withdrawnAmountA);
    newPoolDatum.protocolFees[1] = newPoolDatum.protocolFees[1] - withdrawnAmountA;
    if (newPoolDatum.protocolFees[1] < 0n) {
      throw new Error("withdrawal would leave negative protocol fees");
    }
  } else if (options.remainingAmountA != undefined) {
    let remainingPoolFees = BigInt(options.remainingAmountA);
    withdrawnAmountA = newPoolDatum.protocolFees[1] - remainingPoolFees;
    newPoolDatum.protocolFees[1] = remainingPoolFees;
    if (newPoolDatum.protocolFees[1] < 0n) {
      throw new Error("withdrawal would leave negative protocol fees");
    }
  } else {
    throw new Error("must pass either withdrawnAmount or remainingAmount");
  }
  let withdrawnAmountB;
  if (options.withdrawnAmountB != undefined) {
    withdrawnAmountB = BigInt(options.withdrawnAmountB);
    newPoolDatum.protocolFees[2] = newPoolDatum.protocolFees[2] - withdrawnAmountB;
    if (newPoolDatum.protocolFees[2] < 0n) {
      throw new Error("withdrawal would leave negative protocol fees");
    }
  } else if (options.remainingAmountB != undefined) {
    let remainingPoolFees = BigInt(options.remainingAmountB);
    withdrawnAmountB = newPoolDatum.protocolFees[2] - remainingPoolFees;
    newPoolDatum.protocolFees[2] = remainingPoolFees;
    if (newPoolDatum.protocolFees[2] < 0n) {
      throw new Error("withdrawal would leave negative protocol fees");
    }
  } else {
    throw new Error("must pass either withdrawnAmount or remainingAmount");
  }

  let toSpend = [];
  toSpend.push(options.change);
  toSpend.push(targetPool);
  toSpend.sort((a, b) => a.input().transactionId() == b.input().transactionId() ? Number(a.input().index() - b.input().index()) : (a.input().transactionId() < b.input().transactionId() ? -1 : 1));
  let poolInputIndex = 0n;
  for (let e of toSpend) {
    if (e.output().address() == targetPool.output().address()) {
      break;
    }
    poolInputIndex = poolInputIndex + 1n;
  }

  let treasuryAmountFlat = 0n;
  let treasuryAmountA = 0n;
  let treasuryAmountB = 0n;
  let withheldFlat = 0n;
  let withheldA = 0n;
  let withheldB = 0n;

  if (options.allowance) {
    // Mirror the pool.manage script: the allowance we withhold is rounded
    // down, and the treasury must get the rest
    let { numerator, denominator } = options.allowance;
    withheldFlat = withdrawnAmountFlat * numerator / denominator;
    withheldA = withdrawnAmountA * numerator / denominator;
    withheldB = withdrawnAmountB * numerator / denominator;
    treasuryAmountFlat = withdrawnAmountFlat - withheldFlat;
    treasuryAmountA = withdrawnAmountA - withheldA;
    treasuryAmountB = withdrawnAmountB - withheldB;
  } else if (options.treasuryAmountFlat && options.treasuryAmountA && options.treasuryAmountB) {
    treasuryAmountFlat = options.treasuryAmountFlat;
    treasuryAmountA = options.treasuryAmountA;
    treasuryAmountB = options.treasuryAmountB;
    withheldFlat = withdrawnAmountFlat - treasuryAmountFlat;
    withheldA = withdrawnAmountA - treasuryAmountA;
    withheldB = withdrawnAmountB - treasuryAmountB;
  } else {
    throw new Error("Must set 'allowance' or 'treasuryAmount' on protocol fees withdraw options");
  }

  const poolManageRedeemer = HexBlob(withEncoderHex(encodeStablePoolManageRedeemer, {
    tag: "WithdrawFees",
    amount: [withdrawnAmountFlat, withdrawnAmountA, withdrawnAmountB],
    treasuryOutput: 1n,
    poolInput: poolInputIndex,
  }));

  let poolSpendRedeemer = HexBlob(withEncoderHex(encodeStablePoolSpendRedeemer, {
    tag: "Manage",
  }));

  let updatedPoolDatum = PlutusData.fromCbor(HexBlob(withEncoderHex(encodeStablePoolDatum, newPoolDatum)));

  const poolManageAddress = new Core.Address({
    type: Core.AddressType.RewardScript,
    networkId: options.provider.network,
    // See https://github.com/input-output-hk/cardano-js-sdk/blob/a1d85a290e9caed7e2c53ed46a0633e84b307458/packages/core/src/Cardano/Address/RewardAddress.ts#L117
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(options.blueprint.poolManage.hash),
    },
  });

  const tx = options.blaze
    .newTransaction()
    .addInput(options.change)
    .addInput(targetPool, PlutusData.fromCbor(poolSpendRedeemer));

  for (let ref of options.references) {
    tx.addReferenceInput(ref);
  }
  tx.addReferenceInput(options.settings);

  for (let s of options.signers.split(",")) {
    tx.addRequiredSigner(Core.Ed25519KeyHashHex(s));
  }

  tx.addWithdrawal(
    poolManageAddress.toBech32() as Core.RewardAccount,
    BigInt(0),
    PlutusData.fromCbor(poolManageRedeemer)
  );

  let coinA = assetClassIsAda(newPoolDatum.assetPair[0])
    ? undefined
    : assetClassToAssetId(newPoolDatum.assetPair[0]);
  let coinB = assetClassToAssetId(newPoolDatum.assetPair[1]);

  let newPoolValue = new Core.Value(targetPool.output().amount().coin());
  let targetPoolMa = targetPool.output().amount().multiasset();
  let newPoolValueMa: Map<Core.AssetId, bigint> = new Map(targetPoolMa ?? new Map());
  newPoolValue.setMultiasset(newPoolValueMa);

  let poolADAReduction = withdrawnAmountFlat;
  if (assetClassIsAda(newPoolDatum.assetPair[0])) {
    poolADAReduction += withdrawnAmountA;
  } else {
    newPoolValueMa.set(coinA!, (newPoolValueMa.get(coinA!) ?? 0n) - withdrawnAmountA);
  }
  newPoolValueMa.set(coinB, (newPoolValueMa.get(coinB) ?? 0n) - withdrawnAmountB);
  newPoolValue.setCoin(newPoolValue.coin() - poolADAReduction);
  newPoolValue.setMultiasset(newPoolValueMa);

  tx.lockAssets(
    targetPool.output().address(),
    newPoolValue,
    updatedPoolDatum
  );

  let treasuryDatum = PlutusData.fromCbor(HexBlob("d87980"));
  let treasuryAmount = new Core.Value(treasuryAmountFlat);
  let treasuryAmountMa = new Map();
  if (assetClassIsAda(newPoolDatum.assetPair[0])) {
    treasuryAmount.setCoin(treasuryAmount.coin() + treasuryAmountA);
  } else {
    if (treasuryAmountA > 0n) {
      treasuryAmountMa.set(coinA!, treasuryAmountA);
    }
  }
  if (treasuryAmountB > 0n) {
    treasuryAmountMa.set(coinB, treasuryAmountB);
  }
  treasuryAmount.setMultiasset(treasuryAmountMa);

  if (options.treasuryAddress.getProps().paymentPart?.type == Core.CredentialType.ScriptHash) {
    tx.lockAssets(
      options.treasuryAddress,
      treasuryAmount,
      treasuryDatum
    );
  } else {
    tx.payAssets(
      options.treasuryAddress,
      treasuryAmount,
      treasuryDatum
    );
  }

  let withheldAmount = new Core.Value(withheldFlat);
  let withheldAmountMa = new Map();
  if (assetClassIsAda(newPoolDatum.assetPair[0])) {
    withheldAmount.setCoin(withheldAmount.coin() + withheldA);
  } else {
    if (withheldA > 0n) {
      withheldAmountMa.set(coinA!, withheldA);
    }
  }
  if (withheldB > 0n) {
    withheldAmountMa.set(coinB, withheldB);
  }
  withheldAmount.setMultiasset(withheldAmountMa);

  if (!valueIsZero(withheldAmount)) {
    tx.payAssets(
      options.withheldAddress,
      withheldAmount
    );
  }

  tx.useCoinSelector((inputs, dearth) => {
    return {
      selectedInputs: [],
      selectedValue: new Value(0n),
      inputs: [],
      leftoverInputs: [],
    }
  });

  tx.provideCollateral([options.change]);

  let poolManageScript = Script.newPlutusV3Script(
    new PlutusV3Script(HexBlob(options.blueprint.poolManage.validator))
  );
  tx.provideScript(poolManageScript);

  return await completeOrPrint(tx);
}

// Completes a transaction whose inputs are already chosen. When that fails
// (say, a script fails), prints the incomplete transaction, the only copy there
// is to inspect.
async function completeOrPrint(tx: TxBuilder): Promise<Transaction> {
  try {
    return await tx.complete({ useCoinSelection: false });
  } catch (e) {
    console.log(`tx (not completed): ${tx.toCbor()}`);
    throw e;
  }
}

interface BuildWithdrawPoolRewards {
  blaze: Blaze<Provider, Wallet>,
  provider: Provider,
  settings: Core.TransactionUnspentOutput,
  change: Core.TransactionUnspentOutput,
  targetPool: string,
  signers: string,
  withdrawnAmount: bigint,
  remainingAmount: bigint | undefined,
  withheldAddress: Address,
  references: Core.TransactionUnspentOutput[],
  blueprint: Blueprint,
  treasuryAddress: Address,
  poolAddress: Address,
  allowance: { numerator: bigint, denominator: bigint } | undefined,
  treasuryAmount: bigint | undefined,
  txLogDir: string,
}

export async function buildWithdrawPoolRewards(options: BuildWithdrawPoolRewards) {
  let targetPool = await findPoolByIdent(options.provider, options.poolAddress, options.targetPool);
  if (!targetPool) {
    throw new Error(`Couldn't find pool utxo with target ident ${options.targetPool}`);
  }
  let targetPoolDatum = targetPool.output().datum();
  if (!targetPoolDatum) {
    throw new Error(`Missing datum on target pool`);
  }
  let targetPoolDatumInline = targetPoolDatum.asInlineData();
  if (!targetPoolDatumInline) {
    throw new Error(`Missing inline datum on target pool`);
  }
  let datumCbor = targetPoolDatumInline.toCbor();
  //console.log(`pool datum: ${datumCbor}`);
  let newPoolDatum = decodePoolDatum(decoder(fromHex(datumCbor)));
  //console.log(`decoded pool datum: ${stringify(newPoolDatum)}`);
  let withdrawnAmount;
  if (options.withdrawnAmount != undefined) {
    withdrawnAmount = BigInt(options.withdrawnAmount);
    newPoolDatum.protocolFees = newPoolDatum.protocolFees - withdrawnAmount;
  } else if (options.remainingAmount != undefined) {
    let remainingPoolFees = BigInt(options.remainingAmount);
    withdrawnAmount = newPoolDatum.protocolFees - remainingPoolFees;
    newPoolDatum.protocolFees = remainingPoolFees;
  } else {
    throw new Error("must pass either withdrawnAmount or remainingAmount");
  }

  let toSpend = [];
  toSpend.push(options.change);
  toSpend.push(targetPool);
  toSpend.sort((a, b) => a.input().transactionId() == b.input().transactionId() ? Number(a.input().index() - b.input().index()) : (a.input().transactionId() < b.input().transactionId() ? -1 : 1));
  let poolInputIndex = 0n;
  for (let e of toSpend) {
    if (e.output().address() == targetPool.output().address()) {
      break;
    }
    poolInputIndex = poolInputIndex + 1n;
  }

  let treasuryAmount = 0n;
  let withheld = 0n;

  if (options.allowance) {
    let n = options.allowance.denominator - options.allowance.numerator;
    let d = options.allowance.denominator;
    treasuryAmount = n * withdrawnAmount / d + 1n;
    if (treasuryAmount < 1000000n) {
      treasuryAmount = 1000000n;
    }
    withheld = withdrawnAmount - treasuryAmount;
  } else if (options.treasuryAmount) {
    treasuryAmount = options.treasuryAmount;
    withheld = withdrawnAmount - treasuryAmount;
  } else {
    throw new Error("Must set 'allowance' or 'treasuryAmount' on protocol fees withdraw options");
  }

  const poolManageRedeemer = HexBlob(withEncoderHex(encodePoolManageRedeemer, {
    tag: "WithdrawFees",
    amount: withdrawnAmount,
    treasuryOutput: 1n,
    poolInput: poolInputIndex,
  }));

  let poolSpendRedeemer = HexBlob(withEncoderHex(encodePoolSpendRedeemer, {
    tag: "Manage",
  }));
  //console.log(`poolSpendRedeemer: ${poolSpendRedeemer}`);

  let updatedPoolDatum = PlutusData.fromCbor(HexBlob(withEncoderHex(encodePoolDatum, newPoolDatum)));

  const poolManageAddress = new Core.Address({
    type: Core.AddressType.RewardScript,
    networkId: options.provider.network,
    // See https://github.com/input-output-hk/cardano-js-sdk/blob/a1d85a290e9caed7e2c53ed46a0633e84b307458/packages/core/src/Cardano/Address/RewardAddress.ts#L117
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(options.blueprint.poolManage.hash),
    },
  });

  const tx = options.blaze
    .newTransaction()
    .addInput(options.change)
    .addInput(targetPool, PlutusData.fromCbor(poolSpendRedeemer));

  for (let ref of options.references) {
    tx.addReferenceInput(ref);
  }
  tx.addReferenceInput(options.settings);

  for (let s of options.signers.split(",")) {
    tx.addRequiredSigner(Core.Ed25519KeyHashHex(s));
  }

  tx.addWithdrawal(
    poolManageAddress.toBech32() as Core.RewardAccount,
    BigInt(0),
    PlutusData.fromCbor(poolManageRedeemer)
  );

  //let newPoolValue = targetPool.output().amount();
  //newPoolValue.setCoin(newPoolValue.coin() - withdrawnAmount);

  let newPoolValue = new Core.Value(targetPool.output().amount().coin());
  let targetPoolMa = targetPool.output().amount().multiasset();
  if (targetPoolMa) {
    newPoolValue.setMultiasset(new Map(targetPoolMa));
  }
  newPoolValue.setCoin(newPoolValue.coin() - withdrawnAmount);

  tx.lockAssets(
    targetPool.output().address(),
    newPoolValue,
    updatedPoolDatum
  );

  let treasuryDatum = PlutusData.fromCbor(HexBlob("d87980"));

  if (options.treasuryAddress.getProps().paymentPart?.type == Core.CredentialType.ScriptHash) {
    tx.lockAssets(
      options.treasuryAddress,
      new Value(treasuryAmount),
      treasuryDatum
    );
  } else {
    tx.payAssets(
      options.treasuryAddress,
      new Value(treasuryAmount),
      treasuryDatum
    );
  }

  if (withheld != 0n) {
    tx.payAssets(
      options.withheldAddress,
      new Value(withheld)
    );
  }

  tx.useCoinSelector((inputs, dearth) => {
    return {
      selectedInputs: [],
      selectedValue: new Value(0n),
      inputs: [],
      leftoverInputs: [],
    }
  });

  tx.provideCollateral([options.change]);

  let poolManageScript = Script.newPlutusV2Script(
    new PlutusV2Script(HexBlob(options.blueprint.poolManage.validator))
  );
  tx.provideScript(poolManageScript);

  return await completeOrPrint(tx);
}

interface PoolInput {
  utxo: Core.TransactionUnspentOutput,
  txHash: string,
  ident: Buffer,
}

// A withdrawal to make from a pool. Stable pools also withdraw their fees in
// each asset of the pair.
interface PoolTodo {
  pool: PoolInput,
  amount: bigint,
  amountA?: bigint,
  amountB?: bigint,
  partial: boolean,
}

interface StablePoolTodo extends PoolTodo {
  pool: PoolInput & { assetPair: [AssetClass, AssetClass] },
  amountA: bigint,
  amountB: bigint,
}

// How much of an asset a pool utxo holds
function poolHolds(utxo: Core.TransactionUnspentOutput, asset: AssetClass): bigint {
  if (assetClassIsAda(asset)) {
    return utxo.output().amount().coin();
  }
  return utxo.output().amount().multiasset()?.get(Core.AssetId(asset[0].toString("hex") + asset[1].toString("hex"))) ?? 0n;
}

// Whether a pool's datum claims more protocol fees than its utxo holds. Pool
// creation doesn't bound the initial fees (CreatePool in pool.ak only checks
// them against the creation fee), so anyone can make a pool like this, and a
// withdrawal from it can't balance. fees are [flat ada, asset A, asset B].
export function feesExceedHoldings(utxo: Core.TransactionUnspentOutput, assetPair: [AssetClass, AssetClass], fees: bigint[]): boolean {
  let claimed = new Map<string, [AssetClass, bigint]>();
  let claim = (asset: AssetClass, amount: bigint) => {
    let key = asset[0].toString("hex") + asset[1].toString("hex");
    claimed.set(key, [asset, (claimed.get(key)?.[1] ?? 0n) + amount]);
  };
  claim([Buffer.alloc(0), Buffer.alloc(0)], fees[0]);
  if (fees.length > 1) {
    claim(assetPair[0], fees[1]);
    claim(assetPair[1], fees[2]);
  }
  return [...claimed.values()].some(([asset, amount]) => amount > poolHolds(utxo, asset));
}

// Pools the config says to leave alone, e.g. ones whose tokens we can't convert
function skipped(skipPools: string[], identifier: Buffer): boolean {
  if (skipPools.includes(identifier.toString("hex"))) {
    console.log(`Skipping pool ${identifier.toString("hex")}, as configured`);
    return true;
  }
  return false;
}

// The pool UTxOs at all of a protocol's addresses, which share a payment
// script but differ in their stake credential
async function poolUtxosAt(provider: Provider, poolAddresses: string[]): Promise<Core.TransactionUnspentOutput[]> {
  let utxos = [];
  for (let address of poolAddresses) {
    utxos.push(...await provider.getUnspentOutputs(Core.addressFromBech32(address)));
  }
  return utxos;
}

async function queryPools(provider: Provider, poolAddresses: string[], needed: bigint, skipPools: string[]): Promise<PoolTodo[]> {
  let poolUtxos = await poolUtxosAt(provider, poolAddresses);
  let pools = [];
  for (let poolUtxo of poolUtxos) {
    try {
      let poolDatum = getPoolDatum(poolUtxo);
      if (poolDatum && skipped(skipPools, poolDatum.identifier)) {
        continue;
      }
      if (poolDatum && feesExceedHoldings(poolUtxo, poolDatum.assetPair, [poolDatum.protocolFees])) {
        console.log(`Skipping pool ${poolDatum.identifier.toString("hex")}: its datum claims ${poolDatum.protocolFees} lovelace of fees, more than the pool holds`);
      } else if (poolDatum) {
        if (poolDatum.circulatingLp != 0n) {
          pools.push({
            utxo: poolUtxo,
            txHash: poolUtxo.input().transactionId(),
            protocolFees: poolDatum.protocolFees,
            ident: poolDatum.identifier,
          });
        }
      }
    } catch (e) {
      console.log(`queryPools: ${e}`);
    }
  }
  pools.sort((poolA, poolB) => poolA.protocolFees - poolB.protocolFees > 0 ? -1 : 1);
  let sum = 0n;
  let count = 0;
  let todo = [];
  for (let pool of pools) {
    let canWithdraw = pool.protocolFees - 3_000_000n;
    if (canWithdraw <= needed - sum) {
      todo.push({
        pool: pool,
        amount: canWithdraw,
        partial: false,
      });
      sum += canWithdraw;
      count++;
    } else {
      todo.push({
        pool: pool,
        amount: needed - sum,
        partial: true,
      });
      sum = needed;
      count++;
    }
    if (sum >= needed) {
      break;
    }
  }
  if (sum < needed) {
    throw new Error(`couldn't reach target with available pool funds; only ${sum} is available to withdraw`);
  }
  return todo;
}

// The tokens a stable withdrawal would pay out, as asset ids, so the run can
// check it knows how to convert each of them before withdrawing anything
export async function stableWithdrawalTokens(provider: Provider, poolAddresses: string[], skipPools: string[]): Promise<string[]> {
  let tokens = new Set<string>();
  for (let todo of await queryStablePools(provider, poolAddresses, skipPools)) {
    let [a, b] = todo.pool.assetPair;
    for (let [asset, amount] of [[a, todo.amountA], [b, todo.amountB]] as [AssetClass, bigint][]) {
      if (amount > 0n && !assetClassIsAda(asset)) {
        tokens.add(asset[0].toString("hex") + asset[1].toString("hex"));
      }
    }
  }
  return [...tokens];
}

async function queryStablePools(provider: Provider, poolAddresses: string[], skipPools: string[]): Promise<StablePoolTodo[]> {
  let poolUtxos = await poolUtxosAt(provider, poolAddresses);
  let pools = [];
  for (let poolUtxo of poolUtxos) {
    try {
      let poolDatum = getStablePoolDatum(poolUtxo);
      if (poolDatum && skipped(skipPools, poolDatum.identifier)) {
        continue;
      }
      if (poolDatum && feesExceedHoldings(poolUtxo, poolDatum.assetPair, poolDatum.protocolFees)) {
        console.log(`Skipping stable pool ${poolDatum.identifier.toString("hex")}: its datum claims fees of ${poolDatum.protocolFees.join(", ")}, more than the pool holds`);
      } else if (poolDatum) {
        if (poolDatum.circulatingLp != 0n) {
          pools.push({
            utxo: poolUtxo,
            txHash: poolUtxo.input().transactionId(),
            protocolFees: poolDatum.protocolFees,
            ident: poolDatum.identifier,
            assetPair: poolDatum.assetPair,
          });
        }
      }
    } catch (e) {
      console.log(`queryPools: ${e}`);
    }
  }
  pools.sort((poolA, poolB) => poolA.protocolFees[0] - poolB.protocolFees[0] > 0 ? -1 : 1);
  let sum = 0n;
  let count = 0;
  let todo = [];
  for (let pool of pools) {
    let canWithdraw = pool.protocolFees[0] - 3_000_000n;
    if (canWithdraw <= 0n) {
      continue;
    }
    todo.push({
      pool: pool,
      amount: canWithdraw,
      amountA: pool.protocolFees[1],
      amountB: pool.protocolFees[2],
      partial: false,
    });
    sum += canWithdraw;
    count++;
  }
  return todo;
}


export interface RetryOptions {
  // Decides whether a signed transaction should be submitted. Returning false
  // aborts the whole run.
  approve: (tx: Transaction) => Promise<boolean>,
  maxAttempts: number,
  retryDelayMs: number,
  confirmationTimeoutMs: number,
}

export const defaultRetryOptions = {
  maxAttempts: 10,
  retryDelayMs: 20_000,
  confirmationTimeoutMs: 120_000,
};

// Approves every transaction after a single confirmation up front
// (--forceSubmit), or asks about each transaction individually (--submit).
export async function cliApprover(forceSubmit: boolean): Promise<(tx: Transaction) => Promise<boolean>> {
  if (forceSubmit) {
    const response = await prompt("Do you really want to force submission of all transactions? (yes/no)");
    if (response != "yes") {
      throw new Error("Aborted by operator");
    }
    return async (tx) => {
      console.log(`${tx.toCbor()}`);
      return true;
    };
  }
  return async (tx) => {
    console.log(`${tx.toCbor()}`);
    return (await prompt("Type 'submit' to submit")) == "submit";
  };
}

async function findConfirmed(provider: Provider, attempts: { tx: Transaction, id: string }[]): Promise<Transaction | undefined> {
  for (let attempt of attempts) {
    // No timeout means check once without waiting
    if (await provider.awaitTransactionConfirmation(Core.TransactionId(attempt.id))) {
      return attempt.tx;
    }
  }
  return undefined;
}

function spendsInput(tx: Transaction, input: TransactionInput): boolean {
  return tx.body().inputs().values().some((i) =>
    i.transactionId() == input.transactionId() && i.index() == input.index()
  );
}

// A durable record of the transactions a run submits, so that if the process
// stops after submitting one, a rerun finds it instead of submitting another.
// Each entry is one transaction's attempts, all spending the same anchor.
export interface Journal {
  get(key: string): JournalEntry | undefined,
  put(key: string, entry: JournalEntry): Promise<void>,
}

export interface JournalEntry {
  // The anchor utxo, as CBOR
  anchor: string,
  // Every attempt that may have been submitted, as CBOR
  attempts: string[],
  // Whatever the caller needs to rebuild the transaction
  plan: Record<string, string>,
}

// The anchor of a transaction that an earlier run started, or else the given
// one
export function journaledAnchor(journal: Journal | undefined, key: string, anchor: () => Promise<Core.TransactionUnspentOutput>): Promise<Core.TransactionUnspentOutput> {
  let entry = journal?.get(key);
  if (entry) {
    return Promise.resolve(Core.TransactionUnspentOutput.fromCbor(Core.HexBlob(entry.anchor)));
  }
  return anchor();
}

// Where submitAndAwaitWithRetry keeps its attempts: the entry under `key`
export interface AttemptLog {
  journal: Journal,
  key: string,
  plan: Record<string, string>,
}

// Builds, submits and waits for a transaction, rebuilding and resubmitting
// until one attempt is confirmed on chain. This takes a *builder* so that each
// attempt picks up the current state of any contended input, e.g. a pool that a
// scooper spent just before we submitted.
//
// Every attempt must spend the same `anchor` input (for withdrawals, the change
// utxo), so that at most one attempt can ever land. That makes it safe to give
// up waiting on an attempt and retry: if the earlier attempt lands late, the
// retry can't also land, and we find the earlier one before the next rebuild.
// A built transaction that doesn't spend the anchor is a bug in the builder, so
// it fails immediately instead of being retried.
//
// With a log, each attempt is journaled before it's submitted, and the
// attempts of an earlier run are carried on with, so the same holds across a
// rerun. The caller must use the journaled anchor (see journaledAnchor).
export async function submitAndAwaitWithRetry(blaze: Blaze<Provider, Wallet>, options: RetryOptions, anchor: Core.TransactionUnspentOutput, buildTx: () => Promise<Transaction>, log?: AttemptLog): Promise<Transaction> {
  let earlier = log?.journal.get(log.key)?.attempts ?? [];
  let attempts: { tx: Transaction, id: string }[] = earlier.map((cbor) => {
    let tx = Transaction.fromCbor(Core.TxCBOR(cbor));
    return { tx, id: tx.getId() };
  });
  for (let { tx } of attempts) {
    if (!spendsInput(tx, anchor.input())) {
      throw new Error(`Journaled attempt ${tx.getId()} doesn't spend the anchor input ${anchor.input().transactionId()}#${anchor.input().index()}`);
    }
  }
  let lastError: unknown = undefined;
  for (let attempt = 1; attempt <= options.maxAttempts; attempt++) {
    if (attempt > 1) {
      await delay(options.retryDelayMs);
    }
    if (attempts.length > 0) {
      let landed = await findConfirmed(blaze.provider, attempts);
      if (landed) {
        console.log(`Earlier attempt ${landed.getId()} was confirmed`);
        return landed;
      }
    }

    let tx;
    try {
      tx = await buildTx();
    } catch (error) {
      console.log(`Attempt ${attempt}: couldn't build transaction: ${error}`);
      lastError = error;
      continue;
    }
    if (!spendsInput(tx, anchor.input())) {
      throw new Error(`Retried transaction ${tx.getId()} doesn't spend the anchor input ${anchor.input().transactionId()}#${anchor.input().index()}`);
    }
    await blaze.signTransaction(tx);

    if (!(await options.approve(tx))) {
      throw new Error("Aborted by operator");
    }

    // Journaled before it's submitted: a submission that seems to fail may
    // still have reached a node, so it counts as an attempt either way
    let id = tx.getId();
    attempts.push({ tx, id });
    if (log) {
      await log.journal.put(log.key, {
        anchor: anchor.toCbor(),
        attempts: attempts.map((a) => a.tx.toCbor()),
        plan: log.plan,
      });
    }
    try {
      await blaze.submitTransaction(tx);
    } catch (error) {
      console.log(`Attempt ${attempt}: submission failed: ${error}`);
      lastError = error;
      continue;
    }
    console.log(`Submitted (${id})...`);

    if (await blaze.provider.awaitTransactionConfirmation(id, options.confirmationTimeoutMs)) {
      console.log(`Confirmed ${id}`);
      return tx;
    }
    console.log(`Couldn't confirm transaction ${id}; retrying`);
    lastError = new Error(`transaction ${id} was not confirmed`);
  }

  let landed = await findConfirmed(blaze.provider, attempts);
  if (landed) {
    return landed;
  }
  let submitted = attempts.map((a) => a.id).join(", ") || "none";
  throw new Error(`Gave up after ${options.maxAttempts} attempts (submitted: ${submitted}): ${lastError}`);
}

type SigningKey =
  | { kind: "normal", hex: string }
  | { kind: "extended", key: Core.Ed25519PrivateKey };

// A stake signing key, as a cardano-cli signing key (see readSigningKeyFile)
export async function readStakeKey(store: RunStore, path: string): Promise<Core.Ed25519PrivateKey> {
  let skey = await readSigningKeyFile(store, path);
  return skey.kind == "normal" ? Core.Ed25519PrivateKey.fromNormalHex(Ed25519PrivateNormalKeyHex(skey.hex)) : skey.key;
}

// Accepts both normal (5820) and BIP32 extended (5880, e.g. derived from a mnemonic) cardano-cli signing keys
async function readSigningKeyFile(store: RunStore, filepath: string): Promise<SigningKey> {
  let contents = await store.readSecret(filepath);
  if (contents === undefined) {
    throw new Error(`readSigningKeyFile: signing key not found: ${filepath}`);
  }
  let json = JSON.parse(contents) as { cborHex: string };
  let skeyCbor = json.cborHex;
  if (skeyCbor.startsWith("5820") && skeyCbor.length == 4 + 64) {
    return { kind: "normal", hex: skeyCbor.slice(4) };
  } else if (skeyCbor.startsWith("5880") && skeyCbor.length == 4 + 256) {
    // cardano-cli layout is kL || kR || public key || chain code; signing only needs kL || kR
    let extendedHex = skeyCbor.slice(4, 4 + 128);
    return { kind: "extended", key: Core.Ed25519PrivateKey.fromExtendedHex(Core.Ed25519PrivateExtendedKeyHex(extendedHex)) };
  } else {
    throw new Error("readSigningKeyFile: invalid cbor signing key");
  }
}

// HotSingleWallet treats its key as a normal ed25519 seed, which yields the wrong public key for
// extended keys, so sign with the extended key directly and reuse ColdWallet for everything else
class ExtendedKeyWallet extends ColdWallet {
  private signingKey: Core.Ed25519PrivateKey;
  private publicKey: Core.Ed25519PublicKey;

  private constructor(signingKey: Core.Ed25519PrivateKey, publicKey: Core.Ed25519PublicKey, address: Core.Address, networkId: NetworkId, provider: Provider) {
    super(address, networkId, provider);
    this.signingKey = signingKey;
    this.publicKey = publicKey;
  }

  // Without an address, the wallet uses the key's enterprise address, like HotSingleWallet does
  static async create(signingKey: Core.Ed25519PrivateKey, networkId: NetworkId, provider: Provider, address?: Core.Address): Promise<ExtendedKeyWallet> {
    // Extended key operations go through libsodium, which must be initialized first
    await Core.initCrypto();
    let publicKey = await signingKey.toPublic();
    let keyHash = (await publicKey.hash()).hex();
    if (address) {
      let paymentPart = address.getProps().paymentPart;
      if (paymentPart?.type != Core.CredentialType.KeyHash || paymentPart.hash.toString() != keyHash.toString()) {
        throw new Error(`signing key ${keyHash} does not match payment credential of ${address.toBech32()}`);
      }
    } else {
      address = new Core.Address({
        type: Core.AddressType.EnterpriseKey,
        networkId,
        paymentPart: { type: Core.CredentialType.KeyHash, hash: Core.Hash28ByteBase16(keyHash) },
      });
    }
    return new ExtendedKeyWallet(signingKey, publicKey, address, networkId, provider);
  }

  async signTransaction(tx: Core.Transaction, partialSign: boolean = true): Promise<Core.TransactionWitnessSet> {
    if (!partialSign) {
      throw new Error("signTx: extended key wallet only supports partial signing = true");
    }
    let signature = await this.signingKey.sign(Core.HexBlob(tx.getId()));
    let vkw = new Core.VkeyWitness(this.publicKey.hex(), signature.hex());
    let tws = new Core.TransactionWitnessSet();
    tws.setVkeys(Core.CborSet.fromCore([vkw.toCore()], Core.VkeyWitness.fromCore));
    return tws;
  }
}

// Spends from and balances against the funding wallet, and adds the treasury
// admin's signature to transactions that require it (the pool withdrawals).
// Keeping the run's funds apart from the admin's address means the run never
// spends the admin's utxos; on preview those include a reference script that
// Blockfrost's listings don't report, so it looks like plain ada. The admin
// only signs when required, since Blaze sizes the fee for the witnesses the
// transaction needs.
export class AdminSigningWallet implements Wallet {
  private constructor(
    private funding: Wallet,
    private adminKey: Core.Ed25519PrivateKey,
    private adminPublicKey: Core.Ed25519PublicKey,
    private adminKeyHash: string,
  ) {}

  static async create(funding: Wallet, adminKey: Core.Ed25519PrivateKey): Promise<AdminSigningWallet> {
    await Core.initCrypto();
    let adminPublicKey = await adminKey.toPublic();
    return new AdminSigningWallet(funding, adminKey, adminPublicKey, (await adminPublicKey.hash()).hex());
  }

  async signTransaction(tx: Core.Transaction, partialSign: boolean): Promise<Core.TransactionWitnessSet> {
    let witnesses = await this.funding.signTransaction(tx, partialSign);
    let required: string[] = tx.body().requiredSigners()?.toCore() ?? [];
    if (required.includes(this.adminKeyHash)) {
      let signature = await this.adminKey.sign(HexBlob(tx.getId()));
      let vkeys = witnesses.vkeys()?.toCore() ?? [];
      witnesses.setVkeys(CborSet.fromCore([...vkeys, new VkeyWitness(this.adminPublicKey.hex(), signature.hex()).toCore()], VkeyWitness.fromCore));
    }
    return witnesses;
  }

  getNetworkId() { return this.funding.getNetworkId(); }
  getUnspentOutputs() { return this.funding.getUnspentOutputs(); }
  getBalance() { return this.funding.getBalance(); }
  getUsedAddresses() { return this.funding.getUsedAddresses(); }
  getUnusedAddresses() { return this.funding.getUnusedAddresses(); }
  getChangeAddress() { return this.funding.getChangeAddress(); }
  getRewardAddresses() { return this.funding.getRewardAddresses(); }
  signData(address: Core.Address, payload: string) { return this.funding.signData(address, payload); }
  postTransaction(tx: Core.Transaction) { return this.funding.postTransaction(tx); }
  getCollateral() { return this.funding.getCollateral(); }
}

export async function setupBlaze(args: any): Promise<{ blaze: Blaze<Provider, Wallet>, provider: Provider }> {
  return await setupBlazeWithStore(fileRunStore(), args);
}

export async function setupBlazeWithStore(store: RunStore, args: any): Promise<{ blaze: Blaze<Provider, Wallet>, provider: Provider }> {
  let isMainnet = args.mainnet || false;
  let skeyFilePath = args.skeyFile;
  if (!args.blockfrostKeyFile) {
    throw new Error("Missing blockfrost key path");
  }
  let projectId = await store.readSecret(args.blockfrostKeyFile);
  if (projectId === undefined) {
    throw new Error(`blockfrost key not found: ${args.blockfrostKeyFile}`);
  }

  let provider: Provider;
  if (isMainnet) {
    provider = new Blockfrost({
      network: "cardano-mainnet",
      projectId,
    });
  } else {
    provider = new Blockfrost({
      network: "cardano-preview",
      projectId,
    });
  }

  let network: NetworkId;
  if (isMainnet) {
    network = NetworkId.Mainnet;
  } else {
    network = NetworkId.Testnet;
  }

  let wallet: Wallet;
  if (skeyFilePath) {
    let skey = await readSigningKeyFile(store, skeyFilePath);
    if (skey.kind == "normal") {
      wallet = new HotSingleWallet(Ed25519PrivateNormalKeyHex(skey.hex), network, provider);
    } else {
      let address = args.walletAddress ? Core.addressFromBech32(args.walletAddress) : undefined;
      wallet = await ExtendedKeyWallet.create(skey.key, network, provider, address);
    }
  } else {
    wallet = new ColdWallet(Core.addressFromBech32(args.walletAddress), network, provider);
  }
  // When the treasury admin isn't the wallet
  if (args.adminSkeyFile) {
    let admin = await readSigningKeyFile(store, args.adminSkeyFile);
    wallet = await AdminSigningWallet.create(wallet, admin.kind == "normal" ? Core.Ed25519PrivateKey.fromNormalHex(Core.Ed25519PrivateNormalKeyHex(admin.hex)) : admin.key);
  }

  let blaze = await Blaze.from(provider, wallet);

  return {
    blaze,
    provider,
  };
}

interface AutoWithdrawOptions {
  // Every address the protocol's pools live at
  poolAddresses: string[],
  needed: bigint,
  walletAddress: Address,
  blueprint: Blueprint,
  stableBlueprint: Blueprint | undefined,
  blaze: Blaze<Provider, Wallet>,
  provider: Provider,
  references: TransactionInput[],
  // Undefined means a dry run: build the withdrawals without submitting them
  retry: RetryOptions | undefined,
  withheldAddress: Address,
  signers: string,
  txLogDir: string,
  todo: { pools: PoolTodo[], change: Core.TransactionUnspentOutput[] } | undefined,
  stable: boolean | undefined,
  // Idents of pools not to withdraw from
  skipPools: string[],
  // Where to journal the withdrawals, so a rerun finishes the ones this run
  // started instead of planning them again
  journal?: Journal,
}

// A references file is a JSON list of { txHash, index } pointing at the utxos
// that hold the reference scripts
export async function readReferences(store: RunStore, path: string): Promise<TransactionInput[]> {
  let refs = await store.readJSON(path);
  if (refs === undefined) {
    throw new Error(`readReferences: references not found: ${path}`);
  }
  let referenceRefs = [];
  for (let utxoRef of refs) {
    referenceRefs.push(
      new TransactionInput(
        TransactionId.fromHexBlob(utxoRef.txHash),
        BigInt(utxoRef.index),
      )
    );
  }
  return referenceRefs;
}

async function cliRetryOptions(submit: boolean | undefined, forceSubmit: boolean | undefined): Promise<RetryOptions | undefined> {
  if (!submit && !forceSubmit) {
    return undefined;
  }
  return { ...defaultRetryOptions, approve: await cliApprover(!!forceSubmit) };
}

export async function makeAutoWithdrawOptions(argv: any, blaze: Blaze<Provider, Wallet>, provider: Provider): Promise<AutoWithdrawOptions> {
  let bp = decodeBlueprint(fs.readFileSync(argv.blueprint, "utf8"));
  let stableBlueprint = undefined;
  if (argv.stable) {
    stableBlueprint = decodeBlueprint(fs.readFileSync(argv.stableBlueprint, "utf8"));
  }
  let needed = 0n;
  if (!argv.stable) {
    let reportJson = fs.readFileSync(argv.reportFile, "utf8");
    let report = decodeReportFromJson(reportJson);
    needed = report.payments.protocolFeesNeeded;
  }
  return {
    poolAddresses: [argv.poolAddress].flat(),
    needed: needed,
    walletAddress: Core.addressFromBech32(argv.walletAddress),
    blueprint: bp,
    stableBlueprint: stableBlueprint,
    blaze: blaze,
    provider: provider,
    references: await readReferences(fileRunStore(), argv.references),
    retry: await cliRetryOptions(argv.submit, argv.forceSubmit),
    signers: argv.signers,
    withheldAddress: Core.addressFromBech32(argv.withheldAddress),
    txLogDir: argv.txLogDir,
    stable: argv.stable,
    todo: undefined,
    // A list from a config, or comma separated on the command line
    skipPools: typeof argv.skipPools == "string" ? argv.skipPools.split(",") : (argv.skipPools ?? []),
  }
}

export interface Report {
  feesPaid: FeesPaid,
  totalScoopers: bigint,
  payments: ExtraPayments,
  delegatedScoopers: string[],
  // Payment fields the report has that we don't know how to pay
  unrecognizedPayments: string[],
}

const RECOGNIZED_PAYMENTS = [
  "tokenHoldersFee",
  "yieldFarming",
  "flat",
  "totalPayout",
  "protocolFeesNeeded",
  "totalScooperPayout",
  "stakingRewardsNeeded",
];

type FeesPaid = Map<string, bigint>;

interface ExtraPayments {
  tokenHoldersFee: bigint,
  yieldFarming: bigint,
  flat: bigint,
  totalPayout: bigint,
  protocolFeesNeeded: bigint,
}

type Addresses = Map<string, Address>;

export function decodeAddressesFromJson(json: string): Addresses {
  let obj = JSON.parse(json);
  let addresses = new Map();
  for (const [name, addrs] of Object.entries(obj.scoopers)) {
    let addr = Core.addressFromBech32((addrs as { reward: string }).reward);
    addresses.set(name, addr);
  }
  return addresses;
}

export function decodeReportFromJson(json: string): Report {
  let obj = JSON.parse(json);
  let report: Report = {
    feesPaid: new Map(),
    totalScoopers: 0n,
    payments: {
      tokenHoldersFee: 0n,
      yieldFarming: 0n,
      flat: 0n,
      totalPayout: 0n,
      protocolFeesNeeded: 0n,
    },
    delegatedScoopers: [],
    unrecognizedPayments: [],
  };

  report.delegatedScoopers = obj.delegatedScoopers ?? [];

  for (const [scooperName, feesPaid] of Object.entries(obj.feesPaid)) {
    report.feesPaid.set(scooperName, BigInt(feesPaid as number));
  }
  if (!obj.totalScoopers) {
    throw new Error("Missing 'totalScoopers'");
  }
  report.totalScoopers = BigInt(obj.totalScoopers);

  if (!obj.payments) {
    throw new Error("Missing 'payments'");
  }
  if (obj.payments.yieldFarming === undefined) {
    throw new Error("Missing 'payments.yieldFarming'");
  }
  report.payments.yieldFarming = BigInt(obj.payments.yieldFarming);
  if (obj.payments.tokenHoldersFee === undefined) {
    throw new Error("Missing 'payments.tokenHoldersFee'");
  }
  report.payments.tokenHoldersFee = BigInt(obj.payments.tokenHoldersFee);

  if (obj.payments.flat === undefined) {
    throw new Error("Missing 'payments.flat'");
  }
  report.payments.flat = BigInt(obj.payments.flat);

  if (obj.payments.totalPayout === undefined) {
    throw new Error("Missing 'payments.totalPayout'");
  }
  report.payments.totalPayout = BigInt(obj.payments.totalPayout);

  if (obj.payments.protocolFeesNeeded === undefined) {
    throw new Error("Missing 'payments.protocolFeesNeeded'");
  }
  report.payments.protocolFeesNeeded = BigInt(obj.payments.protocolFeesNeeded);

  report.unrecognizedPayments = Object.keys(obj.payments).filter((k) => !RECOGNIZED_PAYMENTS.includes(k));

  return report;
}

// Checks that the payout pays out the whole report under the current
// allocation: 35% of revenue to yield farming and 10% to token holders, with
// the scoopers' share and the rest computed by the report. Yield farming is paid
// in SUNDAE bought with its share, but counts toward the total here.
export function checkPayoutTotals(report: Report, payments: Payment[]) {
  if (report.unrecognizedPayments.length > 0) {
    throw new Error(`Report has payments the payout doesn't make: ${report.unrecognizedPayments.join(", ")}`);
  }
  let { yieldFarming, tokenHoldersFee, totalPayout } = report.payments;
  // Each share is rounded to the lovelace, so allow for that
  let skew = yieldFarming * 10n - tokenHoldersFee * 35n;
  if (skew < -45n || skew > 45n) {
    throw new Error(`Yield farming (${yieldFarming}) and token holders (${tokenHoldersFee}) aren't split 35:10`);
  }
  let paid = yieldFarming + tokenHoldersFee;
  for (let payment of payments) {
    paid += payment.lovelace;
  }
  // Again allowing for each scooper's payment to be rounded
  let difference = paid - totalPayout;
  if (difference < -BigInt(payments.length) || difference > BigInt(payments.length)) {
    throw new Error(`Payments add up to ${paid}, but the report's total payout is ${totalPayout}`);
  }
}

interface Payment {
  address: Address,
  lovelace: bigint,
}

// Given a revenue report, compute a list of payments to scoopers, and a list of
// additional payments according to the scooper payment agreement
export function computePayments(report: Report, addresses: Addresses): Payment[] {
  let payments = [];
  for (const [scooperName, feesPaid] of report.feesPaid) {
    let resolvedAddress = addresses.get(scooperName);
    if (!resolvedAddress) {
      throw new Error(`Couldn't resolve an address for scooper ${scooperName}`);
    }
    let flat = report.payments.flat;
    if (report.delegatedScoopers.includes(scooperName)) {
      // Skip rewards to delegated scoopers 
      flat = 0n;
    }
    let totalPayment = feesPaid + flat;
    payments.push({ address: resolvedAddress, lovelace: totalPayment });
  }
  return payments;
}

export function displayPreviousMonth(date: Date) {
  let month = date.getMonth();
  let year = date.getFullYear();
  if (month == 0) {
    year -= 1;
    month = 12;
  }
  return `${year}-${month.toString().padStart(2, '0')}`;
}

export interface BuildPayoutOptions {
  changeUtxos: Core.TransactionUnspentOutput[],
  blaze: Blaze<Provider, Wallet>,
  report: Report,
  tokenHoldersDestination: Address,
  yieldFarmingDestination: Address,
  yieldFarmingAmount: bigint,
  scooperPayments: Payment[],
  // Undefined means a dry run: build the payout without submitting it
  approve: ((tx: Transaction) => Promise<boolean>) | undefined,
  addresses: Addresses,
  txLogDir: string,
  sundaeAssetId: string,
  // The month being paid out, as YYYY-MM, for the transaction metadata
  month: string,
}

const MAINNET_SUNDAE = "9a9693a9a37912a5097918f97918d15240c92ab729a0b7c4aa144d7753554e444145";

// --sundaeAssetId, which only defaults on mainnet
export function sundaeAssetId(argv: any): string {
  if (argv.sundaeAssetId) {
    return argv.sundaeAssetId;
  }
  if (argv.mainnet) {
    return MAINNET_SUNDAE;
  }
  throw new Error("Expected --sundaeAssetId (or sundaeAssetId in the config) off mainnet");
}

// Build the revenue report from the scooper report CSV. Staking rewards are
// either what the stake withdrawals withheld (--stakingRewardsFiles, as written
// by their --stakingRewardsOut), queried (--stakeAddresses, their current
// withdrawable balances) or given (--totalStakingRewards).
async function doBuildReport(argv: any) {
  let delegated = { extraScoopers: [], delegatedScoopers: [] };
  if (argv.delegatedScoopersFile) {
    delegated = JSON.parse(fs.readFileSync(argv.delegatedScoopersFile, "utf8"));
  }
  let stakingRewards: Record<string, bigint> = {};
  if (argv.stakingRewardsFiles) {
    for (let file of String(argv.stakingRewardsFiles).split(",")) {
      for (let [stakeAddress, amount] of Object.entries(JSON.parse(fs.readFileSync(file, "utf8")))) {
        if (stakeAddress in stakingRewards) {
          throw new Error(`${stakeAddress} appears in more than one staking rewards file`);
        }
        stakingRewards[stakeAddress] = BigInt(amount as string);
      }
    }
  } else if (argv.stakeAddresses) {
    let store = fileRunStore();
    let rewardBalance = await blockfrostRewardBalance(store, argv.blockfrostKeyFile, !!argv.mainnet);
    for (let stakeAddress of String(argv.stakeAddresses).split(",")) {
      let amount = await rewardBalance(stakeAddress as Core.RewardAccount);
      if (amount == 0n) {
        throw new Error(`No withdrawable rewards at ${stakeAddress}; have they already been withdrawn?`);
      }
      stakingRewards[stakeAddress] = amount;
    }
  } else if (argv.totalStakingRewards !== undefined) {
    stakingRewards = { total: BigInt(argv.totalStakingRewards) };
  } else {
    throw new Error("Expected --stakingRewardsFiles, --stakeAddresses or --totalStakingRewards");
  }
  let report = buildReport({
    rows: parseScooperCsv(fs.readFileSync(argv.rewardsFile, "utf8")),
    scooperAddresses: JSON.parse(fs.readFileSync(argv.scooperAddresses, "utf8")).scoopers,
    extraScoopers: delegated.extraScoopers,
    delegatedScoopers: delegated.delegatedScoopers,
    stakingRewards,
    extraStableswapRevenue: BigInt(argv.extraStableswapRevenue ?? 0),
  });
  fs.writeFileSync(argv.outFile, reportToJson(report));
}

export async function doPayout(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);

  let address = Core.addressFromBech32(argv.walletAddress);

  let addressesJson = fs.readFileSync(argv.addressesFile, "utf8");
  let addresses = decodeAddressesFromJson(addressesJson);
  let reportJson = fs.readFileSync(argv.reportFile, "utf8");
  let report = decodeReportFromJson(reportJson);
  let payments = computePayments(report, addresses);
  checkPayoutTotals(report, payments);

  // Payouts are normally run early in the month for the previous month
  let month = argv.month ?? displayPreviousMonth(new Date());
  if (!/^\d{4}-\d{2}$/.test(month)) {
    throw new Error(`Expected --month as YYYY-MM, got ${month}`);
  }
  console.log(`Paying out revenue for ${month}`);

  let sundae = sundaeAssetId(argv);
  // The SUNDAE bought for yield farming is in the payout of its swap order
  let utxos = await collectChangeMa(provider, address, payoutChangeNeeded(report, sundae, BigInt(argv.yieldFarmingAmount)), true);

  let options: BuildPayoutOptions = {
    blaze: blaze,
    changeUtxos: utxos,
    report: report,
    yieldFarmingDestination: Core.addressFromBech32(argv.yieldFarmingDestination),
    yieldFarmingAmount: BigInt(argv.yieldFarmingAmount),
    tokenHoldersDestination: Core.addressFromBech32(argv.tokenHoldersDestination),
    approve: argv.submit || argv.forceSubmit ? await cliApprover(!!argv.forceSubmit) : undefined,
    scooperPayments: payments,
    addresses: addresses,
    txLogDir: argv.txLogDir,
    sundaeAssetId: sundae,
    month,
  };
  await payout(options);
}

// Submits the transaction that buildTx makes and waits for it to confirm (see
// submitAndAwaitWithRetry), or in a dry run, builds it once and prints it to be
// signed and submitted elsewhere
async function submitOrPrint(blaze: Blaze<Provider, Wallet>, retry: RetryOptions | undefined, anchor: Core.TransactionUnspentOutput, txLogDir: string, label: string, log: AttemptLog | undefined, buildTx: () => Promise<Transaction>): Promise<Transaction> {
  if (retry) {
    return await submitAndAwaitWithRetry(blaze, retry, anchor, buildTx, log);
  }
  let tx = await buildTx();
  if (txLogDir) {
    fs.writeFileSync(`${txLogDir}/${tx.getId()}-${label}.tx`, tx.toCbor());
  }
  console.log(`Please sign and submit this transaction: ${envelope(tx.toCbor())}`);
  return tx;
}

// The whole reward balance, which a withdrawal must take
async function balanceToWithdraw(rewardBalance: RewardBalance, stakeAddress: Core.RewardAccount, minimum: bigint = 1n): Promise<bigint> {
  let balance = await rewardBalance(stakeAddress);
  if (balance == 0n) {
    throw new Error(`No rewards to withdraw from ${stakeAddress}; have they already been withdrawn?`);
  }
  if (balance < minimum) {
    throw new Error(`Only ${balance} lovelace to withdraw from ${stakeAddress}, less than the minimum of ${minimum}; leave it for next month`);
  }
  return balance;
}

function withdrawnBy(tx: Transaction, stakeAddress: Core.RewardAccount): bigint {
  let withdrawn = tx.body().withdrawals()?.get(stakeAddress);
  if (withdrawn === undefined) {
    throw new Error(`Transaction ${tx.getId()} doesn't withdraw from ${stakeAddress}`);
  }
  return withdrawn;
}

export interface WithdrawStakeResult {
  tx: Transaction,
  // The whole balance withdrawn
  withdrawn: bigint,
  // What wasn't paid to the treasury, i.e. this month's staking revenue
  withheld: bigint,
}

export interface WithdrawGenericStakeOptions {
  blaze: Blaze<Provider, Wallet>,
  provider: Provider,
  walletAddress: Address,
  stakeAddress: Core.RewardAccount,
  rewardBalance: RewardBalance,
  // Signs for the stake address. Without it the transaction can only be built,
  // for the stake key's holder to co-sign and submit.
  stakeKey: Ed25519PrivateKey | undefined,
  // Undefined means a dry run: build the withdrawal without submitting it
  retry: RetryOptions | undefined,
  txLogDir: string,
  // Where a submitted withdrawal's attempts are kept, so a rerun finishes it
  // rather than starting another
  journal?: Journal,
}

// Withdraw the whole reward balance of a key stake address into the wallet
export async function withdrawGenericStake(options: WithdrawGenericStakeOptions): Promise<WithdrawStakeResult> {
  if (options.retry && !options.stakeKey) {
    throw new Error("Can't submit a generic stake withdrawal without the stake key");
  }
  // Fail now rather than after every retry, unless an earlier run journaled a
  // withdrawal, which may already have emptied the balance
  if (!options.journal?.get("0")) {
    await balanceToWithdraw(options.rewardBalance, options.stakeAddress);
  }
  let change = await journaledAnchor(options.journal, "0", () => findChange(options.provider, options.walletAddress, 2_000_000n));
  let log = options.journal && { journal: options.journal, key: "0", plan: {} };

  let tx = await submitOrPrint(options.blaze, options.retry, change, options.txLogDir, "withdraw-generic-stake", log, async () => {
    // Looked up on every attempt, since the balance changes each epoch
    let withdrawn = await balanceToWithdraw(options.rewardBalance, options.stakeAddress);
    const tx = options.blaze.newTransaction();
    tx.addInput(change);
    tx.addWithdrawal(options.stakeAddress, withdrawn);
    let completed = await tx.complete({ useCoinSelection: false });
    if (options.stakeKey) {
      await signWithStakeKey(completed, options.stakeKey);
    }
    return completed;
  });
  let withdrawn = withdrawnBy(tx, options.stakeAddress);
  return { tx, withdrawn, withheld: withdrawn };
}

// Adds the stake key's witness to any already on the transaction
async function signWithStakeKey(tx: Transaction, key: Ed25519PrivateKey) {
  // The key's own sign handles extended keys as well as normal ones
  const sig = await key.sign(HexBlob(tx.getId()));
  const stakePublicKey = await key.toPublic();
  const stakeVkw = new VkeyWitness(stakePublicKey.hex(), sig.hex());
  let tws = tx.witnessSet();
  let vkeys = tws.vkeys()?.toCore() ?? [];
  tws.setVkeys(CborSet.fromCore([...vkeys, stakeVkw.toCore()], VkeyWitness.fromCore));
  tx.setWitnessSet(tws);
}

// The pool stake withdrawal pays the treasury at least this, which is also
// the least it can withdraw
export const POOL_STAKE_TREASURY_AMOUNT = 2_000_000n;
// Less than this left over goes to the treasury too, rather than making an
// output under min-ADA
const MIN_WITHHELD_OUTPUT = 1_000_000n;

// The treasury's share of a pool stake withdrawal: a flat 2 ADA, or more if
// the settings' treasury allowance doesn't let us withhold the rest. (The
// pool_stake validator requires at least the withdrawal less the allowance.)
export function poolStakeTreasuryShare(withdrawn: bigint, allowance: SettingsDatum["treasuryAllowance"]): bigint {
  let required = withdrawn - withdrawn * allowance.numerator / allowance.denominator;
  let treasury = required > POOL_STAKE_TREASURY_AMOUNT ? required : POOL_STAKE_TREASURY_AMOUNT;
  if (withdrawn - treasury < MIN_WITHHELD_OUTPUT) {
    return withdrawn;
  }
  return treasury;
}

export interface WithdrawPoolStakeRewardsOptions {
  blaze: Blaze<Provider, Wallet>,
  provider: Provider,
  walletAddress: Address,
  stakeAddress: Core.RewardAccount,
  rewardBalance: RewardBalance,
  blueprint: Blueprint,
  signers: string,
  withheldAddress: Address,
  // Undefined means a dry run: build the withdrawal without submitting it
  retry: RetryOptions | undefined,
  txLogDir: string,
  // Where to journal the withdrawal, so a rerun finds one that landed
  journal?: Journal,
}

// Withdraw the whole reward balance of the pool stake script, paying the
// treasury in the settings its share (see poolStakeTreasuryShare) and the rest
// to the withheld address
export async function withdrawPoolStakeRewards(options: WithdrawPoolStakeRewardsOptions): Promise<WithdrawStakeResult> {
  // Fail now rather than after every retry, unless an earlier run journaled a
  // withdrawal, which may already have emptied the balance
  if (!options.journal?.get("0")) {
    await balanceToWithdraw(options.rewardBalance, options.stakeAddress, POOL_STAKE_TREASURY_AMOUNT);
  }

  const settingsAddress = new Core.Address({
    type: Core.AddressType.EnterpriseScript,
    networkId: options.provider.network,
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(options.blueprint.settingsSpend.hash),
    },
  });
  const settings = await findSettings(options.provider, settingsAddress, options.blueprint.settingsSpend.hash);
  let settingsDatumCbor = settings.output().datum()?.asInlineData()?.toCbor();
  if (!settingsDatumCbor) {
    throw new Error("Couldn't get settings datum");
  }
  let settingsDatum = decodeSettingsDatum(decoder(fromHex(settingsDatumCbor)));
  let treasuryAddress = Core.Address.fromBytes(Core.HexBlob(settingsDatum.treasuryAddress.bytes(options.provider.network)));

  // Spent by every attempt, and the collateral
  let change = await journaledAnchor(options.journal, "0", () => findChange(options.provider, options.walletAddress, 5_000_000n));
  let log = options.journal && { journal: options.journal, key: "0", plan: {} };

  let tx = await submitOrPrint(options.blaze, options.retry, change, options.txLogDir, "withdraw-sundae-stake", log, async () => {
    // Looked up on every attempt, since the balance changes each epoch
    let withdrawn = await balanceToWithdraw(options.rewardBalance, options.stakeAddress, POOL_STAKE_TREASURY_AMOUNT);
    const tx = options.blaze.newTransaction();
    tx.addInput(change);
    tx.addWithdrawal(options.stakeAddress, withdrawn, PlutusData.fromCbor(HexBlob("00")));
    tx.addReferenceInput(settings);
    for (let s of options.signers.split(",")) {
      tx.addRequiredSigner(Core.Ed25519KeyHashHex(s));
    }

    // The treasury output comes first, since the result reads it from there
    let treasuryAmount = poolStakeTreasuryShare(withdrawn, settingsDatum.treasuryAllowance);
    let treasuryDatum = PlutusData.fromCbor(HexBlob("d87980"));
    if (settingsDatum.treasuryAddress.paymentTag == 121n) {
      tx.payAssets(treasuryAddress, new Value(treasuryAmount), treasuryDatum);
    } else {
      tx.lockAssets(treasuryAddress, new Value(treasuryAmount), treasuryDatum);
    }
    if (withdrawn > treasuryAmount) {
      tx.payAssets(options.withheldAddress, new Value(withdrawn - treasuryAmount));
    }

    tx.provideScript(Script.newPlutusV2Script(new PlutusV2Script(HexBlob(options.blueprint.poolStake.validator))));
    tx.provideCollateral([change]);
    return await tx.complete({ useCoinSelection: false });
  });
  let withdrawn = withdrawnBy(tx, options.stakeAddress);
  return { tx, withdrawn, withheld: withdrawn - tx.body().outputs()[0].amount().coin() };
}

// --withdrawnAmount, or else the current balance from Blockfrost
async function cliRewardBalance(argv: any): Promise<RewardBalance> {
  if (argv.withdrawnAmount !== undefined) {
    let amount = BigInt(argv.withdrawnAmount);
    return async () => amount;
  }
  let store = fileRunStore();
  return await blockfrostRewardBalance(store, argv.blockfrostKeyFile, !!argv.mainnet);
}

// Writes { stakeAddress: lovelace withheld } for --buildReport's
// --stakingRewardsFiles
function writeStakingRewards(path: string | undefined, stakeAddress: string, withheld: bigint) {
  if (path) {
    fs.writeFileSync(path, JSON.stringify({ [stakeAddress]: withheld.toString() }));
  }
}

async function doWithdrawGenericStake(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let stakeKey = argv.stakeKeyFile ? await readStakeKey(fileRunStore(), argv.stakeKeyFile) : undefined;
  let { withdrawn, withheld } = await withdrawGenericStake({
    blaze,
    provider,
    walletAddress: Core.addressFromBech32(argv.walletAddress),
    stakeAddress: argv.stakeAddress,
    rewardBalance: await cliRewardBalance(argv),
    stakeKey,
    retry: await cliRetryOptions(argv.submit, argv.forceSubmit),
    txLogDir: argv.txLogDir,
  });
  console.log(`Withdraws ${withdrawn}, of which ${withheld} is withheld from the treasury`);
  writeStakingRewards(argv.stakingRewardsOut, argv.stakeAddress, withheld);
}

async function doWithdrawPoolStakeRewards(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let { withdrawn, withheld } = await withdrawPoolStakeRewards({
    blaze,
    provider,
    walletAddress: Core.addressFromBech32(argv.walletAddress),
    stakeAddress: argv.stakeAddress,
    rewardBalance: await cliRewardBalance(argv),
    blueprint: decodeBlueprint(fs.readFileSync(argv.blueprint, "utf8")),
    signers: argv.signers as string,
    withheldAddress: Core.addressFromBech32(argv.withheldAddress),
    retry: await cliRetryOptions(argv.submit, argv.forceSubmit),
    txLogDir: argv.txLogDir,
  });
  console.log(`Withdraws ${withdrawn}, of which ${withheld} is withheld from the treasury`);
  writeStakingRewards(argv.stakingRewardsOut, argv.stakeAddress, withheld);
}

// The yield farming payment is SUNDAE, with this much ada
const YIELD_FARMING_ADA = 2_000_000n;

// What the payout spends: every payment in ada except yield farming, whose ada
// was already spent on the SUNDAE it pays instead, plus a margin for the fee
// and change
export function payoutChangeNeeded(report: Report, sundaeAssetId: string, yieldFarmingAmount: bigint): Multiasset {
  let need = new Multiasset();
  need.addAsset("", report.payments.totalPayout - report.payments.yieldFarming + YIELD_FARMING_ADA + 20_000_000n);
  need.addAsset(sundaeAssetId, yieldFarmingAmount);
  return need;
}

export async function buildPayout(options: BuildPayoutOptions): Promise<Transaction> {
  const tx = options.blaze.newTransaction();

  for (const change of options.changeUtxos) {
    tx.addInput(change);
  }

  for (const payment of options.scooperPayments) {
    tx.payAssets(payment.address, new Core.Value(payment.lovelace));
  }
  tx.payAssets(
    options.tokenHoldersDestination,
    new Core.Value(options.report.payments.tokenHoldersFee),
  );
  let yieldFarmingSundaeValue = new Multiasset();
  yieldFarmingSundaeValue.addAsset("", YIELD_FARMING_ADA);
  yieldFarmingSundaeValue.addAsset(options.sundaeAssetId, options.yieldFarmingAmount);
  tx.payAssets(
    options.yieldFarmingDestination,
    yieldFarmingSundaeValue.toCoreValue(),
  );

  let mm = new Map([
    [
      "msg", 
      [
        `Sundae Revenue ${options.month}`
      ]
    ]
  ]);

  let mDatum = Core.Metadatum.fromCore(mm);

  let mContents = new Map();
  mContents.set(674, mDatum);

  let breakdownMeta = new Map();
  for (const [name, fees] of options.report.feesPaid) {
    let address = options.addresses.get(name);
    if (!address) {
      throw new Error(`No known address for ${name}`);
    }
    let paymentCredHash = address.getProps().paymentPart!.hash;
    let flat = options.report.payments.flat;
    // Skip rewards to delegated scoopers
    if (options.report.delegatedScoopers.includes(name)) {
      flat = 0n;
    }
    breakdownMeta.set(
      fromHex(paymentCredHash),
      new Map([
        ["fees", fees],
        ["rewards", flat]
      ]),
    );
  }
  mContents.set(73115, Core.Metadatum.fromCore(breakdownMeta));
  let m = new Core.Metadata(mContents);
  let auxData = Core.AuxiliaryData.fromCore({
    blob: m.toCore(),
  });
  tx.setAuxiliaryData(auxData);

  tx.useCoinSelector((inputs, dearth) => {
    return {
      selectedInputs: [],
      selectedValue: new Value(0n),
      inputs: [],
      leftoverInputs: [],
    }
  });

  let completed = await tx.complete({ useCoinSelection: false });

  // Blaze raises outputs below min-ADA out of change, which would quietly
  // overpay. Payments are added first, in order, so check them by index.
  let expected = [
    ...options.scooperPayments.map((p) => p.lovelace),
    options.report.payments.tokenHoldersFee,
  ];
  let outputs = completed.body().outputs();
  for (let i = 0; i < expected.length; i++) {
    if (outputs[i].amount().coin() != expected[i]) {
      throw new Error(`Payout output ${i} would pay ${outputs[i].amount().coin()} instead of ${expected[i]}`);
    }
  }
  return completed;
}

export async function payout(options: BuildPayoutOptions): Promise<Transaction> {
  let completed = await buildPayout(options);
  if (!options.approve) {
    if (options.txLogDir) {
      let txid = completed.getId();
      fs.writeFileSync(`${options.txLogDir}/${txid}-payout.tx`, completed.toCbor());
    }
    console.log(`Please sign and submit this transaction: ${envelope(completed.toCbor())}`);
    return completed;
  }

  await options.blaze.signTransaction(completed);
  if (!(await options.approve(completed))) {
    throw new Error("Aborted by operator");
  }
  await options.blaze.submitTransaction(completed);
  console.log("Submitted");
  return completed;
}

function isChange(utxo: Core.TransactionUnspentOutput): boolean {
  // Skip utxos with assets
  let ma = utxo.output().amount().multiasset();
  if (ma != undefined && ma.size > 0) {
    return false;
  }
  // Skip utxos with scripts
  if (utxo.output().scriptRef()) {
    return false;
  }
  // Skip utxos with datums
  if (utxo.output().datum()) {
    return false;
  }
  if (utxo.output().amount().coin() < 2_000_000n) {
    return false;
  }
  return true;
}

class DryLedger {
  utxos: Map<string, TransactionOutput>;
  constructor() {
    this.utxos = new Map(); 
  }

  getUnspentTransactionOutputs(): Core.TransactionUnspentOutput[] {
    let out = [];
    for (let [s, output] of this.utxos) {
      let [txidHex, index] = s.split("#");
      let utxo = new Core.TransactionUnspentOutput(
        new Core.TransactionInput(Core.TransactionId(txidHex), BigInt(index)),
        output,
      );
      out.push(utxo);
    }
    return out;
  }

  update(transaction: Transaction) {
    let thisTxId = transaction.getId();
    for (let input of transaction.body().inputs().values()) {
      let txinStr = `${input.transactionId()}#${input.index}`;
      this.utxos.delete(txinStr);
    }

    let outputIndex = 0n;
    for (let output of transaction.body().outputs()) {
      let txinStr = `${thisTxId}#${outputIndex}`;
      this.utxos.set(txinStr, output);
      outputIndex += 1n;
    }
  }
}

function getOutputs(txBody: Core.TransactionBody): Core.TransactionUnspentOutput[] {
  let txid = txBody.hash();
  let outs = txBody.outputs();

  let ret = [];
  let i = 0n;
  for (let out of outs) {
    let input = new Core.TransactionInput(txid, i);
    let utxo = new Core.TransactionUnspentOutput(
      input,
      out,
    );
    ret.push(utxo);
    i++;
  }
  return ret;
}

// Withdrawal txs lay out their outputs as [pool, treasury, withheld?, change].
// The builders leave out the withheld output when there's nothing to withhold,
// so it can't be assumed to be at index 2.
export function withdrawalOutputs(tx: Transaction): { reward: Core.TransactionUnspentOutput | undefined, walletOutputs: Core.TransactionUnspentOutput[] } {
  let outs = getOutputs(tx.body());
  let walletOutputs = outs.slice(2);
  let reward = walletOutputs.length > 1 ? walletOutputs[0] : undefined;
  return { reward, walletOutputs };
}

export interface MakeChangeUtxosOptions {
  blaze: Blaze<Provider, Wallet>,
  provider: Provider,
  walletAddress: Address,
  count: bigint,
  amount: bigint,
  // Undefined means a dry run: build the transaction without submitting it
  retry: RetryOptions | undefined,
  txLogDir: string,
}

// Collected on top of the new outputs, to pay the fee and leave the change
// output min-ADA for any tokens it carries
const CHANGE_MARGIN = 5_000_000n;

// Split wallet funds into `count` ada-only outputs of `amount` each, for the
// later steps to spend. Returns the new outputs.
export async function makeChangeUtxos(options: MakeChangeUtxosOptions): Promise<Core.TransactionUnspentOutput[]> {
  let inputs = await collectChangeAllowingAssets(options.provider, options.walletAddress, options.count * options.amount + CHANGE_MARGIN);

  let tx = await submitOrPrint(options.blaze, options.retry, inputs[0], options.txLogDir, "make-change", undefined, async () => {
    const tx = options.blaze.newTransaction();
    for (const input of inputs) {
      tx.addInput(input);
    }
    for (let i = 0n; i < options.count; i++) {
      tx.payAssets(options.walletAddress, new Core.Value(options.amount));
    }
    return await tx.complete({ useCoinSelection: false });
  });
  return getOutputs(tx.body()).slice(0, Number(options.count));
}

async function doMakeChangeUtxos(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  await makeChangeUtxos({
    blaze,
    provider,
    walletAddress: Core.addressFromBech32(argv.walletAddress ?? argv.address),
    count: BigInt(argv.count),
    amount: BigInt(argv.amount),
    retry: await cliRetryOptions(argv.submit, argv.forceSubmit),
    txLogDir: argv.txLogDir,
  });
}

// One pool's withdrawal, and the change that pays for it and anchors it
interface WithdrawalJob {
  ident: string,
  amount: bigint,
  // Stable pools only
  amountA: bigint,
  amountB: bigint,
  change: Core.TransactionUnspentOutput,
}

export async function autoWithdrawRewards(options: AutoWithdrawOptions): Promise<{ change: Core.TransactionUnspentOutput[], rewards: Core.TransactionUnspentOutput[], withheld: Multiasset }> {
  // 1. 'queryPools': Compute optimal set of pools to withdraw from:
  //   a. Query all withdrawable pools
  //   b. Sort by amount of withdrawable funds
  //   c. Select prefix that satisfies needed amount of funds, call the length of this prefix N
  // 2. 'findChangeMany': Provision N change utxos in our wallet
  // 3. For each pool, build and submit a withdrawal TX using the `i`th change utxo (disabling automatic change selection), retrying if the submission fails due to scooper contention, until the withdrawal is confirmed on chain (see submitAndAwaitWithRetry).
  //
  // With a journal, the withdrawals an earlier run journaled are finished
  // first, exactly as they were planned, and only what's left is planned
  // afresh, so a rerun never withdraws the same fees twice.

  let resumed: WithdrawalJob[] = [];
  for (let i = 0; options.journal?.get(`${i}`); i++) {
    let entry = options.journal.get(`${i}`)!;
    resumed.push({
      ident: entry.plan.pool,
      amount: BigInt(entry.plan.amount),
      amountA: BigInt(entry.plan.amountA),
      amountB: BigInt(entry.plan.amountB),
      change: Core.TransactionUnspentOutput.fromCbor(Core.HexBlob(entry.anchor)),
    });
  }

  // The withdrawal finds a pool by its NFT, whose policy is the pool's
  // payment script, so that has to be the same at every address
  let poolScripts = new Set(options.poolAddresses.map((address) => Core.addressFromBech32(address).getProps().paymentPart?.hash));
  if (poolScripts.size != 1) {
    throw new Error(`The pool addresses ${options.poolAddresses.join(", ")} don't share a payment script`);
  }
  let poolAddress = Core.addressFromBech32(options.poolAddresses[0]);

  let settingsSpend = options.blueprint.settingsSpend;
  
  const settingsAddress = new Core.Address({
    type: Core.AddressType.EnterpriseScript,
    networkId: options.provider.network,
    paymentPart: {
      type: Core.CredentialType.ScriptHash,
      hash: Hash28ByteBase16(settingsSpend.hash),
    },
  });

  const settings = await findSettings(options.provider, settingsAddress, settingsSpend.hash);
  let settingsDatumCbor = settings.output().datum()?.asInlineData()?.toCbor();
  if (!settingsDatumCbor) {
    throw new Error("Couldn't get settings datum");
  }
  let settingsDatum = decodeSettingsDatum(decoder(fromHex(settingsDatumCbor)));

  let references: Core.TransactionUnspentOutput[] = [];
  if (options.references.length > 0) {
    references = await options.provider.resolveUnspentOutputs(options.references);
  }

  let totalWithdrawn = 0n;

  let withdrawnChange: Core.TransactionUnspentOutput[] = [];
  let rewards: Core.TransactionUnspentOutput[] = [];
  let withheld = new Multiasset();

  let withdraw = async (job: WithdrawalJob, i: number) => {
    let thisChange = job.change;
    let buildTx: () => Promise<Transaction>;
    if (options.stable) {
      let stableBlueprint = options.stableBlueprint;
      if (!stableBlueprint) {
        throw new Error("Withdrawing from stable pools needs the stable blueprint");
      }
      let withdrawOptions: BuildWithdrawStablePoolRewards = {
        blaze: options.blaze,
        provider: options.provider,
        settings: settings,
        change: thisChange,
        targetPool: job.ident,
        signers: options.signers,
        withdrawnAmountFlat: job.amount,
        withdrawnAmountA: job.amountA,
        withdrawnAmountB: job.amountB,
        remainingAmountFlat: undefined,
        remainingAmountA: undefined,
        remainingAmountB: undefined,
        allowance: settingsDatum.treasuryAllowance,
        withheldAddress: options.withheldAddress,
        references: references,
        blueprint: stableBlueprint,
        treasuryAddress: Core.Address.fromBytes(Core.HexBlob(settingsDatum.treasuryAddress.bytes(options.provider.network))),
        poolAddress: poolAddress,
        treasuryAmountFlat: undefined,
        treasuryAmountA: undefined,
        treasuryAmountB: undefined,
        txLogDir: options.txLogDir,
      };
      buildTx = () => buildWithdrawStablePoolRewards(withdrawOptions);
    } else {
      let withdrawOptions: BuildWithdrawPoolRewards = {
        blaze: options.blaze,
        provider: options.provider,
        settings: settings,
        change: thisChange,
        targetPool: job.ident,
        signers: options.signers,
        withdrawnAmount: job.amount,
        remainingAmount: undefined,
        allowance: settingsDatum.treasuryAllowance,
        withheldAddress: options.withheldAddress,
        references: references,
        blueprint: options.blueprint,
        treasuryAddress: Core.Address.fromBytes(Core.HexBlob(settingsDatum.treasuryAddress.bytes(options.provider.network))),
        poolAddress: poolAddress,
        treasuryAmount: undefined,
        txLogDir: options.txLogDir,
      };
      buildTx = () => buildWithdrawPoolRewards(withdrawOptions);
    }

    let tx;
    if (options.retry) {
      // Every attempt for this pool spends thisChange, so at most one can land
      let log = options.journal && {
        journal: options.journal,
        key: `${i}`,
        plan: { pool: job.ident, amount: job.amount.toString(), amountA: job.amountA.toString(), amountB: job.amountB.toString() },
      };
      tx = await submitAndAwaitWithRetry(options.blaze, options.retry, thisChange, buildTx, log);
    } else {
      tx = await buildTx();
      console.log(`Please sign and submit this transaction: ${tx.toCbor()}`);
      if (options.txLogDir) {
        let txid = tx.getId();
        fs.writeFileSync(`${options.txLogDir}/${txid}-withdraw-protocol-fees-${i}.tx`, tx.toCbor());
      }
    }
    let { reward, walletOutputs } = withdrawalOutputs(tx);
    withdrawnChange.push(...walletOutputs);
    if (reward) {
      rewards.push(reward);
    }
    // The amount withheld from the treasury. The withheld output alone can
    // overstate it, since Blaze tops that output up to min-ADA out of the
    // change, so count the withheld and change outputs together, less the
    // change spent and plus the fee it paid. (If Blaze ever topped up the
    // treasury output instead, that would come off this amount.)
    if (thisChange.output().amount().multiasset()?.size) {
      throw new Error(`Change ${thisChange.input().transactionId()}#${thisChange.input().index()} holds tokens`);
    }
    for (let output of walletOutputs) {
      withheld.addCardanoSdkValue(output.output().amount());
    }
    withheld.addAsset("", tx.body().fee() - thisChange.output().amount().coin());
    totalWithdrawn += job.amount;
    console.log(`Total withdrawn so far: ${totalWithdrawn}`);
  };

  for (let i = 0; i < resumed.length; i++) {
    console.log(`Finishing withdrawal ${i} from pool ${resumed[i].ident}, journaled by an earlier run`);
    await withdraw(resumed[i], i);
  }

  let todo;
  let change;
  if (options.todo) {
    todo = options.todo.pools;
    change = options.todo.change;
  } else {
    if (options.stable) {
      // The pools already withdrawn from hold only the flat fee they keep, so
      // they're left out
      todo = await queryStablePools(options.provider, options.poolAddresses, options.skipPools);
    } else {
      let needed = options.needed - totalWithdrawn;
      todo = needed > 0n ? await queryPools(options.provider, options.poolAddresses, needed, options.skipPools) : [];
    }
    // The indexer may not have caught up with the resumed withdrawals yet
    change = await findChangeMany(options.provider, options.walletAddress, 7_000_000n, BigInt(todo.length), resumed.map((job) => job.change));
  }

  for (let i = 0; i < todo.length; i++) {
    await withdraw({
      ident: todo[i].pool.ident.toString("hex"),
      amount: todo[i].amount,
      amountA: todo[i].amountA ?? 0n,
      amountB: todo[i].amountB ?? 0n,
      change: change[i],
    }, resumed.length + i);
  }
  return {
    change: withdrawnChange,
    rewards: rewards,
    withheld: withheld,
  };
}

async function makePayment(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  const tx = blaze.newTransaction();

  let amount = BigInt(argv.amount);
  let wallet = Core.addressFromBech32(argv.walletAddress);
  let destination = Core.addressFromBech32(argv.destination);

  if (argv.coins) {
    let need = new Multiasset(); 
    need.addAsset("", amount);
    for (let coinExpr of argv.coins.split(",")) {
      let [coin, quantity] = coinExpr.split(":");
      let assetId = Core.AssetId(coin);
      need.addAsset(coin, BigInt(quantity));
    }
    let changes = await collectChangeMa(provider, wallet, need);
    for (const change of changes) {
      tx.addInput(change);
    }
    let paymentAmount = need.toCoreValue();
    tx.payAssets(destination, paymentAmount);
  } else {
    let changes = await collectChangeAllowingAssets(provider, wallet, amount/* + 2_000_000n*/);
    for (const change of changes) {
      console.log(change.input().transactionId());
      console.log(change.input().index());
      tx.addInput(change);
    }
    tx.payAssets(destination, new Core.Value(amount));
  }

  tx.useCoinSelector((inputs, dearth) => {
    return {
      selectedInputs: [],
      selectedValue: new Value(0n),
      inputs: [],
      leftoverInputs: [],
    }
  });
  
  if (argv.forceSubmit) {
    let completed = await tx.complete();
    await blaze.signTransaction(completed);
    await blaze.submitTransaction(completed);
    console.log(`${completed.toCbor()}`);
    console.log("Submitted");
  } else if (argv.submit) {
    let completed = await tx.complete();
    await blaze.signTransaction(completed);
    console.log(`${completed.toCbor()}`);
    const response = await prompt("Type 'submit' to submit");
    if (response == "submit") {
      await blaze.submitTransaction(completed);
      console.log("Submitted");
    }
  } else {
    console.log(`Please sign and submit this transaction: ${tx.toCbor()}`);
  }
}

async function payAssets(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  const tx = blaze.newTransaction();

  let assetsData = fs.readFileSync(argv.assetsFile, "utf8");
  let toPay = Multiasset.fromJSON(assetsData);
  let wallet = Core.addressFromBech32(argv.walletAddress);
  let destination = Core.addressFromBech32(argv.destination);

  // Add an extra 5 ADA to ensure minutxo is covered
  toPay.addAsset("", 5_000_000n);

  let changes = await collectChangeMa(provider, wallet, toPay);
  for (const change of changes) {
    tx.addInput(change);
  }
  let paymentAmount = toPay.toCoreValue();
  tx.payAssets(destination, paymentAmount);

  tx.useCoinSelector((inputs, dearth) => {
    return {
      selectedInputs: [],
      selectedValue: new Value(0n),
      inputs: [],
      leftoverInputs: [],
    }
  });
  
  if (argv.forceSubmit) {
    let completed = await tx.complete();
    await blaze.signTransaction(completed);
    await blaze.submitTransaction(completed);
    console.log(`${completed.toCbor()}`);
    console.log("Submitted");
  } else if (argv.submit) {
    let completed = await tx.complete();
    await blaze.signTransaction(completed);
    console.log(`${completed.toCbor()}`);
    const response = await prompt("Type 'submit' to submit");
    if (response == "submit") {
      await blaze.submitTransaction(completed);
      console.log("Submitted");
    }
  } else {
    console.log(`Please sign and submit this transaction: ${tx.toCbor()}`);
  }
}

export interface BuildSwapOptions {
  blaze: Blaze<Provider, Wallet>,
  changeUtxos: Core.TransactionUnspentOutput[],
  pool: PoolData,
  walletAddress: Address,
  swapOfferAmount: bigint,
  offeredAsset: string,
  orderScriptAddress: Address,
  identifier: Uint8Array | undefined,
}

function fromDot(asset: string) {
  return asset.replaceAll(".", "");
}

async function buildSwap(options: BuildSwapOptions) {
  const tx = options.blaze.newTransaction();

  for (const change of options.changeUtxos) {
    tx.addInput(change);
  }

  addSwapOrder(tx, options);

  tx.useCoinSelector((inputs, dearth) => {
    return {
      selectedInputs: [],
      selectedValue: new Value(0n),
      inputs: [],
      leftoverInputs: [],
    }
  });

  return tx;
}

// Adds an order output to a transaction. The transaction's inputs must cover
// the offer and the order's rider and fee.
function addSwapOrder(tx: TxBuilder, options: Omit<BuildSwapOptions, "blaze" | "changeUtxos">) {
  let swapType = { type: ESwapType.MARKET as const, slippage: 0.03 };
  let offeredAsset = options.offeredAsset;
  if (offeredAsset != options.pool.assetA.assetId && offeredAsset != options.pool.assetB.assetId) {
    throw new Error(`offered asset ${offeredAsset} is neither of the assets in the pool's coin pair (${options.pool.assetA.assetId}, ${options.pool.assetB.assetId})`);
  }
  let sup = new AssetAmount(
      options.swapOfferAmount,
      { assetId: offeredAsset, decimals: 6 },
  );

  // DatumBuilderV3 mis-serializes inline destination datums (they come out as
  // the integer 1), so we build with no destination datum and patch the
  // identifier in afterwards with withDestinationInlineDatum.
  let destinationAddress = {
    address: options.walletAddress.toBech32(),
    datum: {
      type: EDatumType.NONE as const,
    },
  };

  let swapArgs = {
    suppliedAsset: sup,
    swapType,
    pool: options.pool,
    orderAddresses: {
      DestinationAddress: destinationAddress,
    },
  };

  let config = new SwapConfig(swapArgs);
  let { pool, orderAddresses, suppliedAsset, minReceivable, referralFee } = config.buildArgs();

  // The network only checks the addresses
  let datumBuilder = new DatumBuilderV3(options.walletAddress.getNetworkId() == Core.NetworkId.Mainnet ? "mainnet" : "preview");
  let { inline } = datumBuilder.buildSwapDatum({
    ident: pool.ident,
    destinationAddress: orderAddresses.DestinationAddress,
    ownerAddress: options.walletAddress.toBech32(),
    order: { minReceived: minReceivable, offered: suppliedAsset },
    scooperFee: 2_500_000n,
  });

  let lockedValue = new Core.Value(SWAP_RIDER_AND_FEE);
  if (offeredAsset == "ada.lovelace") {
    lockedValue.setCoin(lockedValue.coin() + options.swapOfferAmount);
  } else {
    let lockedValueMa = new Map();
    lockedValueMa.set(fromDot(offeredAsset), options.swapOfferAmount);
    lockedValue.setMultiasset(lockedValueMa);
  }

  let orderDatum = Core.PlutusData.fromCbor(Core.HexBlob(inline));
  if (options.identifier) {
    orderDatum = withDestinationInlineDatum(orderDatum, Core.PlutusData.newBytes(options.identifier));
  }

  tx.lockAssets(
    options.orderScriptAddress,
    lockedValue,
    orderDatum,
  );
}

// Replace the destination datum of a V3 order datum with an inline datum.
// OrderDatum is Constr 0 [pool_ident, owner, max_protocol_fee, destination,
// details, extension]; a Fixed destination is Constr 0 [address, datum]; and
// InlineDatum is Constr 2 [data].
function withDestinationInlineDatum(orderDatum: Core.PlutusData, datum: Core.PlutusData): Core.PlutusData {
  let replaceField = (constr: Core.ConstrPlutusData, index: number, value: Core.PlutusData) => {
    let fields = constr.getData();
    let newFields = new Core.PlutusList();
    for (let i = 0; i < fields.getLength(); i++) {
      newFields.add(i == index ? value : fields.get(i));
    }
    return Core.PlutusData.newConstrPlutusData(new Core.ConstrPlutusData(constr.getAlternative(), newFields));
  };

  let order = orderDatum.asConstrPlutusData();
  let destination = order?.getData().get(3).asConstrPlutusData();
  if (!order || !destination || destination.getAlternative() != 0n) {
    throw new Error("Expected a V3 order datum with a fixed destination");
  }
  let inlineFields = new Core.PlutusList();
  inlineFields.add(datum);
  let inlineDatum = Core.PlutusData.newConstrPlutusData(new Core.ConstrPlutusData(2n, inlineFields));
  let newDestination = replaceField(destination, 1, inlineDatum);
  return replaceField(order, 3, newDestination);
}

// Convert a concatenated policy+name asset id into the dotted form used by the
// SundaeSwap SDK
function toDot(asset: string) {
  if (asset == "" || asset == "ada.lovelace" || asset.includes(".")) {
    return asset;
  }
  return `${asset.slice(0, 56)}.${asset.slice(56)}`;
}

// Pool versions we can build swap orders for. Stableswaps orders have the same
// datum encoding as V3 orders, but a different order script.
const SUPPORTED_SWAP_VERSIONS = [EContractVersion.V3, EContractVersion.Stableswaps];

// The order script address for the given protocol version, staked with the
// owner's stake credential (as the SDK does)
async function getOrderScriptAddress(queryProvider: SwapQueryProvider, version: EContractVersion, network: number, owner: Core.Address): Promise<Core.Address> {
  let params = await queryProvider.getProtocolParamsWithScripts(version);
  let orderValidator = params.blueprint.validators.find(v => v.title == "order.spend");
  if (!orderValidator) {
    throw new Error(`Couldn't find the ${version} order.spend validator in the protocol params`);
  }
  let paymentPart = {
    hash: Core.Hash28ByteBase16(orderValidator.hash),
    type: Core.CredentialType.ScriptHash,
  };
  let stakeCred = owner.asBase()?.getStakeCredential();
  if (!stakeCred) {
    return Core.addressFromCredential(network, Core.Credential.fromCore(paymentPart));
  }
  return new Core.Address({
    type: Core.AddressType.BasePaymentScriptStakeKey,
    paymentPart,
    delegationPart: stakeCred,
    networkId: network,
  });
}

// Drop assets whose swap to ada would return less than minReturn lovelace
// (e.g. a few units of dust left over from a previous swap), since an order
// that receives nothing can't be scooped
async function filterDust(queryProvider: SwapQueryProvider, preferredPools: PreferredPools, assetsToConvert: Record<string, string | bigint>, minReturn: bigint): Promise<Record<string, string | bigint>> {
  let filtered: Record<string, string | bigint> = {};
  for (let [asset, amount] of Object.entries(assetsToConvert)) {
    if (asset == "" || asset == "ada.lovelace") {
      continue;
    }
    let ident = preferredPools[fromDot(asset)]?.pool;
    if (!ident) {
      throw new Error(`No preferred pools entry was provided for this asset (${asset})`);
    }
    let pool = await queryProvider.findPoolDataByIdent({ ident });
    if (!pool) {
      throw new Error(`Failed to find pool by ident (${ident})`);
    }
    let config = new SwapConfig({
      suppliedAsset: new AssetAmount(BigInt(amount), { assetId: toDot(asset), decimals: 6 }),
      swapType: { type: ESwapType.MARKET, slippage: 0.03 },
      pool,
      orderAddresses: { DestinationAddress: { address: "", datum: { type: EDatumType.NONE } } },
    });
    let { minReceivable } = config.buildArgs();
    if (minReceivable.amount < minReturn) {
      console.log(`Skipping dust: ${amount} of ${asset} would return ${minReceivable.amount} (< ${minReturn})`);
      continue;
    }
    filtered[asset] = amount;
  }
  return filtered;
}

// Builds one transaction with an order per asset. A wallet utxo can hold
// several of the assets (a stable pool withdrawal pays out both of the pool's
// tokens), so separate transactions per asset would compete for the same
// utxos. adaChange covers each order's rider and fee.
async function buildAssetSwaps(blaze: Blaze<Provider, Wallet>, provider: Provider, wallet: Core.Address, queryProvider: SwapQueryProvider, preferredPools: PreferredPools, assetsToConvert: Record<string, string | bigint>, adaChange: Core.TransactionUnspentOutput[], orderScriptAddresses: Map<EContractVersion, Core.Address>, settledOrders: Set<string>) {
  let identifiers = new Set<string>();
  const tx = blaze.newTransaction();
  // Utxos spent so far, and how much of each asset they hold
  let usedUtxos = new Set<string>();
  let held = new Multiasset();
  let spend = (utxo: Core.TransactionUnspentOutput) => {
    tx.addInput(utxo);
    usedUtxos.add(txref(utxo));
    for (let [asset, quantity] of utxo.output().amount().multiasset() ?? []) {
      held.addAsset(asset, quantity);
    }
  };
  adaChange.forEach(spend);

  for (let [asset, amount] of Object.entries(assetsToConvert)) {
    // Doesn't make sense to convert ADA to ADA
    if (asset == "" || asset == "ada.lovelace") {
      continue;
    }
    asset = fromDot(asset);

    if (!preferredPools[asset]) {
      throw new Error(`No preferred pools entry was provided for this asset (${asset})`);
    }
    let pool = await queryProvider.findPoolDataByIdent(
      { ident: preferredPools[asset].pool }
    );
    if (!pool) {
      throw new Error(`Failed to find pool by ident (${preferredPools[asset].pool})`);
    }
    if (!SUPPORTED_SWAP_VERSIONS.includes(pool.version)) {
      throw new Error(`Preferred pool ${pool.ident} for ${asset} is a ${pool.version} pool; only ${SUPPORTED_SWAP_VERSIONS.join(" and ")} pools are supported`);
    }
    console.log(`Swapping ${amount} of ${asset} in pool ${pool.ident}`);

    // The utxos spent for earlier assets may already hold enough of this one
    let missing = BigInt(amount) - held.get(asset);
    if (missing > 0n) {
      (await collectChangeSingleAsset(provider, wallet, asset, missing, usedUtxos, settledOrders)).forEach(spend);
    }

    // A unique identifier for this order, which its payout carries
    let identifier = new Uint8Array(randomTxId());
    identifiers.add(identifier.toHex());

    addSwapOrder(tx, {
      pool: pool,
      offeredAsset: toDot(asset),
      walletAddress: wallet,
      swapOfferAmount: BigInt(amount),
      orderScriptAddress: orderScriptAddresses.get(pool.version)!,
      identifier,
    });
  }

  tx.useCoinSelector(() => {
    return {
      selectedInputs: [],
      selectedValue: new Value(0n),
      inputs: [],
      leftoverInputs: [],
    }
  });
  let completed = await tx.complete();
  console.log(`tx completed: ${completed.toCbor()}`);

  return {
    txs: [completed],
    identifiers
  };
}

// Asset id (concatenated or dotted) -> { pool: ident of the pool to trade it in }
type PreferredPools = Record<string, { pool: string }>;

// The parts of the SundaeSwap query provider that converting assets needs
export interface SwapQueryProvider {
  findPoolDataByIdent(query: { ident: string }): Promise<PoolData>,
  getProtocolParamsWithScripts(version: EContractVersion): Promise<{ blueprint: { validators: { title: string, hash: string }[] } }>,
}

// Ada locked in each order on top of what it offers, to cover the scooper fee
// and the payout's min-ADA
const SWAP_RIDER_AND_FEE = 4_500_000n;

// What placing orders and waiting for them to settle needs
interface OrderOptions {
  blaze: Blaze<Provider, Wallet>,
  provider: Provider,
  walletAddress: Address,
  // Decides whether a signed order transaction should be submitted. Returning
  // false aborts the whole run.
  approve: (tx: Transaction) => Promise<boolean>,
  confirmationTimeoutMs: number,
  // How long to wait between checks for settled orders, and how many checks to
  // make before giving up
  pollIntervalMs: number,
  maxPolls: number,
  sleep: (ms: number) => Promise<void>,
  // Where to journal the order transactions and their payouts (see orderRound)
  journal?: Journal,
}

// Submit the given order transactions, wait for them to confirm, then wait for
// every order to be scooped. Orders are recognized by the identifier in their
// payout's inline datum. Returns the value of each payout; identifiers of the
// settled orders are added to settledOrders.
// An order transaction, the identifiers its orders' payouts carry, and an
// input it spends
interface OrderBatch {
  tx: Transaction,
  identifiers: Set<string>,
  anchor: Core.TransactionUnspentOutput,
}

// Places one transaction's orders and waits for them all to settle, returning
// their payouts, or undefined if `build` finds nothing to order.
//
// With a journal, the signed transaction is journaled under `key` before it's
// submitted, and the payouts once the orders settle. A rerun then carries on
// with the journaled transaction instead of building another: it resubmits it
// if it hasn't landed (the same transaction can only land once) and waits for
// the same orders, or returns their payouts if they had already settled. The
// payouts are journaled because a later round may have spent them since.
async function orderRound(options: OrderOptions, key: string, settledOrders: Set<string>, build: () => Promise<OrderBatch | undefined>): Promise<Core.Value[] | undefined> {
  let { blaze, provider, journal } = options;
  let entry = journal?.get(key);
  if (entry?.plan.payouts) {
    for (let identifier of entry.plan.identifiers.split(",")) {
      settledOrders.add(identifier);
    }
    console.log(`Orders ${entry.plan.identifiers} settled in an earlier run`);
    return JSON.parse(entry.plan.payouts).map((cbor: string) => Core.Value.fromCbor(Core.HexBlob(cbor)));
  }

  let tx: Transaction;
  let identifiers: Set<string>;
  if (entry) {
    tx = Transaction.fromCbor(Core.TxCBOR(entry.attempts[0]));
    identifiers = new Set(entry.plan.identifiers.split(","));
    console.log(`Carrying on with order transaction ${tx.getId()}, journaled by an earlier run`);
  } else {
    let batch = await build();
    if (!batch) {
      return undefined;
    }
    tx = batch.tx;
    identifiers = batch.identifiers;
    await blaze.signTransaction(tx);
    entry = { anchor: batch.anchor.toCbor(), attempts: [], plan: { identifiers: [...identifiers].join(",") } };
  }

  let resubmitting = entry.attempts.length > 0;
  if (!(resubmitting && await provider.awaitTransactionConfirmation(tx.getId()))) {
    if (!(await options.approve(tx))) {
      throw new Error("Aborted: not all list-order transactions were submitted");
    }
    if (!resubmitting) {
      entry.attempts = [tx.toCbor()];
      await journal?.put(key, entry);
    }
    try {
      await blaze.submitTransaction(tx);
      console.log(`Submitted ${tx.getId()}`);
    } catch (error) {
      if (!resubmitting) {
        throw error;
      }
      console.log(`Resubmitting ${tx.getId()} failed, so it may already be on its way: ${error}`);
    }
    if (!(await provider.awaitTransactionConfirmation(tx.getId(), options.confirmationTimeoutMs))) {
      throw new Error("Not all list-order transactions have settled");
    }
  }
  console.log("All list-order transactions confirmed; waiting for scoops");

  let payouts = await awaitPayouts(options, identifiers, settledOrders);
  entry.plan = { ...entry.plan, payouts: JSON.stringify(payouts.map((p) => p.toCbor())) };
  await journal?.put(key, entry);
  return payouts;
}

// Waits for the payouts of the given orders to reach the wallet
async function awaitPayouts(options: OrderOptions, identifiers: Set<string>, settledOrders: Set<string>): Promise<Core.Value[]> {
  let { provider } = options;
  let payouts = [];
  for (let poll = 1; ; poll++) {
    let unspentOutputs = await provider.getUnspentOutputs(options.walletAddress);
    for (let utxo of unspentOutputs) {
      let thisDatum = utxo.output().datum()?.asInlineData()?.asBoundedBytes()?.toHex();
      if (!thisDatum) {
        continue;
      }
      if (!settledOrders.has(thisDatum) && identifiers.has(thisDatum)) {
        settledOrders.add(thisDatum);
        payouts.push(utxo.output().amount());
        console.log(`Order ${thisDatum} settled in tx ${utxo.input().transactionId()}`);
      }
    }
    if (payouts.length >= identifiers.size) {
      return payouts;
    }
    if (poll >= options.maxPolls) {
      throw new Error(`Gave up waiting for orders to settle: ${payouts.length}/${identifiers.size} settled after ${poll} checks`);
    }
    console.log(`${payouts.length}/${identifiers.size} orders settled; checking again in ${options.pollIntervalMs / 1000}s`);
    await options.sleep(options.pollIntervalMs);
  }
}

export interface BuyWithAdaOptions extends OrderOptions {
  queryProvider: SwapQueryProvider,
  // Asset id (concatenated or dotted) -> { pool: ident of the pool to trade it in }
  preferredPools: Record<string, { pool: string }>,
  // The asset to buy, and how many lovelace to spend on it
  asset: string,
  amount: bigint,
}

// Buy an asset with ada through its preferred pool, which must pair it with
// ada. Returns what the order paid out: the asset bought, and the ada left over
// from the rider less the scooper's fee (so usually negative).
export async function buyWithAda(options: BuyWithAdaOptions): Promise<Multiasset> {
  let { blaze, provider, queryProvider } = options;
  let wallet = options.walletAddress;
  let asset = fromDot(options.asset);

  let ident = options.preferredPools[asset]?.pool;
  if (!ident) {
    throw new Error(`No preferred pools entry was provided for this asset (${asset})`);
  }
  let pool = await queryProvider.findPoolDataByIdent({ ident });
  if (!pool) {
    throw new Error(`Failed to find pool by ident (${ident})`);
  }
  if (pool.assetA.assetId != "ada.lovelace" || fromDot(pool.assetB.assetId) != asset) {
    throw new Error(`Preferred pool ${ident} trades ${pool.assetA.assetId} for ${pool.assetB.assetId}, not ada for ${asset}`);
  }
  if (!SUPPORTED_SWAP_VERSIONS.includes(pool.version)) {
    throw new Error(`Preferred pool ${ident} for ${asset} is a ${pool.version} pool; only ${SUPPORTED_SWAP_VERSIONS.join(" and ")} pools are supported`);
  }

  let [payout] = (await orderRound(options, "0", new Set(), async () => {
    // Enough for the offer and rider, with some left over for the fee
    let need = new Multiasset();
    need.addAsset("", options.amount + SWAP_RIDER_AND_FEE + 3_000_000n);
    let change = [...await collectChangeMa(provider, wallet, need)];

    let identifier = new Uint8Array(randomTxId());
    let tx = await buildSwap({
      blaze,
      pool,
      changeUtxos: change,
      offeredAsset: "ada.lovelace",
      walletAddress: wallet,
      swapOfferAmount: options.amount,
      orderScriptAddress: await getOrderScriptAddress(queryProvider, pool.version, provider.network, wallet),
      identifier,
    });
    return { tx: await tx.complete(), identifiers: new Set([identifier.toHex()]), anchor: change[0] };
  }))!;
  let received = new Multiasset();
  received.addCardanoSdkValue(payout);
  received.addAsset("", -SWAP_RIDER_AND_FEE);
  return received;
}

export interface ConvertAssetsOptions extends OrderOptions {
  queryProvider: SwapQueryProvider,
  // Asset id (concatenated or dotted) -> { pool: ident of the pool to sell it into }
  preferredPools: Record<string, { pool: string }>,
  // Asset id -> amount, as written to a rewards-out file. Ada isn't swapped,
  // but counts toward the total.
  assets: Record<string, string | bigint>,
  // Skip assets whose swap would return less than this many lovelace
  minSwapReturn: bigint,
}

export const defaultConvertAssetsTiming = {
  confirmationTimeoutMs: 300_000,
  pollIntervalMs: 60_000,
  maxPolls: 120,
  sleep: delay,
};

// Swap every non-ada asset to ada through its preferred pool, and report the
// total ada: what was given as ada plus what the swaps earned net of order fees. A preferred pool may pay out another
// token rather than ada, in which case that token is swapped in a further round.
export async function convertAssetsToAda(options: ConvertAssetsOptions): Promise<bigint> {
  let { blaze, provider, queryProvider, preferredPools } = options;
  let wallet = options.walletAddress;
  let assetsToConvert = options.assets;

  let orderScriptAddresses = new Map<EContractVersion, Core.Address>();
  for (let version of SUPPORTED_SWAP_VERSIONS) {
    let address = await getOrderScriptAddress(queryProvider, version, provider.network, wallet);
    orderScriptAddresses.set(version, address);
    console.log(`${version} order script address: ${address.toBech32()}`);
  }

  let adaEarned = 0n;
  // Identifiers of all orders settled so far; their payouts may be spent by
  // later rounds of swaps
  let settledOrders = new Set<string>();
  // Each round is journaled under its number, so a rerun replays the rounds
  // that settled and carries on with the one that didn't
  for (let round = 0; ; round++) {
    let payouts = await orderRound(options, `${round}`, settledOrders, async () => {
      let toConvert = await filterDust(queryProvider, preferredPools, assetsToConvert, options.minSwapReturn);
      if (Object.keys(toConvert).length == 0) {
        return undefined;
      }

      let adaChange = await findChangeMany(provider, wallet, 7_000_000n, BigInt(Object.keys(toConvert).length));

      // For each asset that we need to convert, build a list-order
      // swapping that asset to its preferred pool
      let { txs, identifiers } = await buildAssetSwaps(blaze, provider, wallet, queryProvider, preferredPools, toConvert, adaChange, orderScriptAddresses, settledOrders);
      return { tx: txs[0], identifiers, anchor: adaChange[0] };
    });
    if (!payouts) {
      break;
    }

    assetsToConvert = {};

    for (let payout of payouts) {
      // A payout that is pure ada is surplus ada over the rider and fee.
      // Otherwise it holds some native token, which needs another round.
      let netAda = payout.coin() - SWAP_RIDER_AND_FEE;
      adaEarned += netAda;
      if (payout.multiasset()) {
        for (let [asset, quantity] of payout.multiasset()!) {
          assetsToConvert[asset] = (BigInt(assetsToConvert[asset] ?? 0n)) + quantity;
        }
      }
    }

    // All orders have settled. We now know the total ada earned (possibly
    // negative) and the new assetsToConvert (possibly empty if all swaps were
    // to ada). If assetsToConvert is empty, the next round's dust filter stops
    // the loop. Otherwise, issue a new batch of swaps.
  }
  let total = BigInt(options.assets[""] ?? 0n) + adaEarned;
  console.log(`Earned ADA (lovelace): ${adaEarned}, total ${total}`);
  return total;
}

async function convertAssets(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let queryProvider = new QueryProviderSundaeSwap(argv.mainnet ? "mainnet" : "preview");
  let adaTotal = await convertAssetsToAda({
    blaze,
    provider,
    queryProvider,
    walletAddress: Core.addressFromBech32(argv.walletAddress),
    preferredPools: JSON.parse(fs.readFileSync(argv.preferredPoolsFile, "utf8")),
    assets: JSON.parse(fs.readFileSync(argv.assetsFile, "utf8")),
    minSwapReturn: BigInt(argv.minSwapReturn ?? 1),
    approve: await cliApprover(!!argv.forceSubmit),
    ...defaultConvertAssetsTiming,
  });
  if (argv.convertAssetsOut) {
    let out = new Multiasset();
    out.addAsset("", adaTotal);
    await Bun.write(argv.convertAssetsOut, out.toJSON());
  }
}

// Buy SUNDAE (or --asset) for yield farming with --amount lovelace
async function doSwap(argv: any) {
  let { blaze, provider } = await setupBlaze(argv);
  let received = await buyWithAda({
    blaze,
    provider,
    queryProvider: new QueryProviderSundaeSwap(argv.mainnet ? "mainnet" : "preview"),
    walletAddress: Core.addressFromBech32(argv.walletAddress),
    preferredPools: JSON.parse(fs.readFileSync(argv.preferredPoolsFile, "utf8")),
    asset: argv.asset ?? sundaeAssetId(argv),
    amount: BigInt(argv.amount),
    approve: await cliApprover(!!argv.forceSubmit),
    ...defaultConvertAssetsTiming,
  });
  console.log(`Assets received: ${received.toJSON()}`);
  if (argv.rewardsOut) {
    await Bun.write(argv.rewardsOut, received.toJSON());
  }
}

if (import.meta.main) {
  let argv: Record<string, any> = minimist(process.argv.slice(2));
  if (argv.config) {
    let config = await readConfig(fileRunStore(), argv.config);
    argv = applyConfig(argv, config);
  }
  if (argv.buildUpdateFeeManager) {
    await updateFeeManager(argv);
  } else if (argv.prepareUpdate) {
    prepareUpdate(argv);
  } else if (argv.signMessage) {
    await signMessage(argv);
  } else if (argv.makeRedeemer) {
    await makeRedeemer(argv);
  } else if (argv.updateAllPoolStakeCredentials) {
    await updateAllPoolStakeCredentials(argv);
  } else if (argv.updateSinglePoolStakeCredential) {
    await updateSinglePoolStakeCredential(argv);
  } else if (argv.updateSettingsDatum) {
    await updateSettingsDatum(argv);
  } else if (argv.registerStakeAddress) {
    await registerStakeAddress(argv);
  } else if (argv.debugConditionedScoop) {
    await debugConditionedScoop(argv);
  } else if (argv.autoWithdrawRewards) {
    let { blaze, provider } = await setupBlaze(argv);
    let opts = await makeAutoWithdrawOptions(argv, blaze, provider);
    let { withheld } = await autoWithdrawRewards(opts);
    await Bun.write(argv.rewardsOut, withheld.toJSON());
  } else if (argv.testAutoWithdraw) {
    await testAutoWithdraw(argv);
  } else if (argv.buildReport) {
    await doBuildReport(argv);
  } else if (argv.doPayout) {
    await doPayout(argv);
  } else if (argv.makeChangeUtxos) {
    await doMakeChangeUtxos(argv);
  } else if (argv.withdrawGenericStake) {
    await doWithdrawGenericStake(argv);
  } else if (argv.withdrawPoolStakeRewards) {
    await doWithdrawPoolStakeRewards(argv);
  } else if (argv.makePayment) {
    await makePayment(argv);
  } else if (argv.payAssets) {
    await payAssets(argv);
  } else if (argv.doSwap) {
    await doSwap(argv);
  } else if (argv.convertAssets) {
    await convertAssets(argv);
  }

  process.exit(0);
}
