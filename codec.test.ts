import { describe, it, expect } from "bun:test";
import { decodeSettingsDatum, decodeStablePoolDatum, decoder, encodeSettingsDatum, encodeStablePoolDatum, multisigFromJson, withEncoderHex } from "./codec.ts";
import { fromHex } from "./util.ts";

// Mainnet stable pool datums, as of November 2026
const STABLE_DATUMS = {
  // USDM/USDA, whose sum invariant fits in 64 bits, so Plutus encodes it as a
  // plain integer
  smallInvariant: "d8799f581c227d7fdbb88788d4140c997682e51c9d968fc211ef742d7b09e216f89f9f581cc48cbb3d5e57ed56e276bc45f99ab39abe94e6cd7ac39fb402da47ad480014df105553444dff9f581cfe7c786ab321f41c654ef6c1af7b3250a613c24e4213e0425a7ae4564455534441ffff1a0024d5bf9f0505ff9f0000ffd8799fd8799f581c55bf4118b01e1c794647db9375ffc873e435d737007b2adbc48cdbaaffff009f1a7bdcd14c0000ff1901f41b2f21fc2ddb80197dd8799fd8799f581c55bf4118b01e1c794647db9375ffc873e435d737007b2adbc48cdbaaffffff",
  // iUSD/USDA, whose sum invariant is a bignum
  bigInvariant: "d8799f581c5a61dcd83e9711bbbf283a6b8f4f5e2e0c0393d1ce6a82f38b27003c9f9f581cf66d78b4a3cb3d37afa0ec36461e51ecbde00f26c8f0a68f94b698804469555344ff9f581cfe7c786ab321f41c654ef6c1af7b3250a613c24e4213e0425a7ae4564455534441ffff1a4ffbea569f0808ff9f0202ffd87a80009f1a04fe1cfe1a0034ce9c1a003245beff1901f4c249535e04bb0b375f0719d87a80ff",
};

describe("stable pool datums", () => {
  for (let [name, hex] of Object.entries(STABLE_DATUMS)) {
    it(`round-trip byte for byte (${name})`, () => {
      let datum = decodeStablePoolDatum(decoder(fromHex(hex)));
      expect(withEncoderHex(encodeStablePoolDatum, datum)).toBe(hex);
    });
  }

  it("decode a sum invariant that fits in 64 bits", () => {
    let datum = decodeStablePoolDatum(decoder(fromHex(STABLE_DATUMS.smallInvariant)));
    expect(datum.sumInvariant).toBe(0x2f21fc2ddb80197dn);
    expect(datum.protocolFees).toEqual([2_078_069_068n, 0n, 0n]);
  });
});

// The mainnet settings datum, as of December 2026 (173b509b...#0)
const MAINNET_SETTINGS = "d8799fd87c9f039fd8799f581c8582e6a55ccbd7af4cabe35d6da6eaa3d543083e1ce822add9917730ffd8799f581c7180d7ad9aaf20658d8f88c32a2e5c287425618c32c9bb82d6b6c8f8ffd8799f581cbba4dff30f517f2859f8f295a97d3d85f26a818078f9294256fda2d8ffd8799f581c1f68495896a7ba5132198145359311e991a1463e95ccc6f56703653dffd8799f581cf65e667d512b26aa98a97ac22e958e5201e7ea279d74b2e4ec5883dbffffffd8799fd87a9f581c1854e9028a89496e9772a54882729d16554f8ed9af27ec6046c9a87cffd87a80ffd8799f581c55bf4118b01e1c794647db9375ffc873e435d737007b2adbc48cdbaaffd8799fd87a9f581cc0d7aa781d14f206f1f6468f0a2d49187d1ebcb8f59c59d75d0c27a7ffd87a80ff9f0101ffd8799f9f581c4a7110f2c2ca1d07d1c2d3eab664eb82383762c496ecdb633c0bdd90581cdb9d3f959cf66974611930849c953fab7d18e82d6405564b7868cb48ffff9fd87a9f581c4399813dad91bb78a5eb17c26ff50852bc75d3fa7b6e9ae87232ccc1ffd8799f581cbc10fe312acd69e2e12cbc2cca05aa0e432e3dee65d5a9498344e4aaffff1a000956a01a000a31601a000a31601b009fdf42f6e48000a0ff";

describe("settings datum", () => {
  it("round-trip byte for byte", () => {
    let datum = decodeSettingsDatum(decoder(fromHex(MAINNET_SETTINGS)));
    expect(withEncoderHex(encodeSettingsDatum, datum)).toBe(MAINNET_SETTINGS);
  });

  it("change only the treasury admin", () => {
    let before = decodeSettingsDatum(decoder(fromHex(MAINNET_SETTINGS)));
    let after = decodeSettingsDatum(decoder(fromHex(MAINNET_SETTINGS)));
    after.treasuryAdmin = multisigFromJson({
      tag: "AnyOf",
      scripts: [
        { tag: "Signature", keyHash: "55bf4118b01e1c794647db9375ffc873e435d737007b2adbc48cdbaa" },
        { tag: "Signature", keyHash: "00".repeat(28) },
      ],
    });
    let reencoded = decodeSettingsDatum(decoder(fromHex(withEncoderHex(encodeSettingsDatum, after))));
    expect(reencoded).toEqual({ ...before, treasuryAdmin: after.treasuryAdmin });
    expect(reencoded.treasuryAdmin).not.toEqual(before.treasuryAdmin);
  });
});

describe("multisigFromJson", () => {
  it("read every tag", () => {
    let hash = "ab".repeat(28);
    expect(multisigFromJson({
      tag: "AtLeast",
      required: 2,
      scripts: [
        { tag: "Signature", keyHash: hash },
        { tag: "Script", scriptHash: hash },
        { tag: "AllOf", scripts: [{ tag: "Before", time: 10 }, { tag: "After", time: 5 }] },
      ],
    })).toEqual({
      tag: "AtLeast",
      required: 2n,
      scripts: [
        { tag: "Signature", keyHash: Buffer.from(hash, "hex") },
        { tag: "Script", scriptHash: Buffer.from(hash, "hex") },
        { tag: "AllOf", scripts: [{ tag: "Before", time: 10n }, { tag: "After", time: 5n }] },
      ],
    });
  });

  // As aicone's MultisigScript, AnyOf { scripts: List<MultisigScript> } is
  // constructor 2 (tag 123) with one field, the list. Expected bytes written
  // by hand: d87b 9f [ 9f [ Signature, Before ] ff ] ff
  it("encode AnyOf as aicone's type", () => {
    let datum = decodeSettingsDatum(decoder(fromHex(MAINNET_SETTINGS)));
    datum.treasuryAdmin = multisigFromJson({
      tag: "AnyOf",
      scripts: [{ tag: "Signature", keyHash: "11".repeat(28) }, { tag: "Before", time: 7 }],
    });
    let oldAdmin = "d8799f581c55bf4118b01e1c794647db9375ffc873e435d737007b2adbc48cdbaaff";
    let newAdmin = "d87b9f9f" + "d8799f581c" + "11".repeat(28) + "ff" + "d87d9f07ff" + "ffff";
    expect(withEncoderHex(encodeSettingsDatum, datum)).toBe(MAINNET_SETTINGS.replace(oldAdmin, newAdmin));
  });

  it("reject a key hash of the wrong length", () => {
    expect(() => multisigFromJson({ tag: "Signature", keyHash: "abcd" })).toThrow("28 bytes");
  });

  it("reject an unknown tag", () => {
    expect(() => multisigFromJson({ tag: "Signatur", keyHash: "ab".repeat(28) })).toThrow("unknown tag");
  });
});
