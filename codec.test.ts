import { describe, it, expect } from "bun:test";
import { decodeStablePoolDatum, decoder, encodeStablePoolDatum, withEncoderHex } from "./codec.ts";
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
