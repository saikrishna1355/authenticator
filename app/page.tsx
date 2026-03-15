"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { BrowserQRCodeReader, IScannerControls } from "@zxing/browser";

type Algorithm = "SHA1" | "SHA256" | "SHA512";

type User = {
  id: string;
  email: string;
  verified: boolean;
};

type Token = {
  id: string;
  label: string;
  issuer: string;
  secret: string;
  digits: number;
  period: number;
  algorithm: Algorithm;
  createdAt: number;
};

type TokenForm = {
  label: string;
  issuer: string;
  secret: string;
  digits: number;
  period: number;
  algorithm: Algorithm;
};

const DEFAULT_FORM: TokenForm = {
  label: "",
  issuer: "",
  secret: "",
  digits: 6,
  period: 30,
  algorithm: "SHA1",
};

type ApiPayload = {
  error?: string;
  [key: string]: unknown;
};

const getStringField = (payload: ApiPayload, key: string) => {
  const value = payload[key];
  return typeof value === "string" ? value : "";
};

const getBooleanField = (payload: ApiPayload, key: string) => {
  const value = payload[key];
  return typeof value === "boolean" ? value : false;
};

const readApiPayload = async (response: Response): Promise<ApiPayload> => {
  const contentType = response.headers.get("content-type") ?? "";

  if (contentType.includes("application/json")) {
    return (await response.json()) as ApiPayload;
  }

  const text = await response.text();
  return {
    error: text.startsWith("<!DOCTYPE")
      ? "The server returned an unexpected error page."
      : text || "The server returned an unexpected response.",
  };
};


const normalizeBase32 = (value: string) =>
  value.toUpperCase().replace(/[^A-Z2-7]/g, "");

const isValidBase32 = (value: string) => {
  if (!value) return false;
  return /^[A-Z2-7]+=*$/.test(value);
};

const base32ToBytes = (base32: string) => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const output: number[] = [];

  for (const char of base32.replace(/=+$/, "")) {
    const index = alphabet.indexOf(char);
    if (index === -1) {
      throw new Error("Invalid base32 secret.");
    }
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(output);
};

const formatCode = (code: string) => {
  if (code.length === 6) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }
  if (code.length === 8) {
    return `${code.slice(0, 4)} ${code.slice(4)}`;
  }
  return code;
};

const coerceAlgorithm = (value?: string | null): Algorithm => {
  if (!value) return "SHA1";
  const normalized = value.toUpperCase();
  if (normalized === "SHA256") return "SHA256";
  if (normalized === "SHA512") return "SHA512";
  return "SHA1";
};

const parseOtpAuthUri = (uri: string) => {
  const parsed = new URL(uri);
  if (parsed.protocol !== "otpauth:") {
    throw new Error("Not an otpauth URI.");
  }
  if (parsed.hostname !== "totp") {
    throw new Error("Only TOTP is supported.");
  }

  const rawLabel = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
  let issuerFromLabel = "";
  let accountLabel = rawLabel;
  if (rawLabel.includes(":")) {
    const [issuerPart, ...labelParts] = rawLabel.split(":");
    issuerFromLabel = issuerPart;
    accountLabel = labelParts.join(":");
  }

  const secret = parsed.searchParams.get("secret") ?? "";
  const issuer = parsed.searchParams.get("issuer") ?? issuerFromLabel;
  const digits = Number(parsed.searchParams.get("digits") ?? 6);
  const period = Number(parsed.searchParams.get("period") ?? 30);
  const algorithm = coerceAlgorithm(parsed.searchParams.get("algorithm"));

  return {
    label: accountLabel,
    issuer,
    secret,
    digits: digits === 8 ? 8 : 6,
    period: period === 60 ? 60 : 30,
    algorithm,
  };
};

const counterToBuffer = (counter: number) => {
  const buffer = new ArrayBuffer(8);
  const view = new DataView(buffer);
  const high = Math.floor(counter / 2 ** 32);
  const low = counter >>> 0;
  view.setUint32(0, high);
  view.setUint32(4, low);
  return buffer;
};

const rotl = (value: number, shift: number) =>
  ((value << shift) | (value >>> (32 - shift))) >>> 0;

const rotr32 = (value: number, shift: number) =>
  (value >>> shift) | (value << (32 - shift));

const sha1 = (message: Uint8Array) => {
  const messageLength = message.length;
  const bitLength = messageLength * 8;
  const paddedLength = ((messageLength + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLength);
  padded.set(message);
  padded[messageLength] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLength - 8, Math.floor(bitLength / 2 ** 32));
  view.setUint32(paddedLength - 4, bitLength >>> 0);

  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;

  const w = new Uint32Array(80);

  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4);
    }
    for (let i = 16; i < 80; i += 1) {
      w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;

    for (let i = 0; i < 80; i += 1) {
      let f = 0;
      let k = 0;
      if (i < 20) {
        f = (b & c) | (~b & d);
        k = 0x5a827999;
      } else if (i < 40) {
        f = b ^ c ^ d;
        k = 0x6ed9eba1;
      } else if (i < 60) {
        f = (b & c) | (b & d) | (c & d);
        k = 0x8f1bbcdc;
      } else {
        f = b ^ c ^ d;
        k = 0xca62c1d6;
      }

      const temp = (rotl(a, 5) + f + e + k + w[i]) >>> 0;
      e = d;
      d = c;
      c = rotl(b, 30);
      b = a;
      a = temp;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
  }

  const digest = new Uint8Array(20);
  const digestView = new DataView(digest.buffer);
  digestView.setUint32(0, h0);
  digestView.setUint32(4, h1);
  digestView.setUint32(8, h2);
  digestView.setUint32(12, h3);
  digestView.setUint32(16, h4);
  return digest;
};

const sha256 = (message: Uint8Array) => {
  const messageLength = message.length;
  const bitLength = messageLength * 8;
  const paddedLength = ((messageLength + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLength);
  padded.set(message);
  padded[messageLength] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLength - 8, Math.floor(bitLength / 2 ** 32));
  view.setUint32(paddedLength - 4, bitLength >>> 0);

  const k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ];

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + k[i] + w[i]) >>> 0;
      const s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const digest = new Uint8Array(32);
  const digestView = new DataView(digest.buffer);
  digestView.setUint32(0, h0);
  digestView.setUint32(4, h1);
  digestView.setUint32(8, h2);
  digestView.setUint32(12, h3);
  digestView.setUint32(16, h4);
  digestView.setUint32(20, h5);
  digestView.setUint32(24, h6);
  digestView.setUint32(28, h7);
  return digest;
};

const MASK_64 = (1n << 64n) - 1n;

const rotr64 = (value: bigint, shift: number) =>
  ((value >> BigInt(shift)) | (value << BigInt(64 - shift))) & MASK_64;

const shr64 = (value: bigint, shift: number) => value >> BigInt(shift);

const sha512 = (message: Uint8Array) => {
  const messageLength = message.length;
  const bitLength = BigInt(messageLength) * 8n;
  const paddedLength = ((messageLength + 17 + 127) >> 7) << 7;
  const padded = new Uint8Array(paddedLength);
  padded.set(message);
  padded[messageLength] = 0x80;

  const view = new DataView(padded.buffer);
  const high = bitLength >> 64n;
  const low = bitLength & MASK_64;
  const highBytes = new DataView(new ArrayBuffer(8));
  highBytes.setBigUint64(0, high);
  const lowBytes = new DataView(new ArrayBuffer(8));
  lowBytes.setBigUint64(0, low);
  for (let i = 0; i < 8; i += 1) {
    padded[paddedLength - 16 + i] = highBytes.getUint8(i);
    padded[paddedLength - 8 + i] = lowBytes.getUint8(i);
  }

  const k = [
    0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn,
    0xe9b5dba58189dbbcn, 0x3956c25bf348b538n, 0x59f111f1b605d019n,
    0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n, 0xd807aa98a3030242n,
    0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
    0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n,
    0xc19bf174cf692694n, 0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n,
    0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n, 0x2de92c6f592b0275n,
    0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
    0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn,
    0xbf597fc7beef0ee4n, 0xc6e00bf33da88fc2n, 0xd5a79147930aa725n,
    0x06ca6351e003826fn, 0x142929670a0e6e70n, 0x27b70a8546d22ffcn,
    0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
    0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n,
    0x92722c851482353bn, 0xa2bfe8a14cf10364n, 0xa81a664bbc423001n,
    0xc24b8b70d0f89791n, 0xc76c51a30654be30n, 0xd192e819d6ef5218n,
    0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
    0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n,
    0x34b0bcb5e19b48a8n, 0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn,
    0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n, 0x748f82ee5defb2fcn,
    0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
    0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n,
    0xc67178f2e372532bn, 0xca273eceea26619cn, 0xd186b8c721c0c207n,
    0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n, 0x06f067aa72176fban,
    0x0a637dc5a2c898a6n, 0x113f9804bef90dadn, 0x1b710b35131c471bn,
    0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn,
    0x431d67c49c100d4cn, 0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an,
    0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
  ];

  let h0 = 0x6a09e667f3bcc908n;
  let h1 = 0xbb67ae8584caa73bn;
  let h2 = 0x3c6ef372fe94f82bn;
  let h3 = 0xa54ff53a5f1d36f1n;
  let h4 = 0x510e527fade682d1n;
  let h5 = 0x9b05688c2b3e6c1fn;
  let h6 = 0x1f83d9abfb41bd6bn;
  let h7 = 0x5be0cd19137e2179n;

  const w = new Array<bigint>(80);

  for (let offset = 0; offset < paddedLength; offset += 128) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getBigUint64(offset + i * 8);
    }
    for (let i = 16; i < 80; i += 1) {
      const s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ shr64(w[i - 15], 7);
      const s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ shr64(w[i - 2], 6);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK_64;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 80; i += 1) {
      const s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + k[i] + w[i]) & MASK_64;
      const s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) & MASK_64;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) & MASK_64;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & MASK_64;
    }

    h0 = (h0 + a) & MASK_64;
    h1 = (h1 + b) & MASK_64;
    h2 = (h2 + c) & MASK_64;
    h3 = (h3 + d) & MASK_64;
    h4 = (h4 + e) & MASK_64;
    h5 = (h5 + f) & MASK_64;
    h6 = (h6 + g) & MASK_64;
    h7 = (h7 + h) & MASK_64;
  }

  const digest = new Uint8Array(64);
  const digestView = new DataView(digest.buffer);
  digestView.setBigUint64(0, h0);
  digestView.setBigUint64(8, h1);
  digestView.setBigUint64(16, h2);
  digestView.setBigUint64(24, h3);
  digestView.setBigUint64(32, h4);
  digestView.setBigUint64(40, h5);
  digestView.setBigUint64(48, h6);
  digestView.setBigUint64(56, h7);
  return digest;
};

const hmacSha1 = (key: Uint8Array, message: Uint8Array) => {
  const blockSize = 64;
  let processedKey = key;
  if (processedKey.length > blockSize) {
    processedKey = sha1(processedKey);
  }
  const paddedKey = new Uint8Array(blockSize);
  paddedKey.set(processedKey);

  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i += 1) {
    oKeyPad[i] = paddedKey[i] ^ 0x5c;
    iKeyPad[i] = paddedKey[i] ^ 0x36;
  }

  const inner = new Uint8Array(iKeyPad.length + message.length);
  inner.set(iKeyPad);
  inner.set(message, iKeyPad.length);
  const innerHash = sha1(inner);

  const outer = new Uint8Array(oKeyPad.length + innerHash.length);
  outer.set(oKeyPad);
  outer.set(innerHash, oKeyPad.length);
  return sha1(outer);
};

const hmacSha256 = (key: Uint8Array, message: Uint8Array) => {
  const blockSize = 64;
  let processedKey = key;
  if (processedKey.length > blockSize) {
    processedKey = sha256(processedKey);
  }
  const paddedKey = new Uint8Array(blockSize);
  paddedKey.set(processedKey);

  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i += 1) {
    oKeyPad[i] = paddedKey[i] ^ 0x5c;
    iKeyPad[i] = paddedKey[i] ^ 0x36;
  }

  const inner = new Uint8Array(iKeyPad.length + message.length);
  inner.set(iKeyPad);
  inner.set(message, iKeyPad.length);
  const innerHash = sha256(inner);

  const outer = new Uint8Array(oKeyPad.length + innerHash.length);
  outer.set(oKeyPad);
  outer.set(innerHash, oKeyPad.length);
  return sha256(outer);
};

const hmacSha512 = (key: Uint8Array, message: Uint8Array) => {
  const blockSize = 128;
  let processedKey = key;
  if (processedKey.length > blockSize) {
    processedKey = sha512(processedKey);
  }
  const paddedKey = new Uint8Array(blockSize);
  paddedKey.set(processedKey);

  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i += 1) {
    oKeyPad[i] = paddedKey[i] ^ 0x5c;
    iKeyPad[i] = paddedKey[i] ^ 0x36;
  }

  const inner = new Uint8Array(iKeyPad.length + message.length);
  inner.set(iKeyPad);
  inner.set(message, iKeyPad.length);
  const innerHash = sha512(inner);

  const outer = new Uint8Array(oKeyPad.length + innerHash.length);
  outer.set(oKeyPad);
  outer.set(innerHash, oKeyPad.length);
  return sha512(outer);
};

const generateTotp = async (
  secret: string,
  digits: number,
  period: number,
  algorithm: Algorithm,
  now: number,
  useWebCrypto: boolean
) => {
  const counter = Math.floor(now / 1000 / period);
  const keyData = base32ToBytes(secret);
  let bytes: Uint8Array;

  if (useWebCrypto) {
    const hashName =
      algorithm === "SHA1"
        ? "SHA-1"
        : algorithm === "SHA256"
          ? "SHA-256"
          : "SHA-512";
    const key = await crypto.subtle.importKey(
      "raw",
      keyData,
      {
        name: "HMAC",
        hash: { name: hashName },
      },
      false,
      ["sign"]
    );
    const signature = await crypto.subtle.sign(
      "HMAC",
      key,
      counterToBuffer(counter)
    );
    bytes = new Uint8Array(signature);
  } else {
    const counterBytes = new Uint8Array(counterToBuffer(counter));
    if (algorithm === "SHA1") {
      bytes = hmacSha1(keyData, counterBytes);
    } else if (algorithm === "SHA256") {
      bytes = hmacSha256(keyData, counterBytes);
    } else {
      bytes = hmacSha512(keyData, counterBytes);
    }
  }

  const offset = bytes[bytes.length - 1] & 0x0f;
  const binary =
    ((bytes[offset] & 0x7f) << 24) |
    ((bytes[offset + 1] & 0xff) << 16) |
    ((bytes[offset + 2] & 0xff) << 8) |
    (bytes[offset + 3] & 0xff);
  const code = (binary % 10 ** digits).toString().padStart(digits, "0");
  return code;
};

const safeParseTokens = (raw: string | null): TokenForm[] => {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((item) => {
        if (!item || typeof item !== "object") return null;
        const secret = normalizeBase32(String(item.secret ?? ""));
        if (!secret) return null;
        return {
          label: String(item.label ?? ""),
          issuer: String(item.issuer ?? ""),
          secret,
          digits: Number(item.digits) === 8 ? 8 : 6,
          period: Number(item.period) === 60 ? 60 : 30,
          algorithm: coerceAlgorithm(item.algorithm),
        } satisfies TokenForm;
      })
      .filter((token): token is TokenForm => Boolean(token));
  } catch {
    return [];
  }
};

const sanitizeForm = (form: TokenForm): TokenForm => ({
  ...form,
  secret: normalizeBase32(form.secret),
  issuer: form.issuer.trim(),
  label: form.label.trim(),
});

export default function Home() {
  const [form, setForm] = useState<TokenForm>(DEFAULT_FORM);
  const [uri, setUri] = useState("");
  const [tokens, setTokens] = useState<Token[]>([]);
  const [codes, setCodes] = useState<Record<string, string>>({});
  const [now, setNow] = useState(() => Date.now());
  const [codeTick, setCodeTick] = useState(() => Date.now());
  const [error, setError] = useState<string | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [cryptoReady, setCryptoReady] = useState(true);
  const [user, setUser] = useState<User | null>(null);
  const [loadingSession, setLoadingSession] = useState(true);

  const [authMode, setAuthMode] = useState<
    "login" | "signup" | "verify" | "reset"
  >("login");
  const [authEmail, setAuthEmail] = useState("");
  const [authPassword, setAuthPassword] = useState("");
  const [authPasswordConfirm, setAuthPasswordConfirm] = useState("");
  const [verifyToken, setVerifyToken] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [authStatus, setAuthStatus] = useState<string | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [devLink, setDevLink] = useState<string | null>(null);
  const [resetLink, setResetLink] = useState<string | null>(null);

  const [scannerOpen, setScannerOpen] = useState(false);
  const [scannerError, setScannerError] = useState<string | null>(null);
  const scannerRef = useRef<BrowserQRCodeReader | null>(null);
  const scannerControlsRef = useRef<IScannerControls | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);

  useEffect(() => {
    setCryptoReady(Boolean(window.crypto?.subtle));
  }, []);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const verify = params.get("verify");
    const reset = params.get("reset");
    if (verify) {
      setVerifyToken(verify);
      setAuthMode("verify");
    }
    if (reset) {
      setResetToken(reset);
      setAuthMode("reset");
    }
  }, []);

  useEffect(() => {
    scannerRef.current = new BrowserQRCodeReader();
    return () => {
      scannerControlsRef.current?.stop();
      scannerControlsRef.current = null;
      scannerRef.current = null;
    };
  }, []);

  const fetchTokens = async () => {
    const response = await fetch("/api/tokens", { cache: "no-store" });
    if (!response.ok) {
      return;
    }
    const data = await response.json();
    const hydrated = Array.isArray(data.tokens)
      ? data.tokens.map((token: Token) => ({
          ...token,
          secret: normalizeBase32(String(token.secret ?? "")),
          algorithm: coerceAlgorithm(token.algorithm),
          digits: token.digits === 8 ? 8 : 6,
          period: token.period === 60 ? 60 : 30,
        }))
      : [];
    setTokens(hydrated);
  };

  const fetchSession = async () => {
    setLoadingSession(true);
    const response = await fetch("/api/session", { cache: "no-store" });
    const data = await response.json();
    if (data?.user) {
      setUser(data.user);
      await fetchTokens();
    } else {
      setUser(null);
      setTokens([]);
    }
    setLoadingSession(false);
  };

  useEffect(() => {
    fetchSession();
  }, []);

  useEffect(() => {
    const interval = setInterval(() => {
      setNow(Date.now());
    }, 100);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    const interval = setInterval(() => {
      setCodeTick(Date.now());
    }, 1000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    let active = true;
    const run = async () => {
      if (tokens.length === 0) return;
      const nextCodes: Record<string, string> = {};
      await Promise.all(
        tokens.map(async (token) => {
          try {
            nextCodes[token.id] = await generateTotp(
              token.secret,
              token.digits,
              token.period,
              token.algorithm,
              codeTick,
              cryptoReady
            );
          } catch {
            nextCodes[token.id] = "------";
          }
        })
      );
      if (active) {
        setCodes(nextCodes);
      }
    };
    run();
    return () => {
      active = false;
    };
  }, [tokens, codeTick, cryptoReady]);

  useEffect(() => {
    if (!status) return;
    const timeout = setTimeout(() => setStatus(null), 1800);
    return () => clearTimeout(timeout);
  }, [status]);

  useEffect(() => {
    if (!authStatus) return;
    const timeout = setTimeout(() => setAuthStatus(null), 2400);
    return () => clearTimeout(timeout);
  }, [authStatus]);

  const addToken = async (event: React.FormEvent) => {
    event.preventDefault();
    setError(null);

    if (!user) {
      setError("Sign in to add tokens.");
      return;
    }

    const nextForm = sanitizeForm(form);
    if (!nextForm.secret) {
      setError("Secret is required.");
      return;
    }
    if (!isValidBase32(nextForm.secret)) {
      setError("Secret must be valid Base32 (A-Z, 2-7). Spaces are okay.");
      return;
    }
    if (!nextForm.label) {
      setError("Account label is required.");
      return;
    }

    const response = await fetch("/api/tokens", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(nextForm),
    });

    const data = await response.json();
    if (!response.ok) {
      setError(data?.error ?? "Unable to save token.");
      return;
    }

    setTokens((prev) => [data.token, ...prev]);
    setForm(DEFAULT_FORM);
    setUri("");
    setStatus("Token added.");
  };

  const removeToken = async (id: string) => {
    await fetch(`/api/tokens/${id}`, { method: "DELETE" });
    setTokens((prev) => prev.filter((token) => token.id !== id));
  };

  const parseUri = () => {
    setError(null);
    try {
      const parsed = parseOtpAuthUri(uri.trim());
      setForm((prev) => ({
        ...prev,
        ...parsed,
      }));
      setStatus("Parsed otpauth URI.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to parse otpauth URI.");
    }
  };

  const handleScanResult = (text: string) => {
    setError(null);
    setUri(text);
    try {
      const parsed = parseOtpAuthUri(text.trim());
      setForm((prev) => ({ ...prev, ...parsed }));
      setStatus("Scanned QR code.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid QR code.");
    }
  };

  const startScanner = async () => {
    if (!scannerRef.current || !videoRef.current) return;
    setScannerError(null);
    try {
      const devices = await BrowserQRCodeReader.listVideoInputDevices();
      if (!devices.length) {
        throw new Error("No camera available.");
      }
      const deviceId = devices[0].deviceId;
      setScannerOpen(true);
      scannerControlsRef.current = await scannerRef.current.decodeFromVideoDevice(
        deviceId,
        videoRef.current,
        (result) => {
          if (result) {
            handleScanResult(result.getText());
            stopScanner();
          }
        }
      );
    } catch (err) {
      setScannerError(
        err instanceof Error ? err.message : "Unable to access the camera."
      );
      setScannerOpen(false);
    }
  };

  const stopScanner = () => {
    scannerControlsRef.current?.stop();
    scannerControlsRef.current = null;
    setScannerOpen(false);
  };

  const copyCode = async (code: string) => {
    try {
      await navigator.clipboard.writeText(code.replace(/\s/g, ""));
      setStatus("Code copied.");
    } catch {
      setStatus("Copy failed. Select the code to copy.");
    }
  };

  const exportTokens = () => {
    const blob = new Blob([JSON.stringify(tokens, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `authenticator-backup-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    setStatus("Backup downloaded.");
  };

  const importTokens = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = safeParseTokens(text);
      if (parsed.length === 0) {
        setError("No valid tokens found in that file.");
        return;
      }

      const response = await fetch("/api/tokens/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tokens: parsed }),
      });

      const data = await response.json();
      if (!response.ok) {
        setError(data?.error ?? "Import failed.");
        return;
      }

      await fetchTokens();
      setStatus(`Imported ${data.imported} token${data.imported === 1 ? "" : "s"}.`);
    } catch {
      setError("Import failed. Check the file format.");
    } finally {
      event.target.value = "";
    }
  };

  const clearAll = async () => {
    await fetch("/api/tokens", { method: "DELETE" });
    setTokens([]);
    setStatus("All tokens cleared.");
  };

  const tokensWithMeta = useMemo(() => {
    return tokens.map((token) => {
      const periodMs = token.period * 1000;
      const elapsedMs = now % periodMs;
      const remainingMs = periodMs - elapsedMs;
      const remaining = Math.max(0, Math.ceil(remainingMs / 1000));
      const progress = (remainingMs / periodMs) * 100;
      return { token, remaining, progress };
    });
  }, [tokens, now]);

  const handleSignup = async (event: React.FormEvent) => {
    event.preventDefault();
    setAuthError(null);
    setAuthStatus(null);

    if (authPassword !== authPasswordConfirm) {
      setAuthError("Passwords do not match.");
      return;
    }

    const response = await fetch("/api/auth/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: authEmail, password: authPassword }),
    });

    const data = await readApiPayload(response);
    if (!response.ok) {
      setAuthError(data?.error ?? "Unable to create account.");
      return;
    }

    const verificationToken = getStringField(data, "verificationToken");
    setVerifyToken(verificationToken);
    if (verificationToken) {
      setDevLink(`${window.location.origin}/?verify=${verificationToken}`);
    }
    setAuthMode("verify");
    setAuthStatus("Account created. Verify your email to continue.");
  };

  const handleVerify = async (event: React.FormEvent) => {
    event.preventDefault();
    setAuthError(null);
    setAuthStatus(null);

    const response = await fetch("/api/auth/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: verifyToken }),
    });

    const data = await response.json();
    if (!response.ok) {
      setAuthError(data?.error ?? "Verification failed.");
      return;
    }

    setUser(data.user);
    setAuthMode("login");
    setAuthStatus("Email verified. You are signed in.");
    setVerifyToken("");
    setDevLink(null);
    await fetchTokens();
  };

  const handleResendVerify = async () => {
    setAuthError(null);
    setAuthStatus(null);

    const response = await fetch("/api/auth/resend-verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: authEmail }),
    });

    const data = await response.json();
    if (!response.ok) {
      setAuthError(data?.error ?? "Unable to generate verification link.");
      return;
    }

    if (getBooleanField(data, "alreadyVerified")) {
      setAuthStatus("Email already verified. You can sign in.");
      return;
    }

    const verificationToken = getStringField(data, "verificationToken");
    if (verificationToken) {
      setVerifyToken(verificationToken);
      setDevLink(`${window.location.origin}/?verify=${verificationToken}`);
    }
    setAuthStatus("If the account exists, a new verification link is ready.");
  };

  const handleLogin = async (event: React.FormEvent) => {
    event.preventDefault();
    setAuthError(null);
    setAuthStatus(null);

    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: authEmail, password: authPassword }),
    });

    const data = await response.json();
    if (!response.ok) {
      if (getBooleanField(data, "needsVerification")) {
        setAuthMode("verify");
      }
      setAuthError(data?.error ?? "Sign in failed.");
      return;
    }

    setUser(data.user);
    setAuthStatus("Signed in successfully.");
    await fetchTokens();
  };

  const handleLogout = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    setUser(null);
    setTokens([]);
    setAuthStatus("Signed out.");
  };

  const handleRequestReset = async (event: React.FormEvent) => {
    event.preventDefault();
    setAuthError(null);
    setAuthStatus(null);

    const response = await fetch("/api/auth/request-reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: authEmail }),
    });

    const data = await response.json();
    if (!response.ok) {
      setAuthError(data?.error ?? "Unable to start reset.");
      return;
    }

    const nextResetToken = getStringField(data, "resetToken");
    if (nextResetToken) {
      setResetToken(nextResetToken);
      setResetLink(`${window.location.origin}/?reset=${nextResetToken}`);
      setAuthMode("reset");
    }

    setAuthStatus("If the account exists, a reset link is ready.");
  };

  const handleReset = async (event: React.FormEvent) => {
    event.preventDefault();
    setAuthError(null);
    setAuthStatus(null);

    const response = await fetch("/api/auth/reset", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: resetToken, password: newPassword }),
    });

    const data = await response.json();
    if (!response.ok) {
      setAuthError(data?.error ?? "Unable to reset password.");
      return;
    }

    setAuthMode("login");
    setAuthStatus("Password reset. Sign in with your new password.");
    setResetToken("");
    setResetLink(null);
    setNewPassword("");
  };

  const copyText = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setAuthStatus("Link copied to clipboard.");
    } catch {
      setAuthStatus("Copy failed. Select the link to copy.");
    }
  };

  return (
    <div className="relative min-h-screen bg-scan">
      <div className="grid-overlay" />
      <div className="pointer-events-none absolute inset-0 overflow-hidden">
        <div className="blob blob-one" />
        <div className="blob blob-two" />
        <div className="blob blob-three" />
      </div>

      <main className="relative mx-auto flex min-h-screen max-w-6xl flex-col gap-10 px-6 py-16">
        <header className="flex flex-col gap-6 lg:flex-row lg:items-end lg:justify-between">
          <div className="space-y-4">
            <p className="text-sm uppercase tracking-[0.4em] text-emerald-200/70">
              Synced Authenticator
            </p>
            <h1 className="text-4xl font-semibold tracking-tight text-white sm:text-5xl">
              Your own 2FA vault with sync, recovery, and QR scan.
            </h1>
            <p className="max-w-2xl text-base text-[var(--muted)] sm:text-lg">
              Sign in to sync tokens across devices. Secrets are encrypted at rest
              on the server and decrypted only for your session.
            </p>
          </div>
          <div className="flex flex-col items-start gap-3 lg:items-end">
            <div className="flex items-center gap-3 rounded-full border border-white/10 bg-white/10 px-4 py-2 text-sm text-white/80">
              <span className="h-2 w-2 rounded-full bg-emerald-300 shadow-[0_0_12px_rgba(52,211,153,0.8)]" />
              {user ? `Signed in as ${user.email}` : "Account required"}
            </div>
            {user && (
              <button
                onClick={handleLogout}
                className="rounded-full border border-white/10 bg-white/5 px-4 py-2 text-xs text-white transition hover:border-emerald-300 hover:text-emerald-200"
              >
                Sign out
              </button>
            )}
          </div>
        </header>

        {status && (
          <div className="rounded-2xl border border-emerald-400/30 bg-emerald-400/10 px-5 py-3 text-sm text-emerald-200">
            {status}
          </div>
        )}

        {error && (
          <div className="rounded-2xl border border-red-400/40 bg-red-500/10 px-5 py-3 text-sm text-red-200">
            {error}
          </div>
        )}

        {!user ? (
          <div className="grid gap-6 lg:grid-cols-[1.1fr_1fr]">
            <section className="rounded-3xl border border-[var(--card-border)] bg-[var(--card)] p-6 shadow-[0_30px_70px_rgba(0,0,0,0.35)] backdrop-blur">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h2 className="text-lg font-semibold text-white">Account access</h2>
                <div className="flex flex-wrap gap-2">
                  {[
                    { id: "login", label: "Sign in" },
                    { id: "signup", label: "Create" },
                    { id: "reset", label: "Reset" },
                  ].map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => setAuthMode(tab.id as typeof authMode)}
                      className={`rounded-full border px-3 py-1 text-xs transition ${
                        authMode === tab.id
                          ? "border-emerald-300 text-emerald-200"
                          : "border-white/10 text-white/60 hover:border-emerald-300 hover:text-emerald-200"
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
              </div>

              {authStatus && (
                <div className="mt-4 rounded-2xl border border-emerald-400/30 bg-emerald-400/10 px-4 py-3 text-sm text-emerald-200">
                  {authStatus}
                </div>
              )}

              {authError && (
                <div className="mt-4 rounded-2xl border border-red-400/40 bg-red-500/10 px-4 py-3 text-sm text-red-200">
                  {authError}
                </div>
              )}

              {loadingSession && (
                <div className="mt-4 text-sm text-white/60">Checking session...</div>
              )}

              {authMode === "login" && (
                <form className="mt-6 space-y-4" onSubmit={handleLogin}>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Email
                    </label>
                    <input
                      value={authEmail}
                      onChange={(event) => setAuthEmail(event.target.value)}
                      placeholder="you@example.com"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Password
                    </label>
                    <input
                      type="password"
                      value={authPassword}
                      onChange={(event) => setAuthPassword(event.target.value)}
                      placeholder="••••••••"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  <button
                    type="submit"
                    className="mt-2 w-full rounded-2xl bg-gradient-to-r from-emerald-300 via-teal-300 to-amber-200 px-4 py-3 text-sm font-semibold text-slate-900 shadow-[0_18px_30px_rgba(53,212,178,0.35)] transition hover:translate-y-[-1px]"
                  >
                    Sign in
                  </button>
                </form>
              )}

              {authMode === "signup" && (
                <form className="mt-6 space-y-4" onSubmit={handleSignup}>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Email
                    </label>
                    <input
                      value={authEmail}
                      onChange={(event) => setAuthEmail(event.target.value)}
                      placeholder="you@example.com"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Password
                    </label>
                    <input
                      type="password"
                      value={authPassword}
                      onChange={(event) => setAuthPassword(event.target.value)}
                      placeholder="Upper, lower, number"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Confirm password
                    </label>
                    <input
                      type="password"
                      value={authPasswordConfirm}
                      onChange={(event) => setAuthPasswordConfirm(event.target.value)}
                      placeholder="Repeat password"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  <button
                    type="submit"
                    className="mt-2 w-full rounded-2xl bg-gradient-to-r from-emerald-300 via-teal-300 to-amber-200 px-4 py-3 text-sm font-semibold text-slate-900 shadow-[0_18px_30px_rgba(53,212,178,0.35)] transition hover:translate-y-[-1px]"
                  >
                    Create account
                  </button>
                </form>
              )}

              {authMode === "verify" && (
                <form className="mt-6 space-y-4" onSubmit={handleVerify}>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Account email
                    </label>
                    <input
                      value={authEmail}
                      onChange={(event) => setAuthEmail(event.target.value)}
                      placeholder="you@example.com"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Verification token
                    </label>
                    <input
                      value={verifyToken}
                      onChange={(event) => setVerifyToken(event.target.value)}
                      placeholder="Paste the token"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  {devLink && (
                    <div className="rounded-2xl border border-white/10 bg-white/5 px-4 py-3 text-xs text-white/70">
                      <p className="text-white/60">Dev link (email disabled)</p>
                      <button
                        type="button"
                        onClick={() => copyText(devLink)}
                        className="mt-2 inline-flex items-center rounded-full border border-white/10 px-3 py-1 text-[11px] text-white/70 transition hover:border-emerald-300 hover:text-emerald-200"
                      >
                        Copy verify link
                      </button>
                    </div>
                  )}
                  <button
                    type="button"
                    onClick={handleResendVerify}
                    className="w-full rounded-2xl border border-white/10 bg-white/5 px-4 py-3 text-xs text-white/70 transition hover:border-emerald-300 hover:text-emerald-200"
                  >
                    Generate new verification link
                  </button>
                  <button
                    type="submit"
                    className="mt-2 w-full rounded-2xl bg-gradient-to-r from-emerald-300 via-teal-300 to-amber-200 px-4 py-3 text-sm font-semibold text-slate-900 shadow-[0_18px_30px_rgba(53,212,178,0.35)] transition hover:translate-y-[-1px]"
                  >
                    Verify and continue
                  </button>
                </form>
              )}

              {authMode === "reset" && (
                <form className="mt-6 space-y-4" onSubmit={handleReset}>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Reset token
                    </label>
                    <input
                      value={resetToken}
                      onChange={(event) => setResetToken(event.target.value)}
                      placeholder="Paste reset token"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      New password
                    </label>
                    <input
                      type="password"
                      value={newPassword}
                      onChange={(event) => setNewPassword(event.target.value)}
                      placeholder="Upper, lower, number"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>
                  {resetLink && (
                    <div className="rounded-2xl border border-white/10 bg-white/5 px-4 py-3 text-xs text-white/70">
                      <p className="text-white/60">Dev link (email disabled)</p>
                      <button
                        type="button"
                        onClick={() => copyText(resetLink)}
                        className="mt-2 inline-flex items-center rounded-full border border-white/10 px-3 py-1 text-[11px] text-white/70 transition hover:border-emerald-300 hover:text-emerald-200"
                      >
                        Copy reset link
                      </button>
                    </div>
                  )}
                  <button
                    type="submit"
                    className="mt-2 w-full rounded-2xl bg-gradient-to-r from-emerald-300 via-teal-300 to-amber-200 px-4 py-3 text-sm font-semibold text-slate-900 shadow-[0_18px_30px_rgba(53,212,178,0.35)] transition hover:translate-y-[-1px]"
                  >
                    Reset password
                  </button>
                </form>
              )}

              {(authMode === "login" || authMode === "signup") && (
                <form className="mt-6" onSubmit={handleRequestReset}>
                  <button
                    type="submit"
                    className="text-xs text-white/60 transition hover:text-emerald-200"
                  >
                    Need a reset link? Send it to this email.
                  </button>
                </form>
              )}
            </section>

            <section className="rounded-3xl border border-[var(--card-border)] bg-[var(--card)] p-6 shadow-[0_30px_70px_rgba(0,0,0,0.35)] backdrop-blur">
              <h2 className="text-lg font-semibold text-white">Security notes</h2>
              <p className="mt-2 text-sm text-[var(--muted)]">
                Tokens sync through your account and are encrypted at rest on the server.
                Because email delivery is disabled, verification and reset links appear
                here for now.
              </p>
              <div className="mt-4 space-y-2 text-sm text-white/70">
                <p>1. Verify your email after signup.</p>
                <p>2. Add tokens by scanning or pasting secrets.</p>
                <p>3. Export a backup before changing devices.</p>
              </div>
            </section>
          </div>
        ) : (
          <div className="grid gap-6 lg:grid-cols-[1.1fr_1.6fr]">
            <div className="order-2 space-y-6 lg:order-1">
              <section className="rounded-3xl border border-[var(--card-border)] bg-[var(--card)] p-6 shadow-[0_30px_70px_rgba(0,0,0,0.35)] backdrop-blur">
                <div className="flex items-center justify-between">
                  <h2 className="text-lg font-semibold text-white">Add token</h2>
                  <span className="rounded-full border border-emerald-400/40 px-3 py-1 text-xs text-emerald-200">
                    Synced
                  </span>
                </div>

                <form className="mt-6 space-y-4" onSubmit={addToken}>
                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Otpauth URI
                    </label>
                    <div className="flex flex-col gap-3 sm:flex-row">
                      <input
                        value={uri}
                        onChange={(event) => setUri(event.target.value)}
                        placeholder="otpauth://totp/Issuer:Account?secret=..."
                        className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={parseUri}
                        className="rounded-xl border border-white/10 bg-white/10 px-4 py-3 text-sm text-white transition hover:border-emerald-300 hover:text-emerald-200"
                      >
                        Parse
                      </button>
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        onClick={scannerOpen ? stopScanner : startScanner}
                        className="rounded-xl border border-white/10 bg-white/10 px-4 py-2 text-xs text-white transition hover:border-emerald-300 hover:text-emerald-200"
                      >
                        {scannerOpen ? "Stop scan" : "Scan QR"}
                      </button>
                      {scannerError && (
                        <span className="text-xs text-red-200">{scannerError}</span>
                      )}
                    </div>
                    <div
                      className={`mt-3 overflow-hidden rounded-2xl border border-white/10 ${
                        scannerOpen ? "" : "hidden"
                      }`}
                    >
                      <video ref={videoRef} className="h-48 w-full object-cover" />
                    </div>
                  </div>

                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Account label
                    </label>
                    <input
                      value={form.label}
                      onChange={(event) =>
                        setForm((prev) => ({ ...prev, label: event.target.value }))
                      }
                      placeholder="you@example.com"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>

                  <div className="space-y-2">
                    <label className="text-xs uppercase tracking-[0.3em] text-white/60">
                      Secret (Base32)
                    </label>
                    <input
                      value={form.secret}
                      onChange={(event) =>
                        setForm((prev) => ({ ...prev, secret: event.target.value }))
                      }
                      placeholder="JBSWY3DPEHPK3PXP"
                      className="w-full rounded-xl border border-white/10 bg-black/20 px-4 py-3 text-sm text-white placeholder:text-white/30 focus:border-emerald-300 focus:outline-none"
                      required
                    />
                  </div>

                  <button
                    type="submit"
                    className="mt-2 w-full rounded-2xl bg-gradient-to-r from-emerald-300 via-teal-300 to-amber-200 px-4 py-3 text-sm font-semibold text-slate-900 shadow-[0_18px_30px_rgba(53,212,178,0.35)] transition hover:translate-y-[-1px]"
                  >
                    Add token
                  </button>
                </form>
              </section>

              <section className="rounded-3xl border border-[var(--card-border)] bg-[var(--card)] p-6 shadow-[0_30px_70px_rgba(0,0,0,0.35)] backdrop-blur">
                <h2 className="text-lg font-semibold text-white">Backup & safety</h2>
                <p className="mt-2 text-sm text-[var(--muted)]">
                  Export a backup before you rotate passwords or switch devices.
                </p>
                <div className="mt-4 flex flex-col gap-3 sm:flex-row">
                  <button
                    onClick={exportTokens}
                    className="rounded-xl border border-white/10 bg-white/10 px-4 py-3 text-sm text-white transition hover:border-emerald-300 hover:text-emerald-200"
                  >
                    Export backup
                  </button>
                  <label className="flex cursor-pointer items-center justify-center rounded-xl border border-white/10 bg-white/10 px-4 py-3 text-sm text-white transition hover:border-emerald-300 hover:text-emerald-200">
                    Import backup
                    <input
                      type="file"
                      accept="application/json"
                      className="hidden"
                      onChange={importTokens}
                    />
                  </label>
                  <button
                    onClick={clearAll}
                    className="rounded-xl border border-red-400/40 bg-red-500/10 px-4 py-3 text-sm text-red-100 transition hover:border-red-300 hover:text-white"
                  >
                    Clear all
                  </button>
                </div>
              </section>
            </div>

            <section className="order-1 rounded-3xl border border-[var(--card-border)] bg-[var(--card)] p-6 shadow-[0_30px_70px_rgba(0,0,0,0.35)] backdrop-blur lg:order-2">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-semibold text-white">Your tokens</h2>
                <span className="text-xs text-white/50">{tokens.length} total</span>
              </div>

              {tokensWithMeta.length === 0 ? (
                <div className="mt-8 rounded-2xl border border-white/10 bg-white/5 px-6 py-10 text-center text-sm text-[var(--muted)]">
                  Add your first token to see codes appear here.
                </div>
              ) : (
                <div className="mt-6 grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                  {tokensWithMeta.map(({ token, remaining, progress }) => {
                    const code = codes[token.id] ?? "------";
                    const remainingLabel = `${remaining}s`;

                    return (
                      <div
                        key={token.id}
                        className="relative overflow-hidden rounded-2xl border border-white/10 bg-white/5 p-4"
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <p className="text-[10px] uppercase tracking-[0.3em] text-emerald-200/70">
                              {token.issuer || "Personal"}
                            </p>
                            <h3 className="mt-1 truncate text-base font-semibold text-white">
                              {token.label || "Untitled"}
                            </h3>
                          </div>
                          <div className="flex shrink-0 items-center gap-2">
                            <button
                              onClick={() => copyCode(code)}
                              className="rounded-full border border-white/10 bg-white/10 px-2.5 py-1 text-[11px] text-white transition hover:border-emerald-300 hover:text-emerald-200"
                            >
                              Copy
                            </button>
                            <button
                              onClick={() => removeToken(token.id)}
                              className="rounded-full border border-red-400/40 bg-red-500/10 px-2.5 py-1 text-[11px] text-red-100 transition hover:border-red-300 hover:text-white"
                            >
                              Delete
                            </button>
                          </div>
                        </div>

                        <div className="mt-4 flex items-end justify-between gap-3">
                          <div className="rounded-xl bg-black/20 px-3 py-2 font-mono text-2xl tracking-[0.16em] text-white">
                            {formatCode(code)}
                          </div>
                          <div className="text-right text-[11px] text-white/60">
                            <p className={remaining <= 5 ? "text-red-200" : ""}>
                              Refresh in {remainingLabel}
                            </p>
                          </div>
                        </div>

                        <div className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-white/10">
                          <div
                            className="progress-bar h-full rounded-full bg-gradient-to-r from-emerald-300 via-teal-300 to-amber-200"
                            style={{ width: `${progress}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
