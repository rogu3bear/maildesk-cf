import { expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { cfAccountTarget, cfExecutable, cfProfile, checkedAccount } from "../../scripts/cf-profile-contract";
import { account, zone, cfFixture } from "./cf-fixture";

test("a named account, literal and current environment must agree", () => {
  expect(cfAccountTarget({account_id: account}, {})).toBe(account);
  expect(cfAccountTarget({account_id_env: "DESIRED"}, {DESIRED:account})).toBe(account);
  expect(cfAccountTarget({account_id_env:"DESIRED"}, {CLOUDFLARE_ACCOUNT_ID: account})).toBeNull();
  expect(cfAccountTarget({account_id:zone}, {CLOUDFLARE_ACCOUNT_ID:account})).toBeNull();
  expect(cfAccountTarget({account_id:"<account-id>"}, {})).toBeNull();
  expect(cfExecutable("/explicit/cf", { CF_BIN:"/ambient/cf" })).toBe("/explicit/cf");
});

test("only an exact account response authorizes subsequent discovery", () => {
  const before = { ...process.env };
  try {
    process.env.CLOUDFLARE_ACCOUNT_ID = account;
    process.env.CLOUDFLARE_API_TOKEN = "";
    process.env.MAILDESK_CF_AUTH = "";
    const {bin} = cfFixture();
    expect(checkedAccount(bin,"profile-example",{}).account).toBe(account);
    expect(() => checkedAccount(bin,undefined,{})).toThrow("CF_EXPLICIT_ACCOUNT_AND_PROFILE_REQUIRED");
    for (const bad of ["{id:zone}", "{result:{id:account}}", "[]", "null"]) {
      expect(() => checkedAccount(cfFixture(`output(${bad});`).bin, "profile-example", {})).toThrow("CF_ACCOUNT_MISMATCH");
    }
    process.env.CLOUDFLARE_API_TOKEN = "fixture-only";
    expect(() => checkedAccount(bin,"profile-example",{})).toThrow("CF_PROFILE_CONFLICT");
    process.env.MAILDESK_CF_PROFILE = "@token";
    expect(cfProfile()).toBeUndefined();
    expect(() => checkedAccount(bin, "@token", {})).toThrow("CF_PROFILE_CONFLICT");
    delete process.env.MAILDESK_CF_PROFILE;
    expect(cfProfile()).toBeUndefined();
    process.env.MAILDESK_CF_AUTH = "token";
    expect(() => checkedAccount(bin, cfProfile("--profile"), {})).toThrow("CF_PROFILE_CONFLICT");
    expect(() => checkedAccount(bin, "profile-example", {})).toThrow("CF_PROFILE_CONFLICT");
    expect(cfProfile()).toBe("@token");
    writeFileSync(bin, `#!/bin/sh
[ "$*" = "accounts get" ] || exit 1
[ "$CLOUDFLARE_API_TOKEN" = "fixture-only" ] || exit 1
[ "$CLOUDFLARE_ACCOUNT_ID" = "${account}" ] || exit 1
printf '{"id":"${account}"}'
`);
    expect(checkedAccount(bin, cfProfile(), {}).account).toBe(account);
  } finally {
    for (const key of ["CLOUDFLARE_ACCOUNT_ID", "CLOUDFLARE_API_TOKEN", "MAILDESK_CF_AUTH", "MAILDESK_CF_PROFILE"]) {
      if (before[key] === undefined) delete process.env[key]; else process.env[key] = before[key];
    }
  }
});
