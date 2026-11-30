import assert from "node:assert/strict";
import { test } from "node:test";
import { STORE_PLATFORM, storePlatformForHost } from "../../src/internal/platform.js";

test("store platform selection covers Linux, Windows, and portable hosts", () => {
  assert.equal(storePlatformForHost("linux"), "linux");
  assert.equal(storePlatformForHost("win32"), "win32");
  for (const platform of ["aix", "android", "cygwin", "darwin", "freebsd", "haiku", "netbsd", "openbsd", "sunos", "other"]) {
    assert.equal(storePlatformForHost(platform), "portable", `${platform} selects the portable profile`);
  }
  assert.equal(STORE_PLATFORM, storePlatformForHost(process.platform));
});
