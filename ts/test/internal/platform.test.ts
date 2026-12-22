import assert from "node:assert/strict";
import { test } from "node:test";
import { STORE_PLATFORM, storePathValid, storePlatformForHost, windowsVolumeQualified } from "../../src/internal/platform.js";

test("store platform selection covers Linux, Windows, and portable hosts", () => {
  assert.equal(storePlatformForHost("linux"), "linux");
  assert.equal(storePlatformForHost("win32"), "win32");
  for (const platform of ["aix", "android", "cygwin", "darwin", "freebsd", "haiku", "netbsd", "openbsd", "sunos", "other"]) {
    assert.equal(storePlatformForHost(platform), "portable", `${platform} selects the portable profile`);
  }
  assert.equal(STORE_PLATFORM, storePlatformForHost(process.platform));
});

test("a Windows store path must name its volume", () => {
  for (const path of ["C:\\data\\store", "\\\\server\\share\\store"]) assert.equal(windowsVolumeQualified(path), true, path);
  for (const path of ["\\data\\store", "/data/store", "C:store", "store"]) assert.equal(windowsVolumeQualified(path), false, path);
  if (STORE_PLATFORM === "win32") {
    assert.equal(storePathValid("C:\\data\\store"), true);
    assert.equal(storePathValid("\\data\\store"), false);
  }
});
