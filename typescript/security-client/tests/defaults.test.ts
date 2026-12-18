import assert from "node:assert";
import path from "node:path";
import { describe, test } from "node:test";
import { defaultTokenDir } from "../src/defaults.ts";
import { isAuthError } from "../src/errors.ts";

describe("defaultTokenDir", () => {
  test("Windows uses LOCALAPPDATA, not APPDATA", () => {
    assert.strictEqual(
      defaultTokenDir(
        {
          LOCALAPPDATA: "C:\\Users\\ann\\AppData\\Local",
          APPDATA: "C:\\Users\\ann\\AppData\\Roaming",
        },
        "win32",
      ),
      "C:\\Users\\ann\\AppData\\Local\\camunda\\security-client",
    );
  });

  test("Windows with no LOCALAPPDATA uses the home directory", () => {
    assert.strictEqual(
      defaultTokenDir({ USERPROFILE: "C:\\Users\\ann" }, "win32"),
      "C:\\Users\\ann\\AppData\\Local\\camunda\\security-client",
    );
  });

  test("macOS uses Application Support", () => {
    assert.strictEqual(
      defaultTokenDir({ HOME: "/Users/ann", XDG_DATA_HOME: "/x" }, "darwin"),
      "/Users/ann/Library/Application Support/camunda/security-client",
    );
  });

  test("Linux uses XDG_DATA_HOME", () => {
    assert.strictEqual(
      defaultTokenDir({ HOME: "/home/ann", XDG_DATA_HOME: "/data" }, "linux"),
      "/data/camunda/security-client",
    );
  });

  test("Linux without XDG_DATA_HOME uses ~/.local/share", () => {
    assert.strictEqual(
      defaultTokenDir({ HOME: "/home/ann" }, "linux"),
      "/home/ann/.local/share/camunda/security-client",
    );
  });

  test("Linux ignores an XDG_DATA_HOME that is empty or not absolute", () => {
    for (const bad of ["", "relative/dir"]) {
      assert.strictEqual(
        defaultTokenDir({ HOME: "/home/ann", XDG_DATA_HOME: bad }, "linux"),
        "/home/ann/.local/share/camunda/security-client",
      );
    }
  });

  test("another platform follows the rules of Linux", () => {
    assert.strictEqual(
      defaultTokenDir({ HOME: "/home/ann" }, "freebsd"),
      "/home/ann/.local/share/camunda/security-client",
    );
  });

  test("with no home in the environment it asks the system for the platform of the process", () => {
    const dir = defaultTokenDir({}, process.platform);
    assert.ok(dir.includes("camunda"), dir);
    assert.ok(path.isAbsolute(dir), dir);
  });

  // The user database has the home directory in the style of the system that runs the test.
  const other = process.platform === "linux" ? "darwin" : "linux";

  test("with no home in the environment and another platform it fails with storage-failed", () => {
    assert.throws(
      () => defaultTokenDir({}, other),
      (e) => isAuthError(e) && e.code === "storage-failed",
    );
  });

  test("a home of the wrong style is not used", () => {
    for (const [env, platform] of [
      [{ HOME: "relative/home" }, "linux"],
      [{ USERPROFILE: "/home/ann" }, "win32"],
      [{ HOME: "/home/ann" }, "win32"],
    ] as const) {
      if (platform === process.platform) continue;
      assert.throws(
        () => defaultTokenDir(env, platform),
        (e) => isAuthError(e) && e.code === "storage-failed",
        JSON.stringify(env),
      );
    }
  });

  test("a LOCALAPPDATA of the wrong style is not used", () => {
    assert.strictEqual(
      defaultTokenDir(
        { LOCALAPPDATA: "/tmp/x", USERPROFILE: "C:\\Users\\ann" },
        "win32",
      ),
      "C:\\Users\\ann\\AppData\\Local\\camunda\\security-client",
    );
  });
});
