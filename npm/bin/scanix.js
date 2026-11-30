#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const exe = path.join(__dirname, "..", "vendor", "scanix.exe");

if (process.platform !== "win32") {
  console.error("SCANIX npm package currently supports Windows only.");
  console.error("Use the Python source on this platform: python main.py --help");
  process.exit(1);
}

if (!fs.existsSync(exe)) {
  console.error("SCANIX executable is missing from this npm package.");
  console.error("Reinstall with: npm install -g scanix");
  process.exit(1);
}

const result = spawnSync(exe, process.argv.slice(2), {
  stdio: "inherit",
  windowsHide: false,
});

if (result.error) {
  console.error(`Could not start SCANIX: ${result.error.message}`);
  process.exit(1);
}

process.exit(result.status === null ? 1 : result.status);
