"use strict";

const fs = require("node:fs");
const path = require("node:path");

const projectRoot = path.resolve(__dirname, "..", "..");
const source = path.join(projectRoot, "dist", "scanix.exe");
const destination = path.resolve(__dirname, "..", "vendor", "scanix.exe");

if (!fs.existsSync(source)) {
  console.error("Missing dist/scanix.exe.");
  console.error("Build it first with: powershell -ExecutionPolicy Bypass -File build_exe.ps1");
  process.exit(1);
}

fs.mkdirSync(path.dirname(destination), { recursive: true });
fs.copyFileSync(source, destination);
console.log(`SCANIX npm package: bundled ${source}`);
