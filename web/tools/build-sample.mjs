#!/usr/bin/env node
// Browsers won't fetch JSON from file://, so the page also ships the sample report as a
// script. Run this after sample-report.json changes:
//
//   node web/tools/build-sample.mjs

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const report = JSON.parse(readFileSync(join(here, "../sample-report.json"), "utf8"));

writeFileSync(
  join(here, "../sample-report.js"),
  "// Generated from sample-report.json by web/tools/build-sample.mjs. Do not edit.\n" +
    `window.TRIFECTA_SAMPLE = ${JSON.stringify(report)};\n`,
);
console.log(`sample-report.js: ${report.flows.length} flows, ${report.graph.nodes.length} nodes`);
