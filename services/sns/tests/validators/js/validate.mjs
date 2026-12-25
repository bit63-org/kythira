// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The sns-validator package over Kythira's deliveries: each must validate
// with the host pattern set to Kythira's host, and each tampered copy must
// not. The validator fetches the certificate itself over HTTPS, so run
// with NODE_EXTRA_CA_CERTS=<CA> for the test CA.
//
// Usage: node validate.mjs deliveries.json HOST_REGEX

import { readFileSync } from "node:fs";
import MessageValidator from "sns-validator";

const [file, pattern] = process.argv.slice(2);
const docs = JSON.parse(readFileSync(file, "utf8"));
const validator = new MessageValidator(new RegExp(pattern));
const aws = new MessageValidator();
const check = (v, doc) =>
  new Promise((resolve) => v.validate(doc, (err) => resolve(err ?? null)));

let failed = 0;
for (const [i, doc] of docs.entries()) {
  const what = `#${i} ${doc.Type} v${doc.SignatureVersion}`;
  const err = await check(validator, doc);
  if (err) {
    console.log(`FAIL   ${what}: ${err.message}`);
    failed++;
  } else {
    console.log(`ok     ${what}`);
  }
  if ((await check(validator, { ...doc, Message: doc.Message + "x" })) === null) {
    console.log(`FAIL   ${what}: a tampered copy validated`);
    failed++;
  }
  // Without the host configured, the default pattern refuses Kythira's host.
  if ((await check(aws, doc)) === null) {
    console.log(`FAIL   ${what}: validated against AWS's host pattern`);
    failed++;
  }
}
console.log(failed === 0 ? `js validator: all ${docs.length} valid` : `js validator: ${failed} failures`);
process.exit(failed === 0 ? 0 : 1);
