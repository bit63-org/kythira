<?php
// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// AWS's PHP SNS message validator (aws/aws-php-sns-message-validator) over
// Kythira's deliveries: each must validate with the host pattern set to
// Kythira's host, and each tampered copy must not. The certificate is
// fetched by the validator's own default client (file_get_contents), so
// run with -d openssl.cafile=<CA> for the test CA.
//
// Usage: php validate.php deliveries.json HOST_REGEX

require __DIR__ . '/vendor/autoload.php';

use Aws\Sns\Message;
use Aws\Sns\MessageValidator;

[$self, $file, $pattern] = $argv;
$docs = json_decode(file_get_contents($file), true, 512, JSON_THROW_ON_ERROR);
$validator = new MessageValidator(null, $pattern);
$aws = new MessageValidator();
$failed = 0;
foreach ($docs as $i => $doc) {
    $what = "#$i {$doc['Type']} v{$doc['SignatureVersion']}";
    try {
        $validator->validate(new Message($doc));
        echo "ok     $what\n";
    } catch (Exception $e) {
        echo "FAIL   $what: {$e->getMessage()}\n";
        $failed++;
    }
    $tampered = $doc;
    $tampered['Message'] .= 'x';
    if ($validator->isValid(new Message($tampered))) {
        echo "FAIL   $what: a tampered copy validated\n";
        $failed++;
    }
    // Without the host configured, AWS's own pattern refuses Kythira's host.
    if ($aws->isValid(new Message($doc))) {
        echo "FAIL   $what: validated against AWS's host pattern\n";
        $failed++;
    }
}
echo $failed === 0 ? "php validator: all " . count($docs) . " valid\n" : "php validator: $failed failures\n";
exit($failed === 0 ? 0 : 1);
