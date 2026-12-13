<?php
declare(strict_types=1);
require __DIR__ . '/argus_waf.php';
use ArgusWaf\Waf;

$v = json_decode(file_get_contents($argv[1]), true);
$waf = new Waf('enforce', $v['blockThreshold']);
$fails = 0;
foreach ($v['cases'] as $case) {
    $r = $waf->inspect($case['payload']);
    if ($r['blocked'] !== $case['expectBlocked']) { echo "  FAIL blocked {$case['name']}\n"; $fails++; }
    foreach ($case['expectHit'] as $rid) {
        if (!in_array($rid, $r['hits'], true)) { echo "  FAIL rule {$case['name']} missing $rid\n"; $fails++; }
    }
}
echo $fails === 0 ? "WAF (php): all cases passed\n" : "WAF (php): $fails failures\n";
exit($fails === 0 ? 0 : 1);
