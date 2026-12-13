<?php
declare(strict_types=1);
namespace ArgusWaf;

final class Waf
{
    private const SCORE = ['low' => 2, 'medium' => 5, 'high' => 10, 'critical' => 20];

    /** @var array<int,array{0:string,1:string}> */
    private const RULES = [
        ['SQLI-UNION', 'critical', '~\bunion\b[\s\S]{0,20}\bselect\b~i'],
        ['SQLI-STACKED', 'critical', '~;\s*(drop|insert|update|delete|alter|truncate)\b~i'],
        ['SQLI-COMMENT', 'medium', '~(\/\*[\s\S]*?\*\/|--\s|\bor\s+1\s*=\s*1\b|\'\s*or\s*\')~i'],
        ['SQLI-TAUTOLOGY', 'high', '~\'?\s*(or|and)\s+\d+\s*=\s*\d+~i'],
        ['XSS-SCRIPT', 'critical', '~<\s*script\b~i'],
        ['XSS-EVENT', 'high', '~\bon(error|load|click|mouseover|focus|submit)\s*=~i'],
        ['XSS-JAVASCRIPT-URI', 'high', '~\bjavascript\s*:~i'],
        ['XSS-IFRAME', 'medium', '~(<iframe\b|document\.(cookie|write|location))~i'],
        ['TRAVERSAL-DOTDOT', 'critical', '~(\.\.[\/\\\\]){2,}|(\/etc\/passwd|\/proc\/self\/environ)~i'],
        ['TRAVERSAL-ENCODED', 'high', '~(%2e%2e(%2f|%5c))|(%252e%252e)~i'],
        ['RCE-SHELL', 'high', '~(\|\s*(sh|bash|nc|curl|wget)\b)|(\$\(.*\))|(`[^`]+`)~i'],
        ['RCE-PHP-WRAPPER', 'high', '~\b(php|data|expect|zip|phar):\/\/~i'],
        ['SSRF-INTERNAL', 'high', '~\b(https?:\/\/)?(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.\d+\.\d+\.\d+|169\.254\.169\.254|\[::1\])~i'],
        ['CRLF', 'medium', '~(\r\n|%0d%0a|%0a\r?)~i'],
    ];

    public function __construct(private string $mode = 'enforce', private int $threshold = 20) {}

    public function inspect(string $value): array
    {
        $candidates = [$value, self::normalize($value)];
        $score = 0; $hits = [];
        foreach (self::RULES as [$id, $sev, $pat]) {
            foreach ($candidates as $c) {
                if (preg_match($pat, $c)) { $score += self::SCORE[$sev]; $hits[] = $id; break; }
            }
        }
        $blocked = $this->mode === 'enforce' && $score >= $this->threshold;
        return ['blocked' => $blocked, 'score' => $score, 'hits' => $hits];
    }

    private static function normalize(string $v): string
    {
        $cur = $v;
        for ($i = 0; $i < 3; $i++) {
            $next = rawurldecode(str_replace('+', ' ', $cur));
            if ($next === $cur) break;
            $cur = $next;
        }
        return preg_replace('/[\x00-\x1f\x7f]/', '', $cur);
    }
}
