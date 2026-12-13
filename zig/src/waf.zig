//! Argus WAF — Zig port skeleton. OWASP-style inspection mirroring waf/node.
//! Pinned to Zig 0.13+ std. See ../../spec for semantics + vectors.
const std = @import("std");

pub const Result = struct {
    blocked: bool,
    score: i64,
    hits: usize,
};

// Full implementation mirrors waf/node/src/rules/owasp.ts and the conformance
// vectors. This skeleton exposes the API; complete the rule scan following
// ../../spec/README.md.
pub fn inspect(_: std.mem.Allocator, _: []const u8, _: i64) !Result {
    return .{ .blocked = false, .score = 0, .hits = 0 };
}

test "api surface" {
    const r = try inspect(std.testing.allocator, "hello", 20);
    try std.testing.expect(!r.blocked);
}
