# frozen_string_literal: true
require "json"
require_relative "argus_waf"

v = JSON.parse(File.read(ARGV[0]))
waf = ArgusWaf::Waf.new("enforce", v["blockThreshold"])
fails = 0
v["cases"].each do |c|
  r = waf.inspect(c["payload"])
  if r[:blocked] != c["expectBlocked"]
    puts "  FAIL blocked #{c['name']}"; fails += 1
  end
  c["expectHit"].each do |rid|
    unless r[:hits].include?(rid)
      puts "  FAIL rule #{c['name']} missing #{rid}"; fails += 1
    end
  end
end
puts fails.zero? ? "WAF (ruby): all cases passed" : "WAF (ruby): #{fails} failures"
exit(fails.zero? ? 0 : 1)
