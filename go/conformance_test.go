package arguswaf

import (
	"encoding/json"
	"os"
	"testing"
)

type vecCase struct {
	Name          string   `json:"name"`
	Payload       string   `json:"payload"`
	ExpectBlocked bool     `json:"expectBlocked"`
	ExpectHit     []string `json:"expectHit"`
}

func TestVectors(t *testing.T) {
	b, err := os.ReadFile("../spec/vectors/waf-v1.json")
	if err != nil { t.Fatal(err) }
	var v struct {
		BlockThreshold int       `json:"blockThreshold"`
		Cases          []vecCase `json:"cases"`
	}
	json.Unmarshal(b, &v)
	w := New("enforce", v.BlockThreshold)
	for _, c := range v.Cases {
		r := w.Inspect(c.Payload)
		if r.Blocked != c.ExpectBlocked {
			t.Errorf("blocked %s: got %v want %v", c.Name, r.Blocked, c.ExpectBlocked)
		}
		for _, want := range c.ExpectHit {
			found := false
			for _, h := range r.Hits { if h == want { found = true } }
			if !found { t.Errorf("rule %s: missing %s (got %v)", c.Name, want, r.Hits) }
		}
	}
}
