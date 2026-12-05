package crypto

import "testing"

func FuzzCanonicalJCS(f *testing.F) {
	f.Add([]byte(`{"b":1,"a":2}`))
	f.Add([]byte(`{"n":1796262196081076100,"s":"hello\nworld","arr":[true,false,null]}`))
	f.Add([]byte(`{`))
	f.Add([]byte(`{"a":1} {"b":2}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		out1, err1 := CanonicalizeJSON(data)
		if err1 != nil {
			return
		}
		// Idempotence invariant: canonicalizing canonical output must be identical.
		out2, err2 := CanonicalizeJSON(out1)
		if err2 != nil {
			t.Fatalf("CanonicalizeJSON failed on its own output: %v", err2)
		}
		if string(out1) != string(out2) {
			t.Fatalf("CanonicalizeJSON not idempotent: %q vs %q", out1, out2)
		}
	})
}
