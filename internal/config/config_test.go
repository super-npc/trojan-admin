package config

import "testing"

func TestParseLimit(t *testing.T) {
	cases := map[string]int64{
		"": 0, "0": 0, "5mb": 5 * 1024 * 1024, "512kb": 512 * 1024, "1024": 1024, "1b": 1,
	}
	for in, want := range cases {
		got, err := ParseLimit(in)
		if err != nil || got != want {
			t.Fatalf("ParseLimit(%q) = %d, err=%v, want %d", in, got, err, want)
		}
	}
	if _, err := ParseLimit("abc"); err == nil {
		t.Fatal("非法值应报错")
	}
}
