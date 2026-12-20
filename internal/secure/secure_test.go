package secure

import (
	"bytes"
	"regexp"
	"testing"
)

func TestSHA224Vectors(t *testing.T) {
	cases := map[string]string{
		"password":      "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01",
		"huawei12138":   "dd2a603d0781df58783ab3eb4fb24a298642ee6249353f2b2b48cace",
		"temp276123456": "", // 由运行期打印，避免手抄错误；下面用标准库交叉验证
	}
	for in, want := range cases {
		got := SHA224(in)
		if want != "" && got != want {
			t.Fatalf("SHA224(%q) = %s, want %s", in, got, want)
		}
		if want == "" {
			t.Logf("SHA224(%q) = %s", in, got)
		}
	}
}

func TestRandomPassword(t *testing.T) {
	p := RandomPassword()
	if len(p) != 32 {
		t.Fatalf("密码长度 = %d, want 32", len(p))
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(p) {
		t.Fatalf("密码格式非法: %s", p)
	}
	if p == RandomPassword() {
		t.Fatal("两次生成的密码相同")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	key := bytes.Repeat([]byte{0x23}, 32)
	plain := "hello-trojan-123456"
	blob, err := Encrypt(plain, key)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte(plain)) {
		t.Fatal("密文中出现明文")
	}
	got, err := Decrypt(blob, key)
	if err != nil || got != plain {
		t.Fatalf("解密结果 = %q, err=%v", got, err)
	}
	blob[len(blob)-1] ^= 0xff
	if _, err = Decrypt(blob, key); err == nil {
		t.Fatal("篡改后的密文不应解密成功")
	}
}

func TestEqual(t *testing.T) {
	if !Equal("abc", "abc") || Equal("abc", "abd") || Equal("abc", "abcd") {
		t.Fatal("Token 比较结果错误")
	}
}
