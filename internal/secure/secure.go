// Package secure 提供 SHA-224（与 Java TrojanSecureKit / trojan-go 完全一致）、
// 随机密码生成、AES-GCM 加密和 Token 常量时间比较。
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
)

// SHA224 返回小写十六进制 SHA-224，与 trojan-go common.SHA224String 一致。
func SHA224(src string) string {
	h := sha256.New224()
	_, _ = h.Write([]byte(src)) // hash.Hash 的 Write 不会返回错误
	return hex.EncodeToString(h.Sum(nil))
}

// RandomPassword 生成 32 位小写十六进制密码（16 字节熵），形态对齐 Java IdUtil.fastUUID()。
func RandomPassword() string {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		panic(fmt.Sprintf("crypto/rand 不可用: %v", err)) // 系统熵源不可用时无法安全生成密码，直接失败
	}
	return hex.EncodeToString(b)
}

// Encrypt 用 AES-GCM 加密；密文 = nonce(12B) + ciphertext+tag。
func Encrypt(plain string, key []byte) ([]byte, error) {
	if len(key) == 0 {
		return nil, fmt.Errorf("未配置主密钥，无法加密")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, []byte(plain), nil), nil
}

// Decrypt 解密 AES-GCM 密文。
func Decrypt(blob []byte, key []byte) (string, error) {
	if len(key) == 0 {
		return "", fmt.Errorf("未配置主密钥")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(blob) < gcm.NonceSize() {
		return "", fmt.Errorf("密文长度非法")
	}
	nonce, ct := blob[:gcm.NonceSize()], blob[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("解密失败（密钥错误或密文被篡改）: %w", err)
	}
	return string(plain), nil
}

// Equal 常量时间比较，避免 Token 时序侧信道。
func Equal(a, b string) bool {
	if len(a) != len(b) {
		// 长度不同也做一次固定长度比较，减少时序差异
		subtle.ConstantTimeCompare([]byte(a), []byte(a))
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
