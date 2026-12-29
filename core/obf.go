package core

// decodeHeaderName XOR-decodes an obfuscated header name so no plaintext
// identifier appears in the compiled binary's .rodata section.
func decodeHeaderName(b []byte) string {
out := make([]byte, len(b))
for i := range b {
out[i] = b[i] ^ 0x5A
}
return string(out)
}
