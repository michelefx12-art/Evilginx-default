package core

// sanitizeEmail strips anything that isn't a safe email character so the value
// can be safely interpolated into a JS string literal.
func sanitizeEmail(s string) string {
if len(s) == 0 || len(s) > 128 {
return ""
}
for _, r := range s {
if r == '@' || r == '.' || r == '_' || r == '-' || r == '+' ||
(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
continue
}
return ""
}
return s
}
