package viz

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

var singleTokenSensitive = map[string]string{
	"mobile":    "phone",
	"phone":     "phone",
	"tel":       "phone",
	"telephone": "phone",
	"email":     "email",
	"mail":      "email",
	"ip":        "ip",
	"address":   "text",
	"nickname":  "name",
	"ssn":       "secret",
	"cookie":    "secret",
	"jwt":       "secret",
	"token":     "secret",
	"secret":    "secret",
	"password":  "secret",
	"passwd":    "secret",
	"pwd":       "secret",
	"salt":      "secret",
	"openid":    "secret",
	"unionid":   "secret",
}

var pairSensitive = map[string]string{
	"mobile_no":    "phone",
	"mobile_num":   "phone",
	"phone_no":     "phone",
	"phone_num":    "phone",
	"phone_number": "phone",
	"ip_addr":      "ip",
	"ip_address":   "ip",
	"real_name":    "name",
	"nick_name":    "name",
	"credit_card":  "card",
	"card_no":      "card",
	"bank_card":    "card",
	"id_card":      "idcard",
	"id_no":        "idcard",
	"union_id":     "secret",
	"auth_code":    "secret",
	"api_key":      "secret",
	"access_key":   "secret",
	"secret_key":   "secret",
	"private_key":  "secret",
	"public_key":   "secret",
	"app_key":      "secret",
	"sign_key":     "secret",
	"enc_key":      "secret",
	"encrypt_key":  "secret",
	"session_key":  "secret",
	"auth_key":     "secret",
	"master_key":   "secret",
	"client_key":   "secret",
}

var tripleSensitive = map[string]string{
	"third_part_id":  "secret",
	"third_party_id": "secret",
	"head_img_url":   "url",
}

// SplitIdentifierTokens splits snake_case, kebab-case, dot-separated, and camelCase/PascalCase identifiers into lowercase tokens.
func SplitIdentifierTokens(name string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		if r == '_' || r == '-' || r == '.' || r == '#' || unicode.IsSpace(r) {
			flush()
			continue
		}
		if i > 0 && cur.Len() > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if (unicode.IsLower(prev) && unicode.IsUpper(r)) ||
				(unicode.IsDigit(prev) && unicode.IsLetter(r)) ||
				(unicode.IsUpper(prev) && unicode.IsUpper(r) && nextLower) {
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	return tokens
}

func classifySensitiveKind(colName string) (string, bool) {
	tokens := SplitIdentifierTokens(colName)
	if len(tokens) == 0 {
		return "", false
	}
	for i := 0; i+2 < len(tokens); i++ {
		tri := tokens[i] + "_" + tokens[i+1] + "_" + tokens[i+2]
		if kind, ok := tripleSensitive[tri]; ok {
			return kind, true
		}
	}
	for i := 0; i+1 < len(tokens); i++ {
		pair := tokens[i] + "_" + tokens[i+1]
		if kind, ok := pairSensitive[pair]; ok {
			return kind, true
		}
	}
	for _, tok := range tokens {
		if kind, ok := singleTokenSensitive[tok]; ok {
			return kind, true
		}
	}
	return "", false
}

// IsSensitiveColumn reports whether a column name matches any PII or secret token-boundary rule.
func IsSensitiveColumn(colName string) bool {
	_, ok := classifySensitiveKind(colName)
	return ok
}

// MaskValue masks a cell value deterministically according to the column's sensitive category.
func MaskValue(colName string, val any) any {
	if val == nil {
		return nil
	}
	kind, ok := classifySensitiveKind(colName)
	if !ok {
		return val
	}
	s := fmt.Sprint(val)
	if s == "" {
		return ""
	}
	switch kind {
	case "secret":
		return "***"
	case "url":
		if u, err := url.Parse(s); err == nil && u.Scheme != "" && u.Host != "" {
			u.RawQuery = ""
			u.Fragment = ""
			return u.String() + "?***"
		}
		return maskMiddle(s, 6, 4)
	case "email":
		at := strings.IndexByte(s, '@')
		if at <= 0 {
			return "***"
		}
		local, domain := s[:at], s[at:]
		r := []rune(local)
		if len(r) <= 1 {
			return "*" + domain
		}
		return string(r[0]) + "***" + domain
	case "ip":
		if strings.Contains(s, ".") {
			parts := strings.Split(s, ".")
			if len(parts) == 4 {
				return parts[0] + "." + parts[1] + ".*.*"
			}
		}
		return maskMiddle(s, 3, 2)
	case "phone":
		return maskMiddle(s, 3, 4)
	case "idcard", "card":
		return maskMiddle(s, 4, 4)
	case "name":
		r := []rune(s)
		if len(r) <= 1 {
			return "*"
		}
		if len(r) == 2 {
			return string(r[0]) + "*"
		}
		return string(r[0]) + strings.Repeat("*", len(r)-2) + string(r[len(r)-1])
	default:
		return maskMiddle(s, 2, 2)
	}
}

func maskMiddle(s string, keepHead, keepTail int) string {
	n := utf8.RuneCountInString(s)
	if n <= keepHead+keepTail {
		if n <= 2 {
			return "***"
		}
		r := []rune(s)
		return string(r[0]) + "***" + string(r[len(r)-1])
	}
	r := []rune(s)
	return string(r[:keepHead]) + "****" + string(r[len(r)-keepTail:])
}
