package utils

import "strings"

const redacted = "***"

// Flags whose value is a credential: the push key, or a header that may carry one.
var secretArgFlags = map[string]bool{
	"--push-key":         true,
	"--control-server-H": true,
	"--client-id":        true,
}

// RedactArgs returns a copy of args safe to log, with secret flag values replaced by ***.
func RedactArgs(args []string) []string {
	out := make([]string, len(args))
	for i := 0; i < len(args); i++ {
		if name, _, ok := strings.Cut(args[i], "="); ok && secretArgFlags[name] {
			out[i] = name + "=" + redacted
			continue
		}
		out[i] = args[i]
		if secretArgFlags[args[i]] && i+1 < len(args) {
			i++
			out[i] = redacted
		}
	}
	return out
}
