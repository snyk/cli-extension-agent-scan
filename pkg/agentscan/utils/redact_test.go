package utils_test

import (
	"strings"
	"testing"

	"github.com/snyk/cli-extension-agent-scan/pkg/agentscan/utils"
	"github.com/stretchr/testify/assert"
)

func TestRedactArgs(t *testing.T) {
	const secret = "3b767085-9ff9-4b1a-af9c-6645ade0c205"
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "push key value",
			in:   []string{"scan", "--push-key", secret, "--machine-id", "host"},
			want: []string{"scan", "--push-key", "***", "--machine-id", "host"},
		},
		{
			name: "equals form",
			in:   []string{"--push-key=" + secret, "--client-id=" + secret},
			want: []string{"--push-key=***", "--client-id=***"},
		},
		{
			name: "control server header",
			in:   []string{"--control-server", "https://x", "--control-server-H", "x-client-id: " + secret},
			want: []string{"--control-server", "https://x", "--control-server-H", "***"},
		},
		{
			name: "flag without value",
			in:   []string{"scan", "--push-key"},
			want: []string{"scan", "--push-key"},
		},
		{
			name: "no secrets",
			in:   []string{"scan", "--verbose", "--analysis-url", "https://api.snyk.io"},
			want: []string{"scan", "--verbose", "--analysis-url", "https://api.snyk.io"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := utils.RedactArgs(tt.in)
			assert.Equal(t, tt.want, got)
			assert.NotContains(t, strings.Join(got, " "), secret)
		})
	}
}

func TestRedactArgs_DoesNotModifyInput(t *testing.T) {
	in := []string{"--push-key", "secret"}
	utils.RedactArgs(in)
	assert.Equal(t, []string{"--push-key", "secret"}, in)
}
