package clair

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHasUnmatchableOS(t *testing.T) {
	// The shapes are Clair 4.9.0's own answers for the images named.
	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "centos stream 10: rpm database, no repository", want: true, body: `{
			"environments":{"1":[{"package_db":"sqlite:usr/share/rpm","distribution_id":"","repository_ids":null}]}}`},
		{name: "a language repository does not cover rpm packages", want: true, body: `{
			"environments":{"1":[{"package_db":"sqlite:usr/share/rpm","repository_ids":["7"]}]},
			"repository":{"7":{"name":"go","uri":"https://pkg.go.dev/"}}}`},
		{name: "hummingbird: rpm database with a Red Hat repository", want: false, body: `{
			"environments":{"1":[
				{"package_db":"sqlite:usr/lib/sysimage/rpm","repository_ids":null},
				{"package_db":"sqlite:usr/lib/sysimage/rpm","repository_ids":["5"]}]},
			"repository":{"5":{"name":"cpe:2.3:a:redhat:hummingbird:1:*:*:*:*:*:*:*","key":"rhel-cpe-repository"}}}`},
		{name: "alpine: detected distribution", want: false, body: `{
			"environments":{"1":[{"package_db":"lib/apk/db/installed","distribution_id":"2"}]}}`},
		{name: "dpkg database without a distribution", want: true, body: `{
			"environments":{"1":[{"package_db":"var/lib/dpkg/status","distribution_id":""}]}}`},
		{name: "scratch image with a Go binary", want: false, body: `{
			"environments":{"1":[{"package_db":"go:app","repository_ids":["7"]}]}}`},
		{name: "nothing indexed", want: false, body: `{}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var report VulnerabilityReport
			require.NoError(t, json.Unmarshal([]byte(tc.body), &report))
			assert.Equal(t, tc.want, report.HasUnmatchableOS())
		})
	}

	var none *VulnerabilityReport
	assert.False(t, none.HasUnmatchableOS())
}
