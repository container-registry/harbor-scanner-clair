package clair

import "strings"

// redHatRepositoryKey marks a repository Clair resolved to a Red Hat CPE. Red
// Hat content is matched by repository, not by distribution.
const redHatRepositoryKey = "rhel-cpe-repository"

// HasUnmatchableOS reports whether the image has an OS package database that
// Clair could attribute to neither a distribution nor a Red Hat repository.
// Clair then has no advisories to compare the packages with and answers with an
// empty report, which looks exactly like an image without vulnerabilities.
// Fedora and CentOS Stream are the common cases.
func (r *VulnerabilityReport) HasUnmatchableOS() bool {
	if r == nil {
		return false
	}
	found := false
	for _, environments := range r.Environments {
		for _, env := range environments {
			if !isOSPackageDB(env.PackageDB) {
				continue
			}
			if env.DistributionID != "" {
				return false
			}
			for _, id := range env.RepositoryIDs {
				if repo := r.Repositories[id]; repo != nil && repo.Key == redHatRepositoryKey {
					return false
				}
			}
			found = true
		}
	}
	return found
}

func isOSPackageDB(db string) bool {
	switch kind, _, _ := strings.Cut(db, ":"); kind {
	case "sqlite", "bdb", "ndb":
		return true
	}
	return strings.Contains(db, "lib/dpkg/") || strings.HasSuffix(db, "lib/apk/db/installed")
}
