package syft

import (
	"strings"
	"testing"

	"github.com/anchore/stereoscope/pkg/image"
	"github.com/google/go-containerregistry/pkg/authn"
)

func TestAnonymousRegistryCredentials(t *testing.T) {
	tests := []struct {
		name       string
		imageID    string
		registries []string
		authority  string
	}{
		{name: "disabled by default", imageID: "registry.example.org/team/app:1"},
		{name: "exact host", imageID: "registry.example.org/team/app:1", registries: []string{"registry.example.org"}, authority: "registry.example.org"},
		{name: "digest and port", imageID: "registry.example.org:5050/team/app@sha256:" + strings.Repeat("a", 64), registries: []string{"other.example.org", " registry.example.org:5050 "}, authority: "registry.example.org:5050"},
		{name: "different port", imageID: "registry.example.org:5050/team/app:1", registries: []string{"registry.example.org"}},
		{name: "different host", imageID: "other.example.org/team/app:1", registries: []string{"registry.example.org"}},
		{name: "no suffix match", imageID: "other.registry.example.org/team/app:1", registries: []string{"registry.example.org"}},
		{name: "no wildcard", imageID: "registry.example.org/team/app:1", registries: []string{"*"}},
		{name: "effective proxy host", imageID: "mirror.example.org/team/app:1", registries: []string{"mirror.example.org"}, authority: "mirror.example.org"},
		{name: "original host not enough after rewrite", imageID: "mirror.example.org/team/app:1", registries: []string{"registry.example.org"}},
		{name: "invalid reference", imageID: "not a reference", registries: []string{"registry.example.org"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			creds := anonymousRegistryCredentials(tt.imageID, tt.registries)
			if tt.authority == "" {
				if creds != nil {
					t.Fatal("expected unchanged credential resolution")
				}
				return
			}
			if len(creds) != 1 || creds[0].Authority != tt.authority {
				t.Fatalf("expected one credential for %s", tt.authority)
			}
			opts := image.RegistryOptions{Credentials: creds}
			if opts.Authenticator(tt.authority) != authn.Anonymous {
				t.Fatal("expected explicit anonymous authenticator")
			}
			if opts.Authenticator("unrelated.example.org") != nil {
				t.Fatal("anonymous authenticator must not match unrelated registries")
			}
		})
	}
}
